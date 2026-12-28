"""``RunManager``: runs from the operator process's side: lifecycle, file watching, and the read API.

Lifecycle (called by the ``SessionSupervisor`` under its per-sandbox lock):

- ``begin`` makes the run's directory and database **before** the store names
  it live (``record_sandbox_started(run_id=...)``), so an exchange the proxy
  sends is never filed into a live run without a database; ``watch`` then
  starts the ``WorkspaceWatcher``.
- ``end`` (Shut down, a frozen sandbox shut down, or the sandbox found gone)
  ends the run in the store first, so the proxy stops queueing traffic for it,
  then: final workspace scan, close the sessions still open, wait for the
  proxy to acknowledge the stop's cutoff (it delivers its queued traffic over
  the RPC before acknowledging), flush this process's recorder, seal
  (``RunDb.seal``) and record the seal digest in the store.
- ``delete`` removes an ended run's index entry and directory; the live run is refused.

Reads open the run's database on a worker thread for each call (WAL readers
never block the recorder's writes).

**Time.** The player's views (``files``, ``file_history``, ``commits``, ``graph``) select by the entries' ``at``, the
control-plane time the thing happened, with ``seq`` only breaking ties. ``seq`` is the order of writing, and
traffic arrives through its own queue: the proxy sends an exchange only once its response has streamed,
so a model turn's entries can be written after file versions seen meanwhile. ``at`` is what a clock over the run
means. A file's state at a time *t* is its newest version with ``at <= t``; its state at the run's start is the
first version's ``previous_hash`` (the start state is stored without entries).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import sqlite3
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import TypeVar

from shared_data.common import Harness
from shared_data.operator_api import FileChange
from shared_data.runs import (
    TIMELINE_PAGE_MAX,
    AgentList,
    AgentRole,
    AgentView,
    EntryKind,
    FileVersionPayload,
    GraphAgent,
    LinkProvenance,
    MessageRole,
    Provenance,
    RunBlob,
    RunCommitList,
    RunEndReason,
    RunFile,
    RunFileHistory,
    RunFileList,
    RunGraph,
    RunList,
    RunStatus,
    RunSummary,
    TimelineEntry,
    TimelinePage,
    VersionDiff,
)

from ..clock import from_text, to_text, utc_now
from ..config import ControlPlaneConfig
from ..security.redaction import Redactor
from ..store import AsyncStore, RunRecord
from ..system_alarms import SystemAlarms
from ..workspace_files.diff import count_lines, diff_contents
from .inotify import WatchBudget
from .recorder import RunRecorder
from .rundb import BlobTooLarge, RunDb, create_run, remove_run, run_dir
from .sessions import close_session
from .workspace import WorkspaceWatcher

logger = logging.getLogger(__name__)
T = TypeVar("T")

CUTOFF_ACK_WAIT = 10.0  # how long sealing waits for the sandbox-facing process to flush its recorder
REPORTED_MATCH_WINDOW = timedelta(seconds=60)
BLOB_VIEW_MAX_BYTES = 32 * 1024 * 1024  # the content view holds at most this much (diffs: diff_input_max_bytes)
COUNT_CACHE_MAX = 20_000  # line counts by (old, new) content hash; content-addressed, so valid across runs


class RunError(RuntimeError):
    """A run request cannot be answered. ``code`` maps to an HTTP status in the operator app."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _opt(value: str | None) -> datetime | None:
    return from_text(value) if value else None


class RunManager:
    def __init__(self, config: ControlPlaneConfig, store: AsyncStore, recorder: RunRecorder,
                 alarms: SystemAlarms) -> None:  # fmt: skip
        self.config = config
        self.store = store
        self.recorder = recorder
        self.alarms = alarms
        self.watchers: dict[str, WorkspaceWatcher] = {}
        self.watch_budget = WatchBudget.from_kernel()  # the uid's inotify watches, shared by the live watchers
        self.use_inotify = True
        self.poll_interval: float | None = None  # tests poll faster
        self.ack_wait = CUTOFF_ACK_WAIT
        self._counts: OrderedDict[tuple[str | None, str | None], tuple[int, int] | None] = OrderedDict()

    # -- lifecycle ------------------------------------------------------------------------------

    async def begin(self, sandbox: str, run_id: str) -> None:
        await asyncio.to_thread(create_run, self.config.runs_dir, sandbox, run_id)

    def watch(self, sandbox: str, run_id: str, folder: str, redact: Redactor, *,
              exclude: frozenset[str] = frozenset()) -> None:  # fmt: skip
        old = self.watchers.pop(sandbox, None)
        if old is not None:
            asyncio.ensure_future(old.stop())
        fast = self.poll_interval is not None
        watcher = WorkspaceWatcher(
            self.config, self.recorder, sandbox=sandbox, run_id=run_id, folder=folder, redact=redact,
            alarms=self.alarms, watch_budget=self.watch_budget, exclude=exclude, use_inotify=self.use_inotify,
            poll_interval=self.poll_interval or 1.0,
            debounce=0.05 if fast else 0.3,
        )  # fmt: skip
        self.watchers[sandbox] = watcher
        watcher.start()

    async def end(self, sandbox: str, reason: RunEndReason, *, cutoff_id: int | None = None) -> RunRecord | None:
        """End and seal the live run. *cutoff_id*: a stop's cutoff the sandbox-facing process has not
        acknowledged yet; sealing waits up to ``ack_wait`` for it (it flushes its recorder first)."""
        ended = await self.store.run(lambda s: s.end_run(sandbox, reason=reason.value, at=utc_now()))
        if ended is None:
            return None
        watcher = self.watchers.pop(sandbox, None)
        if watcher is not None:
            await watcher.stop()
        stamp = to_text(ended.ended_at or utc_now())

        def close_open_sessions(db: RunDb) -> None:
            with db.write() as cur:
                rows = cur.execute(
                    "SELECT agent_id FROM agents WHERE role = ? AND ended_at IS NULL", (AgentRole.SESSION.value,)
                ).fetchall()
                for row in rows:
                    close_session(cur, row["agent_id"], reason="run ended", exit_code=None, stamp=stamp)

        self.recorder.submit(sandbox, ended.run_id, close_open_sessions)
        if cutoff_id is not None:
            await self._wait_for_sandbox_facing(cutoff_id)
        await self.recorder.flush()
        self.recorder.forget(sandbox)
        root = run_dir(self.config.runs_dir, sandbox, ended.run_id)

        def seal() -> str:
            db = RunDb.open(root)
            try:
                return db.seal(at=stamp)
            finally:
                db.close()

        try:
            digest = await asyncio.to_thread(seal)
        except FileNotFoundError:
            logger.warning("run %s of %s has no database to seal", ended.run_id, sandbox)
            return ended
        await self.store.run(lambda s: s.record_run_seal(ended.run_id, digest))
        return await self.store.run(lambda s: s.get_run(sandbox, ended.run_id))

    async def _wait_for_sandbox_facing(self, cutoff_id: int) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.ack_wait
        while loop.time() < deadline:
            cutoff = await self.store.run(lambda s: s.get_cutoff(cutoff_id))
            if cutoff is None or cutoff.acked_by("sandbox_facing"):
                return
            await asyncio.sleep(0.1)
        logger.warning("the sandbox-facing process did not acknowledge cutoff %d; sealing anyway", cutoff_id)

    async def aclose(self) -> None:
        for watcher in list(self.watchers.values()):
            with contextlib.suppress(Exception):
                await watcher.stop()
        self.watchers.clear()
        await self.recorder.flush()

    async def delete(self, sandbox: str, run_id: str) -> None:
        run = await self._run(sandbox, run_id)
        if run.ended_at is None:
            raise RunError("run_live", "the live run cannot be deleted; shut the sandbox down first")
        if not await self.store.run(lambda s: s.delete_run(sandbox, run_id)):
            raise RunError("unknown_run", "no such run")
        await asyncio.to_thread(remove_run, self.config.runs_dir, sandbox, run_id)

    # -- reads ------------------------------------------------------------------------------------

    async def _run(self, sandbox: str, run_id: str) -> RunRecord:
        run = await self.store.run(lambda s: s.get_run(sandbox, run_id))
        if run is None:
            raise RunError("unknown_run", "no such run")
        return run

    async def _read(self, sandbox: str, run_id: str, fn: Callable[[RunDb], T]) -> T:
        root = run_dir(self.config.runs_dir, sandbox, run_id)

        def read() -> T:
            try:
                db = RunDb.open(root)
            except FileNotFoundError:
                raise RunError("run_unavailable", "the run's recording cannot be found") from None
            try:
                db.conn.execute("PRAGMA query_only = ON")
                return fn(db)
            finally:
                db.close()

        return await asyncio.to_thread(read)

    def _summary(self, run: RunRecord, db: RunDb | None) -> RunSummary:
        counts: dict[EntryKind, int] = {}
        agents = last_seq = 0
        if db is not None:
            for row in db.all("SELECT kind, COUNT(*) AS n FROM entries GROUP BY kind"):
                with contextlib.suppress(ValueError):
                    counts[EntryKind(row["kind"])] = int(row["n"])
            agents = len(_agents(db))  # includes hook-reported subagents no inferred one matched
            last = db.one("SELECT MAX(seq) AS seq FROM entries")
            last_seq = int(last["seq"]) if last is not None and last["seq"] is not None else 0
        ended = run.ended_at is not None
        return RunSummary(
            sandbox=run.sandbox, run_id=run.run_id, status=RunStatus.ENDED if ended else RunStatus.LIVE,
            started_at=run.started_at, ended_at=run.ended_at,
            end_reason=RunEndReason(run.end_reason) if ended and run.end_reason else
            (RunEndReason.SANDBOX_GONE if ended else None),
            definition_sha256=run.definition_sha256, seal_digest=run.seal_digest if ended else None,
            entry_counts=counts, agent_count=agents, last_seq=last_seq,
        )  # fmt: skip

    async def list_runs(self, sandbox: str) -> RunList:
        runs = await self.store.run(lambda s: s.list_runs(sandbox))

        def summaries() -> list[RunSummary]:
            out = []
            for run in runs:
                try:
                    db = RunDb.open(run_dir(self.config.runs_dir, sandbox, run.run_id))
                except FileNotFoundError:
                    out.append(self._summary(run, None))
                    continue
                try:
                    out.append(self._summary(run, db))
                finally:
                    db.close()
            return out

        return RunList(sandbox=sandbox, runs=tuple(await asyncio.to_thread(summaries)))

    async def get_run(self, sandbox: str, run_id: str) -> RunSummary:
        run = await self._run(sandbox, run_id)
        return await self._read(sandbox, run_id, lambda db: self._summary(run, db))

    async def agents(self, sandbox: str, run_id: str) -> AgentList:
        await self._run(sandbox, run_id)
        return await self._read(sandbox, run_id, lambda db: AgentList(run_id=run_id, agents=_agents(db)))

    async def timeline(
        self,
        sandbox: str,
        run_id: str,
        *,
        after_seq: int | None = None,
        before_seq: int | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        agent_id: str | None = None,
        kinds: tuple[EntryKind, ...] = (),
        limit: int = 200,
    ) -> TimelinePage:
        await self._run(sandbox, run_id)
        limit = max(1, min(limit, TIMELINE_PAGE_MAX))
        where: list[str] = []
        params: list[object] = []
        if after_seq is not None:
            where.append("seq > ?")
            params.append(after_seq)
        if before_seq is not None:
            where.append("seq < ?")
            params.append(before_seq)
        if since is not None:
            where.append("at >= ?")
            params.append(to_text(since))
        if until is not None:
            where.append("at < ?")
            params.append(to_text(until))
        if agent_id is not None:
            where.append("agent_id = ?")
            params.append(agent_id)
        if kinds:
            where.append(f"kind IN ({','.join('?' for _ in kinds)})")
            params.extend(k.value for k in kinds)
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        backward = before_seq is not None and after_seq is None
        order = "DESC" if backward else "ASC"
        sql = f"SELECT * FROM entries {clause} ORDER BY seq {order} LIMIT ?"

        def read(db: RunDb) -> TimelinePage:
            rows = db.all(sql, (*params, limit + 1))
            has_more = len(rows) > limit
            rows = rows[:limit]
            if backward:
                rows.reverse()
            entries = tuple(_entry(run_id, row) for row in rows)
            return TimelinePage(run_id=run_id, entries=entries, has_more=has_more)

        return await self._read(sandbox, run_id, read)

    # -- the player's views: state at a time ------------------------------------------------------

    def _line_counts(self, db: RunDb, old: str | None, new: str | None, *, old_present: bool,
                     new_present: bool) -> tuple[int, int] | None:  # fmt: skip
        if (old_present and old is None) or (new_present and new is None):
            return None  # not a stored version (a missing entry)
        key = (old, new)
        if key in self._counts:
            self._counts.move_to_end(key)
            return self._counts[key]
        limit = self.config.files.diff_input_max_bytes  # never hold more than a diff would read
        old_data = db.read_blob_bounded(old, limit) if old else None
        new_data = db.read_blob_bounded(new, limit) if new else None
        if isinstance(old_data, BlobTooLarge) or isinstance(new_data, BlobTooLarge):
            return None
        if (old and old_data is None) or (new and new_data is None):
            return None
        value = count_lines(old_data, new_data, limits=self.config.files)
        self._counts[key] = value
        while len(self._counts) > COUNT_CACHE_MAX:
            self._counts.popitem(last=False)
        return value

    async def files(self, sandbox: str, run_id: str, *, at: datetime | None = None) -> RunFileList:
        """Every file changed in the run up to *at* (None: everything recorded), against the run's start."""
        await self._run(sandbox, run_id)
        stamp = to_text(at) if at is not None else None

        def read(db: RunDb) -> RunFileList:
            rows = _versions_until(db, stamp)
            first: dict[str, FileVersionPayload] = {}
            last: dict[str, TimelineEntry] = {}
            counts: dict[str, int] = {}
            for row in rows:
                entry = _entry(run_id, row)
                payload = entry.payload
                assert isinstance(payload, FileVersionPayload)
                first.setdefault(payload.path, payload)
                last[payload.path] = entry
                counts[payload.path] = counts.get(payload.path, 0) + 1
            files = []
            for path in sorted(last):
                start, entry = first[path], last[path]
                now = entry.payload
                assert isinstance(now, FileVersionPayload)
                start_present = start.change is not FileChange.ADDED
                present = now.change is not FileChange.DELETED
                change = FileChange.DELETED if not present else (
                    FileChange.MODIFIED if start_present else FileChange.ADDED)  # fmt: skip
                lines = self._line_counts(db, start.previous_hash, now.content_hash, old_present=start_present,
                                          new_present=present)  # fmt: skip
                files.append(RunFile(
                    path=path, change=change, start_present=start_present, start_hash=start.previous_hash,
                    present=present, content_hash=now.content_hash, size=now.size, binary=now.binary,
                    symlink=now.symlink,
                    added=lines[0] if lines else None, removed=lines[1] if lines else None,
                    versions=counts[path], last_at=entry.at, last_agent_id=entry.agent_id,
                ))  # fmt: skip
            last_at = from_text(rows[-1]["at"]) if rows else None
            return RunFileList(run_id=run_id, at=at, files=tuple(files), last_change_at=last_at,
                               next_change_at=_next_at(db, EntryKind.FILE_VERSION, stamp))  # fmt: skip

        return await self._read(sandbox, run_id, read)

    async def file_history(self, sandbox: str, run_id: str, path: str, *, at: datetime | None = None
                           ) -> RunFileHistory:  # fmt: skip
        """One file's versions in the run up to *at*, oldest first."""
        await self._run(sandbox, run_id)
        stamp = to_text(at) if at is not None else None

        def read(db: RunDb) -> RunFileHistory:
            rows = db.all(
                "SELECT * FROM entries WHERE kind = ? AND json_extract(payload_json, '$.path') = ? "
                "AND (? IS NULL OR at <= ?) ORDER BY at, seq",
                (EntryKind.FILE_VERSION.value, path, stamp, stamp),
            )
            versions = tuple(_entry(run_id, row) for row in rows)
            start = versions[0].payload if versions else None
            assert start is None or isinstance(start, FileVersionPayload)
            start_present = start is not None and start.change is not FileChange.ADDED
            return RunFileHistory(
                run_id=run_id, path=path, at=at, start_present=start_present,
                start_hash=start.previous_hash if start is not None else None, versions=versions,
            )  # fmt: skip

        return await self._read(sandbox, run_id, read)

    async def commits(self, sandbox: str, run_id: str, *, at: datetime | None = None) -> RunCommitList:
        """The commits observed in the run up to *at*, oldest first."""
        await self._run(sandbox, run_id)
        stamp = to_text(at) if at is not None else None

        def read(db: RunDb) -> RunCommitList:
            rows = db.all("SELECT * FROM entries WHERE kind = ? AND (? IS NULL OR at <= ?) ORDER BY at, seq",
                          (EntryKind.COMMIT.value, stamp, stamp))  # fmt: skip
            return RunCommitList(run_id=run_id, at=at, commits=tuple(_entry(run_id, row) for row in rows),
                                 next_at=_next_at(db, EntryKind.COMMIT, stamp))  # fmt: skip

        return await self._read(sandbox, run_id, read)

    async def graph(self, sandbox: str, run_id: str, *, at: datetime | None = None) -> RunGraph:
        """The agent graph at *at* (None: now): sessions and subagents started by then, with what each had done."""
        await self._run(sandbox, run_id)
        stamp = to_text(at) if at is not None else None
        until = "(? IS NULL OR at <= ?)"

        def read(db: RunDb) -> RunGraph:
            every = _agents(db)
            views = [v for v in every if at is None or v.started_at <= at]
            counts: dict[tuple[str, str], int] = {}
            for row in db.all(
                f"SELECT agent_id, kind, COUNT(*) AS n FROM entries WHERE kind IN (?, ?, ?) AND agent_id IS NOT NULL "
                f"AND {until} GROUP BY agent_id, kind",
                (EntryKind.FILE_VERSION.value, EntryKind.COMMIT.value, EntryKind.SECURITY_EVENT.value, stamp, stamp),
            ):  # fmt: skip
                counts[(row["agent_id"], row["kind"])] = int(row["n"])
            active = {row["agent_id"]: from_text(row["at"]) for row in db.all(
                f"SELECT agent_id, MAX(at) AS at FROM entries WHERE agent_id IS NOT NULL AND kind != ? AND {until} "
                "GROUP BY agent_id",  # a hook report is not the agent's own activity
                (EntryKind.HOOK_EVENT.value, stamp, stamp),
            )}  # fmt: skip
            prompts: dict[str, str] = {}  # the newest user message by then that is not a delivered subagent report
            for row in db.all(
                f"SELECT agent_id, json_extract(payload_json, '$.text') AS text FROM entries WHERE kind = ? "
                f"AND json_extract(payload_json, '$.role') = ? "
                f"AND json_extract(payload_json, '$.from_agent_id') IS NULL AND agent_id IS NOT NULL AND {until} "
                f"AND NOT COALESCE(json_extract(payload_json, '$.opaque'), 0) "
                f"ORDER BY at, seq",
                (EntryKind.MESSAGE.value, MessageRole.USER.value, stamp, stamp),
            ):  # fmt: skip
                prompts[row["agent_id"]] = row["text"]
            side = {v.parent_agent_id: v.agent_id for v in views if v.role is AgentRole.UTILITY and v.parent_agent_id}
            nodes = tuple(
                GraphAgent(
                    agent=v if at is None or v.ended_at is None or v.ended_at <= at else v.model_copy(
                        update={"ended_at": None}),
                    last_prompt=prompts.get(v.agent_id), last_active_at=active.get(v.agent_id),
                    file_versions=counts.get((v.agent_id, EntryKind.FILE_VERSION.value), 0),
                    commits=counts.get((v.agent_id, EntryKind.COMMIT.value), 0),
                    security_events=counts.get((v.agent_id, EntryKind.SECURITY_EVENT.value), 0),
                    side_agent_id=side.get(v.agent_id),
                )
                for v in views if v.role is not AgentRole.UTILITY
            )  # fmt: skip
            last = db.one(f"SELECT MAX(at) AS at FROM entries WHERE {until}", (stamp, stamp))
            following = None
            if at is not None:
                first = db.one("SELECT MIN(at) AS at FROM entries WHERE at > ?", (stamp,))
                times = [t for v in every for t in (v.started_at, v.ended_at) if t is not None and t > at]
                following = min([*times, *([from_text(first["at"])] if first is not None and first["at"] else [])],
                                default=None)  # fmt: skip
            return RunGraph(run_id=run_id, at=at, agents=nodes,
                            last_change_at=_opt(last["at"]) if last is not None else None,
                            next_change_at=following)  # fmt: skip

        return await self._read(sandbox, run_id, read)

    async def blob(self, sandbox: str, run_id: str, content_hash: str) -> RunBlob:
        await self._run(sandbox, run_id)
        data = await self._read(sandbox, run_id, lambda db: db.read_blob_bounded(content_hash, BLOB_VIEW_MAX_BYTES))
        if data is None:
            raise RunError("unknown_blob", "no content with that hash in this run")
        if isinstance(data, BlobTooLarge):  # recorded whole; only this view does not hold it
            raise RunError("blob_too_large", f"the content is larger than {BLOB_VIEW_MAX_BYTES} bytes, too large to "
                           "show here; it is stored whole in the run")  # fmt: skip
        try:
            return RunBlob(content_hash=content_hash, size=len(data), binary=False, text=data.decode("utf-8"))
        except UnicodeDecodeError:
            return RunBlob(content_hash=content_hash, size=len(data), binary=True,
                           base64=base64.b64encode(data).decode("ascii"))  # fmt: skip

    async def diff(self, sandbox: str, run_id: str, old_hash: str | None, new_hash: str | None) -> VersionDiff:
        await self._run(sandbox, run_id)

        limit = self.config.files.diff_input_max_bytes  # never hold more than a diff would read

        def read(db: RunDb) -> tuple[bytes | BlobTooLarge | None, bytes | BlobTooLarge | None]:
            old = db.read_blob_bounded(old_hash, limit) if old_hash else None
            new = db.read_blob_bounded(new_hash, limit) if new_hash else None
            if (old_hash and old is None) or (new_hash and new is None):
                raise RunError("unknown_blob", "no content with that hash in this run")
            return old, new

        old, new = await self._read(sandbox, run_id, read)
        if isinstance(old, BlobTooLarge) or isinstance(new, BlobTooLarge):  # too large to diff: no hunks
            return VersionDiff(run_id=run_id, old_hash=old_hash, new_hash=new_hash, binary=False, hunks=(),
                               truncated=True)  # fmt: skip
        binary, hunks, truncated = await asyncio.to_thread(diff_contents, old, new, limits=self.config.files)
        return VersionDiff(run_id=run_id, old_hash=old_hash, new_hash=new_hash, binary=binary, hunks=hunks,
                           truncated=truncated)  # fmt: skip


def _versions_until(db: RunDb, stamp: str | None) -> list[sqlite3.Row]:
    return db.all("SELECT * FROM entries WHERE kind = ? AND (? IS NULL OR at <= ?) ORDER BY at, seq",
                  (EntryKind.FILE_VERSION.value, stamp, stamp))  # fmt: skip


def _next_at(db: RunDb, kind: EntryKind, stamp: str | None) -> datetime | None:
    if stamp is None:
        return None
    row = db.one("SELECT at FROM entries WHERE kind = ? AND at > ? ORDER BY at, seq LIMIT 1", (kind.value, stamp))
    return from_text(row["at"]) if row is not None else None


def _entry(run_id: str, row: sqlite3.Row) -> TimelineEntry:
    head = json.dumps({"seq": row["seq"], "at": row["at"], "run_id": run_id, "agent_id": row["agent_id"],
                       "kind": row["kind"], "provenance": row["provenance"]})  # fmt: skip
    return TimelineEntry.model_validate_json(head[:-1] + ',"payload":' + row["payload_json"] + "}")


def _agents(db: RunDb) -> tuple[AgentView, ...]:
    views: list[AgentView] = []
    for row in db.all("SELECT * FROM agents ORDER BY started_at, agent_id"):
        views.append(AgentView(
            agent_id=row["agent_id"], session_id=row["session_id"], role=AgentRole(row["role"]),
            parent_agent_id=row["parent_agent_id"], parent_tool_use_id=row["parent_tool_use_id"],
            link=LinkProvenance(row["link"]), label=row["label"],
            harness=_harness(row["harness"]), started_at=from_text(row["started_at"]),
            ended_at=_opt(row["ended_at"]), result_tool_use_id=row["result_tool_use_id"],
            handback_tool_use_id=row["handback_tool_use_id"],
        ))  # fmt: skip
    # Hook-reported subagents. An Antigravity subagent's hooks were recorded on the agent of its cascade
    # (traffic.report_cascade_agent): that agent carries the report. Claude Code's SubagentStart/SubagentStop: fold
    # each into the first inferred subagent of its session with the same type that started within the window and has
    # no reported detail yet.
    by_id = {v.agent_id: i for i, v in enumerate(views)}
    reported = db.all(
        "SELECT * FROM entries WHERE provenance = ? AND kind IN (?, ?) ORDER BY seq",
        (Provenance.REPORTED.value, EntryKind.AGENT_STARTED.value, EntryKind.AGENT_ENDED.value),
    )
    ended: dict[str, datetime] = {}
    starts: list[TimelineEntry] = []
    for row in reported:
        entry = _entry("0" * 32, row)
        if entry.kind is EntryKind.AGENT_ENDED:
            ended[entry.payload.agent_id] = entry.at
        else:
            starts.append(entry)
    for entry in starts:
        payload = entry.payload
        assert payload.kind is EntryKind.AGENT_STARTED
        if payload.agent_id in by_id:
            own = by_id[payload.agent_id]
            views[own] = views[own].model_copy(update={"reported_agent_id": payload.reported_agent_id})
            continue
        match = next(
            (i for i, v in enumerate(views)
             if v.role is AgentRole.SUBAGENT and v.link is LinkProvenance.INFERRED and v.reported_type is None
             and v.reported_agent_id is None and v.session_id == payload.session_id
             and (payload.label is None or v.label == payload.label)
             and abs(v.started_at - entry.at) <= REPORTED_MATCH_WINDOW),
            None,
        )  # fmt: skip
        if match is not None:
            views[match] = views[match].model_copy(
                update={"reported_agent_id": payload.reported_agent_id, "reported_type": payload.label}
            )
            continue
        views.append(AgentView(
            agent_id=payload.agent_id, session_id=payload.session_id, role=AgentRole.SUBAGENT,
            parent_agent_id=payload.parent_agent_id, parent_tool_use_id=None, link=LinkProvenance.REPORTED,
            label=payload.label, harness=None, started_at=entry.at, ended_at=ended.get(payload.agent_id),
            result_tool_use_id=None, reported_agent_id=payload.reported_agent_id, reported_type=payload.label,
        ))  # fmt: skip
    return tuple(views)


def _harness(value: str | None) -> Harness | None:
    try:
        return Harness(value) if value else None
    except ValueError:
        return None
