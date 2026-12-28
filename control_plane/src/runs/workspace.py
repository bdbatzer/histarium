"""File versions and commits of a live run (operator process: it has the workspace mount and the dulwich worker).

``WorkspaceWatcher`` keeps the run's view of the workspace up to date:

- **Trigger.** inotify (``inotify.py``) on every directory of the workspace
  plus ``.git`` and ``.git/refs/heads``, where the kernel has it; otherwise a
  poll every ``POLL_INTERVAL``. With inotify a full rescan still runs every
  ``SAFETY_RESCAN`` (missed or overflowed events). A burst of events is
  debounced: the scan starts once the workspace was quiet for ``DEBOUNCE`` (at
  most ``MAX_WAIT`` after the first event). The scan thread adds the watches
  while the walk holds each directory open (through its descriptor, never by
  path; never on the event loop), up to the sandbox's fair share of the uid's
  watches (``inotify.WatchBudget``); a directory over that share, or one the
  kernel refuses, raises the ``workspace_watch_incomplete`` alarm for the
  sandbox, which then polls as well until every watch is in place.
- **Scan.** Every read goes through ``workspace_files/walk.py`` (no symlink
  followed, regular files only, at most ``walk.MAX_OPEN_DIRS`` directory
  descriptors). The walk yields paths in order and is compared, as it goes,
  with the run's stored file list read in the same order (``files``, one row at
  a time), so a scan holds neither listing whole. A
  path whose stat key (inode, size, mtime, ctime) is unchanged is unchanged;
  otherwise its content is read and hashed. Text content is redacted (the
  sandbox's secret rules plus token shapes) before it is hashed and stored;
  binary content is stored as is. Every version is stored with its content,
  however large: the scanning thread streams it into the run's blob store
  (``rundb.write_blob_stream``) before the entry naming it is queued, holding a
  file whole only up to ``IN_MEMORY_BYTES``; a larger one is read twice in
  chunks (is it UTF-8 text?, then redact and store), its text redacted as it
  streams (``Redactor.stream``: exactly what redacting it whole gives, holding
  only a bounded window, so no secret is missed at a piece boundary).
  A content that cannot be stored (a full recordings volume) raises the
  ``recording_failed`` alarm and that version is not recorded now; the file is
  read again on the next scan. A stored path the walk did not yield is deleted,
  unless it lies in a directory that could not be listed or could not be read
  itself (``Listing.gone``): one unlistable corner never stops deletions
  elsewhere. A listing with anything skipped (unreadable directories, names the
  API cannot carry) raises the ``workspace_listing_incomplete`` alarm with the
  counts; a name that is not UTF-8 is recorded under an escaped path.
- **First scan of a run.** The workspace's state at the start is stored (the
  content of every file, the commit ids already there) without timeline
  entries, so the first change of a file has a ``previous_hash`` to diff with.
- **Attribution.** A version is attributed (``inferred``) to the agent whose
  Write, Edit or apply_patch call named the path within ``ATTRIBUTION_WINDOW``
  before the change was seen (``tool_paths``, written by the sandbox-facing
  process); failing that, to the agent whose shell call (Bash, shell,
  exec_command, the commands of a Codex code-mode script) in the window names
  the path in its command text (``shell_calls``), closest in time first;
  otherwise it is unattributed. The path must stand as a whole path in the
  command (``names_path``: ``a.txt`` is not named by ``data.txt`` or
  ``sub/a.txt``; ``/workspace/a.txt`` and ``./a.txt`` name it). A commit is
  attributed the same way to the closest shell call that runs ``git commit``
  (``runs_git_commit``: the words ``git``, its options, ``commit``, so a shell
  line, ``git -C dir commit`` or ``['git', 'commit', ...]`` from a script).
- **Commits.** Each scan compares a fingerprint of ``.git/HEAD``, its ref and
  ``packed-refs``; when it changes, the commit log is read with the confined
  dulwich worker (``workspace_files/gitlog.py``, never ``git``), in a task and
  on a thread of its own, outside the file-scan lock. The run's first
  observation notes HEAD's commit (what is there at the start is not new; with
  no repository or no commit yet, nothing is known, so a repository made during
  the run has every commit recorded). Every later one walks from HEAD, newest
  first, every commit reachable from it and from none of the run's commits,
  however many: each arrives in bounded pieces, its author and message redacted
  as they stream (``Redactor.stream``) and stored whole in the blob store when
  longer than ``COMMIT_TEXT_PREVIEW_CHARS`` (the entry keeps the start), and is
  staged in the run's database (``commit_staging``, in batches, with
  backpressure). A walk that fails part way (the worker's memory, CPU or time
  limit) keeps what it staged and next time walks from the parents it has not
  seen, so a huge history still progresses. When the walk is complete the
  staged commits become ``commit`` entries, oldest first, in batches: Histarium's
  observation time is the entry's ``at``; date, author and message are what the
  commit claims. A log that cannot be read (a hostile repository, a full jobs
  filesystem) raises the ``commit_log_unavailable`` system alarm for the
  sandbox; it is read again on later scans, waiting ``COMMIT_RETRY_MIN`` seconds,
  doubling up to ``COMMIT_RETRY_MAX``, so a failing repository is not copied
  on every scan. On stop whatever is staged is recorded.

All writes go through the run recorder's queue thread; the known state is
mirrored in the run's ``files`` and ``commits`` tables, so a restarted operator
process continues where it stopped. A scan never holds a whole workspace's
content: it hands the versions to the recorder in batches of at most
``BATCH_BYTES`` (or ``BATCH_VERSIONS``) as it reads them, and the recorder makes
the scanning thread wait while too much file content is queued
(``RunRecorder.submit_waiting``). Nothing is skipped or truncated for it.

File scans run one at a time under ``_lock`` on the watcher's own scan thread, commit reads under
``_commit_lock`` on its own commit thread, so one sandbox's slow scan never takes threads another sandbox (or
the rest of the operator) needs. A worker thread always finishes while its lock is held, even when the watching
task is cancelled (``_in_thread``): the thread queues batches as it goes, so ``stop()`` sets ``_stopping``,
cancels the task, waits for any scan in flight to hand over its last batch, and only then runs the final scan
and the final commit read. So no change is skipped by the final scan and no batch arrives after the run is
sealed. A scan or commit read that fails unexpectedly raises the ``recording_failed`` alarm (and is logged).
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import enum
import json
import logging
import os
import re
import sqlite3
import stat as stat_mod
import string
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from shared_data.git_worker import GitCommitStart
from shared_data.operator_api import FileChange, SystemAlarmKind
from shared_data.runs import COMMIT_TEXT_PREVIEW_CHARS, CommitPayload, FileVersionPayload, LinkProvenance, Provenance

from ..clock import to_text, utc_now
from ..config import ControlPlaneConfig
from ..security.redaction import Redactor, StreamRedaction
from ..system_alarms import SystemAlarms
from ..workspace_files import gitlog
from ..workspace_files.walk import (
    BINARY_SNIFF_BYTES,
    DIR_FLAGS,
    READ_CHUNK,
    Entry,
    EntryKind,
    Listing,
    StatKey,
    Walk,
    WorkspaceReadError,
    looks_binary,
    lstat_path,
    open_parent,
    open_regular_file,
    open_workspace,
    read_bounded,
    read_file,
)
from .inotify import IN_IGNORED, Inotify, InotifyLimit, WatchBudget
from .recorder import RunRecorder
from .rundb import BlobWriter, RunDb, run_dir, write_blob_stream

logger = logging.getLogger(__name__)

POLL_INTERVAL = 1.0
SAFETY_RESCAN = 30.0
DEBOUNCE = 0.3
MAX_WAIT = 2.0
ATTRIBUTION_WINDOW = timedelta(seconds=30)
COMMIT_BATCH = 200  # commits staged, or turned into entries, per recorder job
COMMIT_BATCH_BYTES = 8 * 1024 * 1024  # staged commit text per recorder job (one commit may exceed it alone)
COMMIT_RETRY_MIN = 5.0  # seconds before a failed commit read is tried again, doubling
COMMIT_RETRY_MAX = 300.0
BATCH_BYTES = 16 * 1024 * 1024  # file content handed to the recorder at once (one version may exceed it alone)
BATCH_VERSIONS = 2000
VERSION_OVERHEAD = 512  # bytes charged per version or refreshed path besides its path
IN_MEMORY_BYTES = 8 * 1024 * 1024  # a file up to this size is read whole; a larger one is streamed in chunks


@dataclass(frozen=True)
class Known:
    kind: str  # "file" or "symlink"
    key: tuple[int, ...]
    sha256: str | None
    size: int
    binary: bool
    link: str | None = None


@dataclass(frozen=True)
class _Version:
    path: str
    change: FileChange
    known: Known | None  # None for a deletion
    previous: Known | None


@dataclass
class _Batch:
    """Part of one scan's result, handed to the recorder once it holds ``BATCH_BYTES`` or ``BATCH_VERSIONS``."""

    versions: list[_Version] = field(default_factory=list)
    refreshed: list[tuple[str, Known]] = field(default_factory=list)  # same content, new stat key
    cost: int = 0  # bytes it holds (charged to the recorder until written)

    def add_version(self, version: _Version) -> None:
        self.versions.append(version)
        self.cost += VERSION_OVERHEAD + len(version.path)  # its content is already in the blob store

    def add_refreshed(self, path: str, known: Known) -> None:
        self.refreshed.append((path, known))
        self.cost += VERSION_OVERHEAD + len(path)

    @property
    def full(self) -> bool:
        return self.cost >= BATCH_BYTES or len(self.versions) + len(self.refreshed) >= BATCH_VERSIONS


def _stored_files(db: RunDb) -> Iterator[tuple[str, Known]]:
    """The run's stored file list, one row at a time, in path order (as ``walk.Walk`` yields it)."""
    for r in db.conn.execute("SELECT * FROM files ORDER BY path"):
        yield r["path"], Known(r["kind"], tuple(json.loads(r["key_json"])), r["sha256"], r["size"], bool(r["binary"]),
                               r["link"])  # fmt: skip


def _upsert(cur: sqlite3.Cursor, path: str, known: Known) -> None:
    cur.execute(
        "INSERT OR REPLACE INTO files (path, kind, sha256, size, key_json, binary, link) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (path, known.kind, known.sha256, known.size, json.dumps(list(known.key)), int(known.binary), known.link),
    )


class WorkspaceWatcher:
    def __init__(
        self,
        config: ControlPlaneConfig,
        recorder: RunRecorder,
        *,
        sandbox: str,
        run_id: str,
        folder: str,
        redact: Redactor,
        alarms: SystemAlarms,
        watch_budget: WatchBudget,
        exclude: frozenset[str] = frozenset(),
        poll_interval: float = POLL_INTERVAL,
        debounce: float = DEBOUNCE,
        use_inotify: bool = True,
    ) -> None:
        self.config = config
        self.recorder = recorder
        self.sandbox = sandbox
        self.run_id = run_id
        self.folder = folder
        self.redact = redact
        self.alarms = alarms
        self.exclude = exclude  # recording.exclude: paths the walk skips (neither recorded nor watched)
        self._commit_baseline = False  # the run's first commit observation (HEAD at the start) is stored
        self._staged = False  # a walk is under way: commit_staging holds commits not yet recorded
        self._refs_seen: str | None = None  # the refs fingerprint of the latest file scan
        self._commit_lock = asyncio.Lock()
        self._commit_task: asyncio.Task[None] | None = None
        self._commit_retry_at = 0.0  # time.monotonic() before which a failed read is not tried again
        self._commit_failures = 0
        self._progressed = False  # the current read staged new commits
        self._scan_thread = ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"histarium-scan-{sandbox}")
        self._commit_thread = ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"histarium-commits-{sandbox}")
        self.limits = config.files
        self._poll = poll_interval
        self._debounce = debounce
        self._use_inotify = use_inotify
        self._initialized: bool | None = None  # None: not loaded from the run's database yet
        self._refs: str | None = None  # the refs fingerprint of the last complete commit observation
        self._trigger = asyncio.Event()
        self._inotify: Inotify | None = None
        self._wds: dict[int, bytes] = {}  # watch -> the directory's real relative path
        self._watched: set[bytes] = set()
        self._watch_lock = threading.Lock()  # the scan thread adds watches; the event loop reads events
        self._watches_missing = False  # a watch refused or over the share: poll too until every one is in place
        self._budget = watch_budget
        self._watch_counts = [0, 0, 0]  # this scan's watches: added, refused by the kernel, over the share
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()
        self._stopping = False
        self.scans = 0

    # -- lifecycle -------------------------------------------------------------------------------

    def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._budget.join(self)
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        """Stop watching, wait for a scan in flight, then scan once more and read the commits once more, so the
        last changes are in; whatever commits are staged are recorded."""
        self._stopping = True
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
        try:
            await self.scan()
        except Exception:
            self._scan_failed("final workspace scan")
        if self._commit_task is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._commit_task
        try:
            await self._observe(final=True)
        except Exception:
            self._scan_failed("final commit read")
        self._scan_thread.shutdown(wait=False)
        self._commit_thread.shutdown(wait=False)
        self._budget.leave(self)
        if self._inotify is not None:
            with contextlib.suppress(Exception):
                asyncio.get_running_loop().remove_reader(self._inotify.fd)
            self._inotify.close()
            self._inotify = None

    async def _run(self) -> None:
        if self._use_inotify:
            self._inotify = Inotify.create()
        if self._inotify is not None:
            asyncio.get_running_loop().add_reader(self._inotify.fd, self._on_events)
        try:
            await self._load()
            await self.scan()
        except Exception:
            self._scan_failed("first workspace scan")
        loop = asyncio.get_running_loop()
        while True:
            idle = SAFETY_RESCAN if self._inotify is not None and not self._watches_missing else self._poll
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._trigger.wait(), idle)
            if self._trigger.is_set():  # debounce a burst
                first = loop.time()
                while loop.time() - first < MAX_WAIT:
                    self._trigger.clear()
                    await asyncio.sleep(self._debounce)
                    if not self._trigger.is_set():
                        break
            self._trigger.clear()
            if self._stopping:
                return
            try:
                await self.scan()
            except Exception:
                self._scan_failed("workspace scan")

    def _scan_failed(self, what: str) -> None:
        """An unexpected failure (a bug, a redaction pattern that cannot stream): changes may be missing from the
        run until a later scan succeeds, so it raises the ``recording_failed`` alarm, never only a log line."""
        logger.exception("%s of %s failed", what, self.sandbox)
        self.recorder.record_failure(self.sandbox, f"a {what} failed")

    # -- inotify -------------------------------------------------------------------------------

    def _on_events(self) -> None:
        """On the event loop: note what the kernel reports and trigger a scan (new directories get their watches
        from that scan's thread)."""
        if self._inotify is None:
            return
        for event in self._inotify.read():
            if event.mask & IN_IGNORED:
                with self._watch_lock:
                    path = self._wds.pop(event.wd, None)
                    if path is not None:
                        self._watched.discard(path)
        self._trigger.set()

    def _watch_dir(self, dir_fd: int, rel: bytes) -> None:
        """On the scan thread, while the walk holds the directory open: watch it through its descriptor, if this
        sandbox's share of the watches allows."""
        if self._inotify is None:
            return
        with self._watch_lock:
            if rel in self._watched:
                return
            over = len(self._watched) >= self._budget.share()
        if over:
            self._watch_counts[2] += 1
            return
        try:
            wd = self._inotify.add_dir(dir_fd)
        except InotifyLimit:
            self._watch_counts[1] += 1
            return
        if wd is not None:
            self._watch_counts[0] += 1
            with self._watch_lock:
                self._wds[wd] = rel
                self._watched.add(rel)

    def _watch_git(self, fd: int) -> None:
        """Watch ``.git``, ``.git/refs`` and ``.git/refs/heads`` (the walk skips ``.git``), each opened without
        following a symlink."""
        current = os.dup(fd)
        try:
            for rel in (b".git", b".git/refs", b".git/refs/heads"):
                try:
                    nxt = os.open(rel.rsplit(b"/", 1)[-1], DIR_FLAGS, dir_fd=current)
                except OSError:
                    return
                os.close(current)
                current = nxt
                self._watch_dir(current, rel)
        finally:
            os.close(current)

    def _report_watches(self) -> None:
        """After a scan: rescan if new watches were added (a change may predate them); alarm if any are missing."""
        added, refused, over = self._watch_counts
        self._watch_counts = [0, 0, 0]
        if added and self._loop is not None:
            self._loop.call_soon_threadsafe(self._trigger.set)
        self._watches_missing = bool(refused or over)
        if not self._watches_missing:
            self.alarms.clear(SystemAlarmKind.WORKSPACE_WATCH_INCOMPLETE, self.sandbox)
            return
        logger.error("%d directories of %s are not watched: %d refused by the kernel, %d over its share of %d",
                     refused + over, self.sandbox, refused, over, self._budget.share())  # fmt: skip
        why = ("the kernel's inotify watches are used up (raise fs.inotify.max_user_watches)" if refused else
               f"it is over its share of the inotify watches ({self._budget.share()} per sandbox)")  # fmt: skip
        self.alarms.raise_alarm(
            SystemAlarmKind.WORKSPACE_WATCH_INCOMPLETE, self.sandbox,
            f"{refused + over} directories of {self.sandbox} are not watched: {why}. Histarium polls the workspace "
            "every second until it can watch them all.",
        )  # fmt: skip

    # -- scanning ----------------------------------------------------------------------------------

    async def _load(self) -> None:
        root = run_dir(self.config.runs_dir, self.sandbox, self.run_id)

        def load() -> tuple[bool, bool, bool]:
            db = RunDb.open(root)
            try:
                staged = db.one("SELECT 1 FROM commit_staging LIMIT 1") is not None
                return db.meta("files_initialized") is not None, db.meta("commits_initialized") is not None, staged
            finally:
                db.close()

        self._initialized, self._commit_baseline, self._staged = await self._in_thread(self._scan_thread, load)

    async def scan(self) -> None:
        """Scan the files (under the file lock), then start a commit read if the refs changed (its own task)."""
        async with self._lock:
            await self._scan_locked()
        self._want_commits()

    @staticmethod
    async def _in_thread[R](executor: ThreadPoolExecutor, fn: Callable[..., R], *args: object) -> R:
        """Run *fn* on the watcher's *executor* thread; if the caller is cancelled meanwhile, wait for the thread
        to finish first (it queues batches), so the lock is held until it has."""
        work = asyncio.get_running_loop().run_in_executor(executor, fn, *args)
        try:
            return await asyncio.shield(work)
        except asyncio.CancelledError:
            with contextlib.suppress(Exception):
                await work
            raise

    async def _scan_locked(self) -> None:
        if self._initialized is None:
            await self._load()
        initial = not self._initialized
        at = utc_now()
        self._refs_seen = await self._in_thread(self._scan_thread, self._scan_workspace, at, initial)
        self.scans += 1
        self._initialized = True

    def _in_workspace[T](self, fn: Callable[[int], T]) -> T:
        fd = open_workspace(self.config.workspace_root, self.folder)
        try:
            return fn(fd)
        finally:
            os.close(fd)

    def _scan_workspace(self, at: datetime, initial: bool) -> str:
        """Record what changed (on the scan thread, in batches), watch the directories listed and return the refs
        fingerprint."""

        def scan(fd: int) -> str:
            listing = self._diff(fd, at=at, initial=initial)
            self._report(listing)
            self._watch_git(fd)
            self._report_watches()
            return _refs_fingerprint(fd)

        return self._in_workspace(scan)

    def _report(self, listing: Listing) -> None:
        if listing.complete:
            self.alarms.clear(SystemAlarmKind.WORKSPACE_LISTING_INCOMPLETE, self.sandbox)
            return
        logger.error("the listing of %s is incomplete: %d unreadable (%s), %d paths too long, %d escaped names "
                     "colliding", self.sandbox, listing.unreadable, ", ".join(sorted(listing.unlisted)[:20]),
                     listing.too_long, listing.collided)  # fmt: skip
        self.alarms.raise_alarm(
            SystemAlarmKind.WORKSPACE_LISTING_INCOMPLETE, self.sandbox,
            f"The workspace of {self.sandbox} could not be listed whole: {listing.unreadable} unreadable entries or "
            f"directories, {listing.too_long} paths too long to name, {listing.collided} names that clash once "
            "escaped. Their changes are not recorded and nothing in them is taken as deleted; the operator's log "
            "names the directories.",
        )  # fmt: skip

    def _diff(self, fd: int, *, at: datetime, initial: bool) -> Listing:
        """Compare the walk with the stored file list, both in path order, one path at a time, and queue what
        changed in batches; wait until every batch is written (the next scan reads the list they update)."""
        root = run_dir(self.config.runs_dir, self.sandbox, self.run_id)
        walk = Walk(fd, skip_paths=self.exclude, on_dir=self._watch_dir)
        batch = _Batch()
        last: Future[None] | None = None

        def flush(*, final: bool) -> None:
            nonlocal batch, last
            last = self._submit_versions(batch, at=at, initial=initial, last=final) or last
            batch = _Batch()

        def missing(path: str, old: Known) -> None:
            if walk.listing.gone(path):
                batch.add_version(_Version(path, FileChange.DELETED, None, old))
                if batch.full:
                    flush(final=False)

        db = RunDb.open(root)
        try:
            stored = _stored_files(db)
            pending = next(stored, None)
            for entry in walk:
                while pending is not None and pending[0] < entry.path:
                    missing(*pending)
                    pending = next(stored, None)
                old = None
                if pending is not None and pending[0] == entry.path:
                    old = pending[1]
                    pending = next(stored, None)
                kind = "symlink" if entry.kind is EntryKind.SYMLINK else "file"
                if old is not None and old.kind == kind and old.key == tuple(entry.key.as_list()):
                    continue
                known = self._read(fd, entry, kind)
                if known is None:
                    continue
                if old is not None and old.kind == known.kind and old.sha256 is not None and old.sha256 == known.sha256:
                    batch.add_refreshed(entry.path, known)
                else:
                    change = FileChange.ADDED if old is None else FileChange.MODIFIED
                    batch.add_version(_Version(entry.path, change, known, old))
                if batch.full:  # waits while the recorder holds too much file content (backpressure)
                    flush(final=False)
            while pending is not None:
                missing(*pending)
                pending = next(stored, None)
        finally:
            db.close()
        flush(final=True)
        if last is not None:
            last.result()
        return walk.listing

    def _read(self, fd: int, entry: Entry, kind: str) -> Known | None:
        """Store the path's current content in the run's blob store and describe it; None if it is gone or not
        readable now, or its content could not be stored (then the alarm is raised and the next scan reads it)."""
        root = run_dir(self.config.runs_dir, self.sandbox, self.run_id)
        path, where = entry.path, entry.location
        if kind == "symlink":
            st = lstat_path(fd, where)
            if st is None or not stat_mod.S_ISLNK(st.st_mode):
                return None
            data = self.redact(entry.link or "").encode("utf-8", errors="surrogateescape")
            stored = self._store(root, path, [data])
            if stored is None:
                return None
            return Known("symlink", tuple(StatKey.of(st).as_list()), stored[0], stored[1], False, entry.link)
        try:
            parent, name = open_parent(fd, where)
            try:
                file_fd, st = open_regular_file(parent, name)
            finally:
                os.close(parent)
        except WorkspaceReadError:
            return None
        try:
            key = tuple(StatKey.of(st).as_list())
            data, more = read_bounded(file_fd, IN_MEMORY_BYTES)
            if not more:  # read whole
                binary = looks_binary(data, truncated=False)
                content = [data if binary else self.redact(data.decode("utf-8")).encode("utf-8")]
                stored = self._store(root, path, content)
            else:  # larger: twice in chunks, never whole
                binary = _streamed_binary(file_fd)
                os.lseek(file_fd, 0, os.SEEK_SET)
                chunks = _file_chunks(file_fd)
                stored = self._store(root, path, chunks if binary else _redacted_text(chunks, self.redact))
        except (OSError, UnicodeDecodeError):  # vanished or rewritten while read: the next scan reads it again
            return None
        finally:
            os.close(file_fd)
        if stored is None:
            return None
        return Known("file", key, stored[0], stored[1], binary)

    def _store(self, root: Path, path: str, chunks: Iterable[bytes]) -> tuple[str, int] | None:
        try:
            return write_blob_stream(root, chunks)
        except WorkspaceReadError:  # the workspace file, not the blob store: handled by the caller
            raise
        except OSError as exc:
            self.recorder.record_failure(self.sandbox, "a file version's content could not be stored")
            logger.error("the content of %s in %s could not be stored: %s", path, self.sandbox, exc)
            return None

    def _submit_versions(self, scan: _Batch, *, at: datetime, initial: bool, last: bool) -> Future[None] | None:
        """Queue one batch (on the scanning thread; blocks while the recorder is full). The last batch of a run's
        first scan marks the start state as stored."""
        if not scan.versions and not scan.refreshed and not (initial and last):
            return None
        stamp = to_text(at)
        since = to_text(at - ATTRIBUTION_WINDOW)

        def job(db: RunDb) -> None:  # every version's content is already stored: an entry never names a missing blob
            with db.write() as cur:
                for path, known in scan.refreshed:
                    _upsert(cur, path, known)
                for version in scan.versions:
                    if version.known is None:
                        cur.execute("DELETE FROM files WHERE path = ?", (version.path,))
                    else:
                        _upsert(cur, version.path, version.known)
                    if not initial:
                        _append_version(cur, version, stamp=stamp, since=since)
                if initial and last:
                    cur.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('files_initialized', ?)", (stamp,))

        return self.recorder.submit_waiting(self.sandbox, self.run_id, job, scan.cost)

    # -- commits ----------------------------------------------------------------------------------

    def _want_commits(self) -> None:
        """Start a commit read (a task of its own) if the refs changed or a walk is under way and none runs."""
        if self._stopping or not (self._refs_seen != self._refs or self._staged):
            return
        if self._commit_task is None or self._commit_task.done():
            self._commit_task = asyncio.create_task(self._observe())

    async def _observe(self, *, final: bool = False) -> None:
        """Read the commit log until it is observed for the latest refs, a read fails or a retry must wait."""
        async with self._commit_lock:
            while final or self._refs_seen != self._refs or self._staged:
                if not final and time.monotonic() < self._commit_retry_at:
                    return
                refs = self._refs_seen
                try:
                    outcome = await self._in_thread(self._commit_thread, self._observe_commits, utc_now(), final)
                except Exception:
                    self._scan_failed("commit read")
                    return
                if outcome is _Read.OBSERVED:
                    self._refs = refs
                if final or outcome is _Read.FAILED:
                    return  # (PROGRESSED: failed part way, but the walk advanced: go on at once)

    def _observe_commits(self, at: datetime, final: bool) -> _Read:
        """One commit read (on the commit thread)."""
        resumed = self._staged
        self._progressed = False
        try:
            head = self._read_commits()
        except gitlog.GitLogUnavailable as exc:
            if str(exc) != gitlog.NO_REPOSITORY:
                return self._unavailable(str(exc), final=final, at=at)
            head = None  # none yet: every commit of one made later in the run is new
        except (OSError, _StagingFailed) as exc:  # a full jobs filesystem, a blob that could not be stored
            return self._unavailable(f"{type(exc).__name__}: {exc}", final=final, at=at)
        if not self._commit_baseline:
            self._submit_baseline(head, at=at)
        elif self._staged:
            self._record_staged(at)  # the walk is complete
        self._commit_failures, self._commit_retry_at = 0, 0.0
        self.alarms.clear(SystemAlarmKind.COMMIT_LOG_UNAVAILABLE, self.sandbox)
        return _Read.RESUMED if resumed else _Read.OBSERVED  # a resumed walk ended where HEAD was: read again

    def _unavailable(self, reason: str, *, final: bool, at: datetime) -> _Read:
        if self._progressed:  # it staged new commits before it failed: the walk advances, go on at once
            self._commit_failures, self._commit_retry_at = 0, 0.0
        else:
            self._commit_failures += 1
            wait = min(COMMIT_RETRY_MAX, COMMIT_RETRY_MIN * 2 ** (self._commit_failures - 1))
            self._commit_retry_at = time.monotonic() + wait
        logger.error("the commit log of %s could not be read: %s", self.sandbox, reason)
        self.alarms.raise_alarm(
            SystemAlarmKind.COMMIT_LOG_UNAVAILABLE, self.sandbox,
            f"The commit log of {self.sandbox} could not be read, so its new commits are not recorded yet. Histarium "
            "reads it again on later scans; the reason is in the operator's log (python3 -m deploy logs operator).",
        )  # fmt: skip
        if final and self._staged:
            self._record_staged(at)  # the run ends: what was staged is recorded, the rest stays unseen
        return _Read.PROGRESSED if self._progressed else _Read.FAILED

    def _read_commits(self) -> str | None:
        """Ask the git worker for HEAD (the first observation) or the walk, from HEAD or, when a walk stopped part
        way, from the parents it had not reached; stage what arrives (kept even when the read then fails)."""
        root = run_dir(self.config.runs_dir, self.sandbox, self.run_id)

        def read(known: Iterable[str] | None, start: Iterable[str], staged: Iterable[str],
                 sink: _CommitSink) -> str | None:  # fmt: skip
            return self._in_workspace(lambda fd: gitlog.read_commits(
                fd, jobs_dir=self.config.gitlog_jobs_dir, socket_path=self.config.gitlog_socket,
                worker_uid=self.config.uids.gitlog, limits=self.limits, known=known, start=start, staged=staged,
                sink=sink))

        if not self._commit_baseline:
            return read(None, (), (), _CommitSink(self, root))
        db = RunDb.open(root)
        try:
            start = [r["parent"] for r in db.all(_FRONTIER)] if self._staged else []
            if self._staged and not start:  # every staged commit's parents are known or staged: nothing left
                return None
            sink = _CommitSink(self, root)
            known = (r["commit_id"] for r in db.conn.execute("SELECT commit_id FROM commits"))
            staged = (r["commit_id"] for r in db.conn.execute("SELECT commit_id FROM commit_staging")) if start else ()
            try:
                return read(known, start, staged, sink)
            finally:
                if sink.flush():  # what arrived is real, even when the read then failed: the walk goes on from it
                    self._staged = self._progressed = True
        finally:
            db.close()

    def _submit_baseline(self, head: str | None, *, at: datetime) -> None:
        """The run's first observation: HEAD's commit is known (no entry), and later observations walk to it."""
        self._commit_baseline = True
        stamp = to_text(at)

        def job(db: RunDb) -> None:
            with db.write() as cur:
                if head is not None:
                    cur.execute("INSERT OR IGNORE INTO commits (commit_id) VALUES (?)", (head,))
                cur.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('commits_initialized', ?)", (stamp,))

        self.recorder.submit_waiting(self.sandbox, self.run_id, job, VERSION_OVERHEAD).result()

    def _record_staged(self, at: datetime) -> None:
        """Turn the staged commits into ``commit`` entries, oldest first, a batch per recorder job, and empty the
        staging tables (blocks this thread until written)."""
        stamp = to_text(at)
        since = to_text(at - ATTRIBUTION_WINDOW)
        while True:
            moved = [0]

            def job(db: RunDb, moved: list[int] = moved) -> None:
                with db.write() as cur:
                    rows = cur.execute("SELECT seq, commit_id, payload_json FROM commit_staging ORDER BY seq DESC "
                                       "LIMIT ?", (COMMIT_BATCH,)).fetchall()  # fmt: skip
                    shell = _shell_call(cur, runs_git_commit, since=since, stamp=stamp) if rows else None
                    for row in rows:
                        cur.execute("DELETE FROM commit_staging WHERE seq = ?", (row["seq"],))
                        if not cur.execute("INSERT OR IGNORE INTO commits (commit_id) VALUES (?)",
                                           (row["commit_id"],)).rowcount:  # fmt: skip
                            continue
                        payload = CommitPayload.model_validate_json(row["payload_json"])
                        if shell is not None:
                            payload = payload.model_copy(update={"agent_id": shell[0], "tool_use_id": shell[1],
                                                                 "attribution": LinkProvenance.INFERRED})  # fmt: skip
                        RunDb.append(cur, at=stamp, agent_id=payload.agent_id, provenance=Provenance.OBSERVED.value,
                                     payload=payload)  # fmt: skip
                    if not rows:
                        cur.execute("DELETE FROM commit_staging_parents")
                    moved[0] = len(rows)

            self.recorder.submit_waiting(self.sandbox, self.run_id, job, VERSION_OVERHEAD).result()  # holds no text
            if not moved[0]:
                break
        self._staged = False


_FRONTIER = ("SELECT DISTINCT p.parent FROM commit_staging_parents p "
             "JOIN commit_staging s ON s.commit_id = p.commit_id "
             "WHERE p.parent NOT IN (SELECT commit_id FROM commit_staging) "
             "AND p.parent NOT IN (SELECT commit_id FROM commits)")  # where a walk that stopped part way goes on


class _Read(enum.Enum):
    OBSERVED = "observed"  # the log as of the refs the read began with is recorded
    RESUMED = "resumed"  # a walk that had stopped part way is complete; HEAD may have moved since: read again
    FAILED = "failed"
    PROGRESSED = "progressed"  # failed part way, after staging new commits


class _StagingFailed(Exception):
    """A commit's text could not be stored in the run's blob store (the recordings filesystem)."""


class _Text:
    """One commit text (author or message), redacted as it streams: whole in memory up to
    ``COMMIT_TEXT_PREVIEW_CHARS``, beyond that streamed into a blob with only the start kept."""

    def __init__(self, stream: StreamRedaction, root: Path) -> None:
        self._stream, self._root = stream, root
        self._start: list[str] = []
        self._held = 0
        self._blob: BlobWriter | None = None

    def feed(self, text: str) -> None:
        self._out(self._stream.feed(text))

    def _out(self, text: str) -> None:
        if not text:
            return
        if self._blob is None:
            self._start.append(text)
            self._held += len(text)
            if self._held <= COMMIT_TEXT_PREVIEW_CHARS:
                return
            whole = "".join(self._start)
            self._start, self._held = [whole[:COMMIT_TEXT_PREVIEW_CHARS]], COMMIT_TEXT_PREVIEW_CHARS
            self._blob = BlobWriter(self._root)
            text = whole
        self._blob.write(text.encode("utf-8"))

    def finish(self) -> tuple[str, str | None, int | None]:
        """``(text or its start, blob hash, size in bytes)``."""
        self._out(self._stream.finish())
        if self._blob is None:
            return "".join(self._start), None, None
        sha256, size = self._blob.finish()
        return self._start[0], sha256, size

    def abort(self) -> None:
        if self._blob is not None:
            self._blob.abort()


class _CommitSink:
    """Receives the git worker's commits (``gitlog.CommitSink``) and stages them in the run's database, a batch
    per recorder job (on the commit thread; blocks while the recorder holds too much)."""

    def __init__(self, watcher: WorkspaceWatcher, root: Path) -> None:
        self._watcher, self._root = watcher, root
        self._commit: GitCommitStart | None = None
        self._texts: dict[str, _Text] = {}
        self._rows: list[tuple[str, str]] = []  # (commit id, payload JSON)
        self._parents: list[tuple[str, str]] = []  # (commit id, parent id)
        self._cost = 0
        self._pending: list[Future[None]] = []  # batches not written yet
        self._staged = False

    def begin(self, commit: GitCommitStart) -> None:
        self._commit = commit
        redact = self._watcher.redact
        self._texts = {"author": _Text(redact.stream(), self._root), "message": _Text(redact.stream(), self._root)}

    def parents(self, ids: tuple[str, ...]) -> None:
        assert self._commit is not None
        self._parents += [(self._commit.id, parent) for parent in ids]
        self._cost += len(ids) * 100
        if len(self._parents) >= COMMIT_BATCH * 16:
            self._submit()

    def author(self, text: str) -> None:
        self._feed("author", text)

    def message(self, text: str) -> None:
        self._feed("message", text)

    def _feed(self, name: str, text: str) -> None:
        try:
            self._texts[name].feed(text)
        except OSError as exc:
            self._abort()
            raise _StagingFailed(str(exc)) from None

    def end(self) -> None:
        assert self._commit is not None
        try:
            author, author_hash, author_size = self._texts["author"].finish()
            message, message_hash, message_size = self._texts["message"].finish()
        except OSError as exc:
            self._abort()
            raise _StagingFailed(str(exc)) from None
        payload = CommitPayload(commit_id=self._commit.id, claimed_at=gitlog.commit_time(self._commit), author=author,
                                message=message, author_hash=author_hash, author_size=author_size,
                                message_hash=message_hash, message_size=message_size)  # fmt: skip
        self._rows.append((self._commit.id, payload.model_dump_json()))
        self._cost += VERSION_OVERHEAD + len(author) + len(message)
        self._commit = None
        if len(self._rows) >= COMMIT_BATCH or self._cost >= COMMIT_BATCH_BYTES:
            self._submit()

    def _abort(self) -> None:
        self._watcher.recorder.record_failure(self._watcher.sandbox, "a commit's text could not be stored")
        for text in self._texts.values():
            text.abort()

    def _submit(self) -> None:
        rows, parents, cost = self._rows, self._parents, self._cost
        self._rows, self._parents, self._cost = [], [], 0

        def job(db: RunDb) -> None:
            with db.write() as cur:
                cur.executemany("INSERT OR IGNORE INTO commit_staging (commit_id, payload_json) VALUES (?, ?)", rows)
                cur.executemany("INSERT OR IGNORE INTO commit_staging_parents (commit_id, parent) VALUES (?, ?)",
                                parents)  # fmt: skip

        self._pending = [future for future in self._pending if not future.done()]
        self._pending.append(self._watcher.recorder.submit_waiting(self._watcher.sandbox, self._watcher.run_id, job,
                                                                   cost))  # fmt: skip
        self._staged = True

    def flush(self) -> bool:
        """Stage what is left and wait until every batch is written; True if anything was staged."""
        if self._rows or self._parents:
            self._submit()
        for future in self._pending:
            future.result()
        return self._staged


_NAME_CHARS = frozenset(string.ascii_letters + string.digits + "_-.")
_PATH_CHARS = _NAME_CHARS | {"/"}
_COMMAND_WORD_SPLIT = re.compile(r"[\s'\"`,;&|()\[\]{}]+")
_GIT_OPTIONS_WITH_VALUE = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace"})


def names_path(command: str, path: str) -> bool:
    """Whether a shell command's text names the workspace file *path* as a whole path (see the module docstring)."""
    start = command.find(path)
    while start != -1:
        before, after = command[:start], command[start + len(path) : start + len(path) + 2]
        starts = (not before or before[-1] not in _PATH_CHARS or before.endswith("/workspace/")
                  or (before.endswith("./") and (len(before) == 2 or before[-3] not in _PATH_CHARS)))  # fmt: skip
        ends = not after or not (after[0] in _PATH_CHARS and (after[0] != "." or after[1:2] in _PATH_CHARS))
        if starts and ends:
            return True
        start = command.find(path, start + 1)
    return False


def runs_git_commit(command: str) -> bool:
    """Whether a shell command's text runs ``git commit``: the word ``git``, then its options, then ``commit``."""
    words = [w for w in _COMMAND_WORD_SPLIT.split(command) if w]
    for i, word in enumerate(words):
        if word == "git" or word.endswith("/git"):
            j = i + 1
            while j < len(words) and words[j].startswith("-"):
                j += 2 if words[j] in _GIT_OPTIONS_WITH_VALUE else 1
            if j < len(words) and words[j] == "commit":
                return True
    return False


def _shell_call(cur: sqlite3.Cursor, matches: Callable[[str], bool], *, since: str,
                stamp: str) -> tuple[str, str] | None:  # fmt: skip
    """The agent and tool call of the latest shell call in the window whose command text *matches*."""
    rows = cur.execute(
        "SELECT agent_id, tool_use_id, command FROM shell_calls WHERE at >= ? AND at <= ? ORDER BY at DESC",
        (since, stamp),
    ).fetchall()
    return next(((str(r["agent_id"]), str(r["tool_use_id"])) for r in rows if matches(str(r["command"]))), None)


def _append_version(cur: sqlite3.Cursor, version: _Version, *, stamp: str, since: str) -> None:
    row = cur.execute(
        "SELECT agent_id, tool_use_id FROM tool_paths WHERE path = ? AND at >= ? AND at <= ? ORDER BY at DESC LIMIT 1",
        (version.path, since, stamp),
    ).fetchone()
    found = (str(row["agent_id"]), str(row["tool_use_id"])) if row is not None else None
    if found is None:
        found = _shell_call(cur, lambda command: names_path(command, version.path), since=since, stamp=stamp)
    known = version.known
    payload = FileVersionPayload(
        path=version.path,
        change=version.change,
        size=known.size if known is not None else None,
        content_hash=known.sha256 if known is not None else None,
        previous_hash=version.previous.sha256 if version.previous is not None else None,
        binary=known.binary if known is not None else (version.previous.binary if version.previous else False),
        symlink=known.link if known is not None and known.kind == "symlink" else None,
        agent_id=found[0] if found is not None else None,
        tool_use_id=found[1] if found is not None else None,
        attribution=LinkProvenance.INFERRED if found is not None else None,
    )
    RunDb.append(cur, at=stamp, agent_id=payload.agent_id, provenance=Provenance.OBSERVED.value, payload=payload)


def _file_chunks(fd: int) -> Iterator[bytes]:
    """A workspace file's content in chunks; a read error is the workspace's (``WorkspaceReadError``)."""
    while True:
        try:
            chunk = os.read(fd, READ_CHUNK)
        except OSError as exc:
            raise WorkspaceReadError(exc.errno, "the file could not be read") from None
        if not chunk:
            return
        yield chunk


def _streamed_binary(fd: int) -> bool:
    """Whether a file read from *fd* in chunks is binary: a NUL in its first bytes, or not UTF-8 anywhere."""
    decoder = codecs.getincrementaldecoder("utf-8")()
    first = True
    try:
        while chunk := os.read(fd, READ_CHUNK):
            if first and b"\x00" in chunk[:BINARY_SNIFF_BYTES]:
                return True
            first = False
            decoder.decode(chunk)
        decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        return True
    return False


def _redacted_text(chunks: Iterable[bytes], redactor: Redactor) -> Iterator[bytes]:
    """A UTF-8 text given in chunks, redacted as it streams: exactly ``redactor.redact`` of the whole text."""
    decoder = codecs.getincrementaldecoder("utf-8")()
    stream = redactor.stream()
    for chunk in chunks:
        if text := stream.feed(decoder.decode(chunk)):
            yield text.encode("utf-8")
    if text := stream.feed(decoder.decode(b"", final=True)) + stream.finish():
        yield text.encode("utf-8")


def _refs_fingerprint(fd: int) -> str:
    """Changes whenever HEAD, the branch it names or packed-refs is rewritten (stat keys include ctime)."""
    parts: list[object] = []
    for path in (".git/HEAD", ".git/packed-refs"):
        st = lstat_path(fd, path)
        parts.append(StatKey.of(st).as_list() if st is not None else None)
    try:
        head, _more, _st = read_file(fd, ".git/HEAD", 4096)
    except WorkspaceReadError:
        head = b""
    if head.startswith(b"ref: "):
        ref = head[5:].strip().decode("ascii", errors="replace")
        if gitlog.valid_ref_name(ref):
            st = lstat_path(fd, f".git/{ref}")
            parts.append(StatKey.of(st).as_list() if st is not None else None)
    parts.append(head.decode("ascii", errors="replace"))
    return json.dumps(parts)

