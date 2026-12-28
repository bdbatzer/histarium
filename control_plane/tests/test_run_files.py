"""File versions (watching, attribution, redaction) and commit observation in a run."""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import codex_169 as codex
import pytest
from conftest import make_config
from dulwich import porcelain
from shared_data.operator_api import FileChange, SystemAlarmKind
from shared_data.runs import EntryKind, LinkProvenance, TimelineEntry

from src.clock import to_text, utc_now
from src.rpc.service import Reservation, assemble
from src.runs import traffic
from src.runs.inotify import Inotify, WatchBudget
from src.runs.manager import _entry
from src.runs.recorder import RunRecorder
from src.runs.rundb import RunDb, create_run, run_dir
from src.runs.workspace import WorkspaceWatcher, names_path, runs_git_commit
from src.sandbox_facing.recording import Exchange, build_exchange
from src.security.redaction import NO_SECRETS, Redactor
from src.system_alarms import SystemAlarms

RUN = "f" * 8 + "1" * 24


def record_exchange(db: RunDb, exchange: Exchange, redact: Any) -> None:
    """The production path: the proxy parses and redacts (``build_exchange``), the operator records."""
    built = build_exchange(exchange, redact)
    if built is not None:
        whole, blobs = assemble([(Reservation(request=envelope, header=(), run_id="", cost=0), part_blobs)
                                 for envelope, part_blobs in built])  # fmt: skip
        traffic.record_exchange(db, whole, blobs, redact)
AGENT = "a" * 32


class Harness:
    def __init__(self, tmp_path: Path, *, use_inotify: bool = False, exclude: frozenset[str] = frozenset()) -> None:
        self.config = make_config(tmp_path)
        self.workspace = self.config.workspace_root / "alpha"
        self.workspace.mkdir(parents=True)
        create_run(self.config.runs_dir, "alpha", RUN)
        self.recorder = RunRecorder(self.config.runs_dir)
        self.alarms = SystemAlarms()
        self.watcher = WorkspaceWatcher(
            self.config, self.recorder, sandbox="alpha", run_id=RUN, folder="alpha",
            redact=Redactor(literals=["hunter2-secret"]), alarms=self.alarms, watch_budget=WatchBudget(100_000),
            poll_interval=0.05, debounce=0.02, use_inotify=use_inotify, exclude=exclude,
        )  # fmt: skip

    def db(self) -> RunDb:
        return RunDb.open(run_dir(self.config.runs_dir, "alpha", RUN))

    async def settle(self) -> None:
        before = self.watcher.scans
        while self.watcher.scans < before + 2:
            await asyncio.sleep(0.02)
        task = self.watcher._commit_task  # the commit read runs in its own task, outside the file-scan lock
        if task is not None:
            await task
        await self.recorder.flush()

    def entries(self, kind: EntryKind) -> list[TimelineEntry]:
        db = self.db()
        try:
            return [_entry(RUN, r) for r in db.all("SELECT * FROM entries WHERE kind = ? ORDER BY seq", (kind.value,))]
        finally:
            db.close()

    def tool_call(self, path: str, tool_use_id: str) -> None:
        db = self.db()
        try:
            with db.write() as cur:
                cur.execute("INSERT INTO tool_paths (path, at, agent_id, tool_use_id) VALUES (?, ?, ?, ?)",
                            (path, to_text(utc_now()), AGENT, tool_use_id))  # fmt: skip
        finally:
            db.close()

    def shell_call(self, agent: str, tool_use_id: str, command: str) -> None:
        db = self.db()
        try:
            with db.write() as cur:
                cur.execute("INSERT INTO shell_calls (at, agent_id, tool_use_id, command) VALUES (?, ?, ?, ?)",
                            (to_text(utc_now()), agent, tool_use_id, command))  # fmt: skip
        finally:
            db.close()

    async def close(self) -> None:
        await self.watcher.stop()
        await self.recorder.flush()
        self.recorder.close()


@pytest.fixture
async def ws(tmp_path: Path):
    harness = Harness(tmp_path)
    (harness.workspace / "a.txt").write_text("one\n")
    (harness.workspace / "gone.txt").write_text("bye\n")
    harness.watcher.start()
    yield harness
    await harness.close()


async def test_file_versions_and_attribution(ws: Harness) -> None:
    await ws.settle()
    assert ws.entries(EntryKind.FILE_VERSION) == []  # the start state is stored, not shown as changes
    ws.tool_call("a.txt", "toolu_w")  # what the sandbox-facing recorder writes for Write(/workspace/a.txt)
    (ws.workspace / "a.txt").write_text("one\ntwo\n")
    (ws.workspace / "sub").mkdir()
    (ws.workspace / "sub" / "b.txt").write_text("pw hunter2-secret\n")
    (ws.workspace / "gone.txt").unlink()
    await ws.settle()
    versions = {e.payload.path: e for e in ws.entries(EntryKind.FILE_VERSION)}  # type: ignore[union-attr]
    assert set(versions) == {"a.txt", "sub/b.txt", "gone.txt"}
    a, b, gone = versions["a.txt"].payload, versions["sub/b.txt"].payload, versions["gone.txt"].payload
    assert a.change is FileChange.MODIFIED and a.attribution is LinkProvenance.INFERRED  # type: ignore[union-attr]
    assert versions["a.txt"].agent_id == AGENT and a.tool_use_id == "toolu_w"  # type: ignore[union-attr]
    assert b.change is FileChange.ADDED and b.agent_id is None and b.attribution is None  # type: ignore[union-attr]
    assert gone.change is FileChange.DELETED and gone.content_hash is None  # type: ignore[union-attr]
    db = ws.db()
    try:
        assert db.read_blob(a.previous_hash) == b"one\n"  # type: ignore[union-attr,arg-type]
        assert db.read_blob(a.content_hash) == b"one\ntwo\n"  # type: ignore[union-attr,arg-type]
        assert db.read_blob(b.content_hash) == b"pw [REDACTED]\n"  # type: ignore[union-attr,arg-type]
        assert db.read_blob(gone.previous_hash) == b"bye\n"  # type: ignore[union-attr,arg-type]
    finally:
        db.close()
    # Touching a file without changing it records nothing; changing it again records a version.
    (ws.workspace / "a.txt").write_text("one\ntwo\n")
    await ws.settle()
    assert len(ws.entries(EntryKind.FILE_VERSION)) == 3
    (ws.workspace / "a.txt").write_text("three\n")
    await ws.settle()
    last = ws.entries(EntryKind.FILE_VERSION)[-1].payload
    assert last.path == "a.txt" and last.previous_hash == a.content_hash  # type: ignore[union-attr]


async def test_excluded_paths_are_neither_recorded_nor_watched(tmp_path: Path) -> None:
    ws = Harness(tmp_path, use_inotify=True, exclude=frozenset({"data", "runs/cache", "big.bin"}))
    (ws.workspace / "data" / "deep").mkdir(parents=True)
    (ws.workspace / "data" / "deep" / "x.npy").write_bytes(b"at the start")
    ws.watcher.start()
    try:
        await ws.settle()
        (ws.workspace / "data" / "deep" / "y.npy").write_bytes(b"\x00" * 1000)
        (ws.workspace / "runs" / "cache").mkdir(parents=True)
        (ws.workspace / "runs" / "cache" / "c.bin").write_bytes(b"cached")
        (ws.workspace / "runs" / "log.txt").write_text("kept\n")  # beside an excluded directory: recorded
        (ws.workspace / "big.bin").write_bytes(b"big")
        (ws.workspace / "database.txt").write_text("a name that starts like an excluded one\n")
        await ws.settle()
        paths = {e.payload.path for e in ws.entries(EntryKind.FILE_VERSION)}  # type: ignore[union-attr]
        assert paths == {"runs/log.txt", "database.txt"}
        db = ws.db()
        try:
            stored = {row["path"] for row in db.all("SELECT path FROM files")}
        finally:
            db.close()
        assert not any(p == "big.bin" or p.startswith(("data/", "runs/cache/")) for p in stored)
        assert not any(w.split(b"/")[0] == b"data" or w.startswith(b"runs/cache") for w in ws.watcher._watched)  # noqa: SLF001
        assert ws.alarms.active() == ()
    finally:
        await ws.close()


async def test_a_restarted_watcher_continues_from_the_recorded_state(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    (harness.workspace / "a.txt").write_text("v1\n")
    harness.watcher.start()
    await harness.settle()
    await harness.close()
    (harness.workspace / "a.txt").write_text("v2\n")  # changed while the operator process was down
    again = Harness.__new__(Harness)
    again.__dict__.update(harness.__dict__)
    again.recorder = RunRecorder(harness.config.runs_dir)
    again.watcher = WorkspaceWatcher(harness.config, again.recorder, sandbox="alpha", run_id=RUN, folder="alpha",
                                     redact=Redactor(), alarms=harness.alarms, watch_budget=WatchBudget(0),
                                     poll_interval=0.05, use_inotify=False)  # fmt: skip
    again.watcher.start()
    await again.settle()
    versions = again.entries(EntryKind.FILE_VERSION)
    assert [(v.payload.path, v.payload.change) for v in versions] == [("a.txt", FileChange.MODIFIED)]  # type: ignore[union-attr]
    await again.close()


def _commit(workspace: Path, message: str) -> str:
    (workspace / "a.txt").write_text(message)
    porcelain.add(str(workspace), paths=[str(workspace / "a.txt")])
    return porcelain.commit(str(workspace), message=message.encode(), author=b"A <a@x>",
                            committer=b"A <a@x>").decode()  # fmt: skip


@pytest.fixture
async def ws_repo(tmp_path: Path):
    """A watched workspace whose repository already has a commit when the run starts."""
    harness = Harness(tmp_path)
    porcelain.init(str(harness.workspace))
    _commit(harness.workspace, "before the run")
    harness.watcher.start()
    yield harness
    await harness.close()


async def test_commits_are_observed_with_their_claimed_date(ws_repo: Harness) -> None:
    ws = ws_repo
    await ws.settle()
    assert ws.entries(EntryKind.COMMIT) == []  # commits made before the run are known, not new
    (ws.workspace / "a.txt").write_text("changed\n")
    porcelain.add(str(ws.workspace), paths=[str(ws.workspace / "a.txt")])
    faked = datetime(2001, 2, 3, 4, 5, 6, tzinfo=timezone.utc).timestamp()
    commit_id = porcelain.commit(
        str(ws.workspace), message=b"Agent commit\n\nWith a body hunter2-secret.", author=b"Agent <agent@x>",
        committer=b"Agent <agent@x>", author_timestamp=faked, commit_timestamp=faked, commit_timezone=0,
        author_timezone=0,
    )  # fmt: skip
    await ws.settle()
    commits = ws.entries(EntryKind.COMMIT)
    assert len(commits) == 1
    payload = commits[0].payload
    assert payload.commit_id == commit_id.decode()  # type: ignore[union-attr]
    assert payload.claimed_at == datetime(2001, 2, 3, 4, 5, 6, tzinfo=timezone.utc)  # type: ignore[union-attr]
    assert commits[0].at.year >= 2026  # Histarium's own observation time, not the claimed one
    assert payload.author == "Agent <agent@x>"  # type: ignore[union-attr]
    assert payload.message == "Agent commit\n\nWith a body [REDACTED]."  # type: ignore[union-attr]
    assert commits[0].agent_id is None and payload.attribution is None  # type: ignore[union-attr]


async def test_every_new_commit_is_recorded_however_many(ws_repo: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    """No per-observation cap: 300 commits between two scans are all recorded, oldest first, in batches."""
    from src.runs import workspace

    monkeypatch.setattr(workspace, "COMMIT_BATCH", 7)  # many batches, each handed to the recorder with backpressure
    ws = ws_repo
    await ws.settle()
    made = [_commit(ws.workspace, f"commit {i}") for i in range(300)]  # blocks the loop: no scan meanwhile
    await ws.settle()
    assert [e.payload.commit_id for e in ws.entries(EntryKind.COMMIT)] == made  # type: ignore[union-attr]
    made.append(_commit(ws.workspace, "one more"))
    await ws.settle()
    assert [e.payload.commit_id for e in ws.entries(EntryKind.COMMIT)] == made  # type: ignore[union-attr]


async def test_a_repository_made_during_the_run_has_every_commit_recorded(ws: Harness) -> None:
    await ws.settle()  # no repository at the start
    porcelain.init(str(ws.workspace))
    made = [_commit(ws.workspace, "first"), _commit(ws.workspace, "second")]
    await ws.settle()
    assert [e.payload.commit_id for e in ws.entries(EntryKind.COMMIT)] == made  # type: ignore[union-attr]


@pytest.mark.parametrize("failure", ["worker", "oserror"])
async def test_an_unreadable_commit_log_raises_a_system_alarm_until_it_is_read(
    ws_repo: Harness, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """The worker's memory, CPU or time limit (or any failure, a full jobs filesystem too: review N3) is a visible
    alarm; later scans read the log again, after a growing wait."""
    from src.runs import workspace
    from src.workspace_files import gitlog

    ws = ws_repo
    await ws.settle()
    real = gitlog.read_commits
    calls: list[int] = []

    def broken(fd: int, **kw: object) -> str | None:
        calls.append(fd)
        if failure == "worker":
            raise gitlog.GitLogUnavailable("EVIL-worker-text: needed more memory than the git worker allows")
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(gitlog, "read_commits", broken)
    monkeypatch.setattr(workspace, "COMMIT_RETRY_MIN", 60.0)
    made = [_commit(ws.workspace, "while broken")]
    await ws.settle()
    assert ws.entries(EntryKind.COMMIT) == []
    alarm = ws.alarms.active()[0]
    assert alarm.kind is SystemAlarmKind.COMMIT_LOG_UNAVAILABLE and alarm.sandbox == "alpha"
    assert "EVIL" not in alarm.message and "No space" not in alarm.message  # review N14: details in the log only
    tries = len(calls)
    made.append(_commit(ws.workspace, "again"))  # refs change, but the wait is not over: no copy is made again
    await ws.settle()
    assert len(calls) == tries and ws.alarms.active() != ()
    monkeypatch.setattr(gitlog, "read_commits", real)
    ws.watcher._commit_retry_at = 0.0  # the wait is over
    (ws.workspace / "touch.txt").write_text("x")
    await ws.settle()
    assert [e.payload.commit_id for e in ws.entries(EntryKind.COMMIT)] == made  # type: ignore[union-attr]
    assert ws.alarms.active() == ()


async def test_a_walk_cut_short_goes_on_from_where_it_stopped(ws_repo: Harness,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    """Review N12: the walk streams newest first; a read that times out keeps what arrived and the next one starts
    from those commits' unseen parents, so every commit is recorded once, oldest first, however big the history.
    Review R1: a read that staged new commits before failing is tried again at once (no back-off), with the staged
    ids, and a parent is staged once per commit."""
    from src.runs import workspace
    from src.workspace_files import gitlog

    monkeypatch.setattr(workspace, "COMMIT_RETRY_MIN", 60.0)  # a read that made no progress would wait a minute
    ws = ws_repo
    await ws.settle()
    real = gitlog.read_commits
    starts: list[list[str]] = []

    class Cut:
        def __init__(self, sink: object) -> None:
            self.sink, self.ended = sink, 0

        def __getattr__(self, name: str) -> object:
            return getattr(self.sink, name)

        def end(self) -> None:
            self.sink.end()  # type: ignore[attr-defined]
            self.ended += 1
            if self.ended == 4:
                raise gitlog.GitLogUnavailable("reading the repository timed out")

    staged_sent: list[list[str]] = []

    def cut_short(fd: int, **kw: object) -> str | None:
        starts.append(list(kw["start"]))  # type: ignore[call-overload]
        kw["staged"] = list(kw["staged"])  # type: ignore[call-overload]
        staged_sent.append(kw["staged"])  # type: ignore[arg-type]
        if len(starts) == 1:
            kw["sink"] = Cut(kw["sink"])
        return real(fd, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(gitlog, "read_commits", cut_short)
    made = [_commit(ws.workspace, f"commit {i}") for i in range(12)]
    await ws.settle()
    while ws.watcher._staged or ws.alarms.active():
        (ws.workspace / "touch.txt").write_text(str(len(starts)))
        await ws.settle()
    assert [e.payload.commit_id for e in ws.entries(EntryKind.COMMIT)] == made  # type: ignore[union-attr]
    assert starts[0] == [] and starts[1] != []  # the second read went on from the first one's frontier
    assert staged_sent[0] == [] and len(staged_sent[1]) == 4  # with the four commits already staged
    assert ws.watcher._commit_failures == 0 and len(starts) == 3  # went on at once, then read from HEAD
    db = ws.db()
    try:
        assert db.all("SELECT * FROM commit_staging") == [] and db.all("SELECT * FROM commit_staging_parents") == []
    finally:
        db.close()


async def test_a_huge_commit_message_is_redacted_in_pieces_and_stored_whole(ws_repo: Harness) -> None:
    """Review N7: the message streams through the redactor in bounded pieces; the entry keeps its start and the
    whole redacted text is a blob."""
    ws = ws_repo
    await ws.settle()
    message = "x" * (65_536 - 7) + "hunter2-secret" + "y" * 300_000  # the secret straddles two 64 KiB pieces
    (ws.workspace / "a.txt").write_text("big\n")
    porcelain.add(str(ws.workspace), paths=[str(ws.workspace / "a.txt")])
    porcelain.commit(str(ws.workspace), message=message.encode(), author=b"A <a@x>", committer=b"A <a@x>")
    await ws.settle()
    [entry] = ws.entries(EntryKind.COMMIT)
    payload = entry.payload
    whole = message.replace("hunter2-secret", "[REDACTED]")
    assert payload.message == whole[:16 * 1024] and payload.message_size == len(whole)  # type: ignore[union-attr]
    db = ws.db()
    try:
        assert db.read_blob(payload.message_hash) == whole.encode()  # type: ignore[union-attr,arg-type]
    finally:
        db.close()
    assert payload.author == "A <a@x>" and payload.author_hash is None  # type: ignore[union-attr]


async def test_an_unlistable_directory_raises_an_alarm_and_never_stops_deletions_elsewhere(ws: Harness) -> None:
    """Review N10: an incomplete listing used to suppress every deletion for the whole run, silently."""
    import os

    if os.geteuid() == 0:
        pytest.skip("root reads any directory")
    (ws.workspace / "locked").mkdir()
    (ws.workspace / "locked" / "in.txt").write_text("x\n")
    await ws.settle()
    os.chmod(ws.workspace / "locked", 0)
    try:
        (ws.workspace / "gone.txt").unlink()
        await ws.settle()
        deleted = [e.payload.path for e in ws.entries(EntryKind.FILE_VERSION)  # type: ignore[union-attr]
                   if e.payload.change is FileChange.DELETED]  # type: ignore[union-attr]
        assert deleted == ["gone.txt"]  # deleted elsewhere is recorded; the locked file is unknown, not deleted
        [alarm] = ws.alarms.active()
        assert alarm.kind is SystemAlarmKind.WORKSPACE_LISTING_INCOMPLETE and "1 unreadable" in alarm.message
        assert "locked" not in alarm.message  # review N14: no sandbox-chosen names in an alarm
    finally:
        os.chmod(ws.workspace / "locked", 0o755)
    await ws.settle()
    assert ws.alarms.active() == ()
    assert [e.payload.path for e in ws.entries(EntryKind.FILE_VERSION)] == ["gone.txt"]  # type: ignore[union-attr]


class FakeInotify:
    """Records each watch (by the directory's inode, through the descriptor the walk holds) and where it was added."""

    def __init__(self, refuse_inode: int | None = None) -> None:
        import os
        import threading

        self.fd, self._write_end = os.pipe()
        self.added: list[tuple[int, str]] = []
        self.refuse_inode = refuse_inode
        self._loop_thread = threading.get_ident()

    def add_dir(self, dir_fd: int) -> int | None:
        import os
        import stat
        import threading

        from src.runs.inotify import InotifyLimit

        st = os.fstat(dir_fd)  # a live directory descriptor, not a path
        assert stat.S_ISDIR(st.st_mode)
        self.added.append((st.st_ino, "loop" if threading.get_ident() == self._loop_thread else "thread"))
        if st.st_ino == self.refuse_inode:
            raise InotifyLimit(28, "No space left on device")
        return len(self.added)

    def read(self) -> list[object]:
        return []

    def close(self) -> None:
        import os

        os.close(self.fd)
        os.close(self._write_end)


async def test_refused_inotify_watches_raise_an_alarm_and_the_workspace_is_polled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review N4, R4: watches are added on the scan thread through the descriptor the walk holds, and one the kernel
    refuses (max_user_watches) is shown."""
    from src.runs import workspace

    harness = Harness(tmp_path, use_inotify=True)
    (harness.workspace / "sub").mkdir()
    (harness.workspace / "sub" / "a.txt").write_text("a\n")
    fake = FakeInotify(refuse_inode=(harness.workspace / "sub").stat().st_ino)
    monkeypatch.setattr(workspace.Inotify, "create", classmethod(lambda cls: fake))
    harness.watcher.start()
    try:
        await harness.settle()
        inodes = {ino for ino, _where in fake.added}
        assert (harness.workspace.stat().st_ino in inodes and (harness.workspace / "sub").stat().st_ino in inodes)
        assert all(where == "thread" for _ino, where in fake.added)  # never on the event loop
        [alarm] = harness.alarms.active()
        assert alarm.kind is SystemAlarmKind.WORKSPACE_WATCH_INCOMPLETE and alarm.message.startswith("1 directories")
        assert "used up" in alarm.message and harness.watcher._watches_missing  # polls until all are watched
    finally:
        await harness.close()


async def test_only_a_sandbox_over_its_share_of_watches_is_pushed_to_polling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review R2: the uid's watches are shared evenly among the live watchers; a huge workspace cannot take them all,
    and only the sandbox over its share polls (with its alarm)."""
    from src.runs import workspace
    from src.runs.inotify import WatchBudget

    budget = WatchBudget(10)  # two live watchers: 5 each
    small, big = Harness(tmp_path / "s", use_inotify=True), Harness(tmp_path / "b", use_inotify=True)
    for harness in (small, big):
        harness.watcher._budget = budget
    for i in range(8):
        (big.workspace / f"d{i}").mkdir()
    (small.workspace / "one").mkdir()
    fakes = iter([FakeInotify(), FakeInotify()])
    monkeypatch.setattr(workspace.Inotify, "create", classmethod(lambda cls: next(fakes)))
    small.watcher.start()
    big.watcher.start()
    try:
        await small.settle()
        await big.settle()
        assert budget.share() == 5
        assert len(big.watcher._watched) == 5 and big.watcher._watches_missing
        [alarm] = big.alarms.active()
        assert alarm.kind is SystemAlarmKind.WORKSPACE_WATCH_INCOMPLETE and "over its share" in alarm.message
        assert small.alarms.active() == () and not small.watcher._watches_missing
    finally:
        await small.close()
        await big.close()


async def test_shell_edits_and_commits_are_attributed_to_the_shell_call(ws: Harness) -> None:
    porcelain.init(str(ws.workspace))
    await ws.settle()
    other = "b" * 32
    ws.shell_call(other, "toolu_old", "cat a.txt")  # mentions the path but is older
    ws.shell_call(AGENT, "toolu_sed", "cd /workspace && sed -i s/one/two/ a.txt")
    ws.shell_call(other, "toolu_ls", "ls -la")
    (ws.workspace / "a.txt").write_text("two\n")
    (ws.workspace / "untouched.txt").write_text("x\n")  # no call names it
    await ws.settle()
    versions = {e.payload.path: e for e in ws.entries(EntryKind.FILE_VERSION)}  # type: ignore[union-attr]
    assert versions["a.txt"].agent_id == AGENT
    assert versions["a.txt"].payload.tool_use_id == "toolu_sed"  # type: ignore[union-attr]
    assert versions["a.txt"].payload.attribution is LinkProvenance.INFERRED  # type: ignore[union-attr]
    assert versions["untouched.txt"].agent_id is None
    ws.shell_call(other, "toolu_commit", "git add -A && git commit -m 'shell commit'")
    porcelain.add(str(ws.workspace), paths=[str(ws.workspace / "a.txt")])
    porcelain.commit(str(ws.workspace), message=b"shell commit", author=b"A <a@x>", committer=b"A <a@x>")
    await ws.settle()
    commit = ws.entries(EntryKind.COMMIT)[-1]
    assert commit.agent_id == other and commit.payload.tool_use_id == "toolu_commit"  # type: ignore[union-attr]
    assert commit.payload.attribution is LinkProvenance.INFERRED  # type: ignore[union-attr]


async def test_codex_code_mode_edits_and_commits_are_attributed(ws: Harness) -> None:
    """Codex 0.169 edits and commits through code-mode exec scripts calling exec_command."""
    porcelain.init(str(ws.workspace))
    (ws.workspace / "notes.md").write_text("# notes\n")
    await ws.settle()
    session = "c" * 32
    history: list[dict[str, Any]] = [codex.text("user", codex.PROMPT)]
    db = ws.db()
    try:
        record_exchange(db, codex.exchange(session, codex.request(*history),
                                           codex.sse(codex.exec_call("call_2", codex.EXEC_APPEND))), NO_SECRETS)
    finally:
        db.close()
    (ws.workspace / "notes.md").write_text("# notes\nCodex was here\n")
    await ws.settle()
    version = next(e for e in ws.entries(EntryKind.FILE_VERSION) if e.payload.path == "notes.md")  # type: ignore[union-attr]
    assert version.agent_id == session and version.payload.tool_use_id == "call_2"  # type: ignore[union-attr]
    assert version.payload.attribution is LinkProvenance.INFERRED  # type: ignore[union-attr]
    history += [codex.exec_call("call_2", codex.EXEC_APPEND), codex.script_output("call_2", ""),
                codex.text("user", "commit your change with message 'test'.")]  # fmt: skip
    db = ws.db()
    try:
        record_exchange(db, codex.exchange(session, codex.request(*history),
                                           codex.sse(codex.exec_call("call_3", codex.EXEC_COMMIT))), NO_SECRETS)
    finally:
        db.close()
    porcelain.add(str(ws.workspace), paths=[str(ws.workspace / "notes.md")])
    porcelain.commit(str(ws.workspace), message=b"test", author=b"A <a@x>", committer=b"A <a@x>")
    await ws.settle()
    commit = ws.entries(EntryKind.COMMIT)[-1]
    assert commit.agent_id == session and commit.payload.tool_use_id == "call_3"  # type: ignore[union-attr]
    assert commit.payload.attribution is LinkProvenance.INFERRED  # type: ignore[union-attr]


async def test_shell_attribution_matches_whole_paths(ws: Harness) -> None:
    await ws.settle()
    other = "b" * 32
    ws.shell_call(AGENT, "toolu_a", "echo x >> /workspace/a.txt")
    ws.shell_call(other, "toolu_data", "cat data.txt sub/a.txt a.txt.bak")  # newer, but never names a.txt itself
    (ws.workspace / "a.txt").write_text("x\n")
    await ws.settle()
    version = next(e for e in ws.entries(EntryKind.FILE_VERSION) if e.payload.path == "a.txt")  # type: ignore[union-attr]
    assert version.agent_id == AGENT and version.payload.tool_use_id == "toolu_a"  # type: ignore[union-attr]


def test_names_path_and_runs_git_commit() -> None:
    for command in ("cat a.txt", "sed -i s/x/y/ /workspace/a.txt", "echo > ./a.txt", "cat 'a.txt'", "x=a.txt;",
                    "echo done > a.txt.", "p = Path('/workspace/a.txt')"):  # fmt: skip
        assert names_path(command, "a.txt"), command
    for command in ("cat data.txt", "cat a.txt.bak", "cat sub/a.txt", "cat a.txt/x", "cat ba.txt", "cat x/./a.txt"):
        assert not names_path(command, "a.txt"), command
    assert names_path("cat sub/a.txt", "sub/a.txt") and not names_path("cat mysub/a.txt", "sub/a.txt")
    for command in ("git commit -m x", "cd /workspace && git add -A && git commit -am 'x'", "git -C /w commit",
                    "git -c user.name=a --no-pager commit", "/usr/bin/git commit", "['git', 'commit', '-m', 't']",
                    "subprocess.run([\"git\",\"commit\"])"):  # fmt: skip
        assert runs_git_commit(command), command
    for command in ("git status; git diff", "git commit-tree abc", "git log --grep commit", "legit commit"):
        assert not runs_git_commit(command), command


@pytest.mark.skipif(not sys.platform.startswith("linux") or Inotify.create() is None, reason="needs inotify")
async def test_inotify_triggers_scans(tmp_path: Path) -> None:
    harness = Harness(tmp_path, use_inotify=True)
    harness.watcher.start()
    await asyncio.sleep(0.3)
    (harness.workspace / "new").mkdir()
    (harness.workspace / "new" / "x.txt").write_text("x\n")
    for _ in range(100):
        await harness.recorder.flush()
        if harness.entries(EntryKind.FILE_VERSION):
            break
        await asyncio.sleep(0.05)
    assert [e.payload.path for e in harness.entries(EntryKind.FILE_VERSION)] == ["new/x.txt"]  # type: ignore[union-attr]
    await harness.close()


def test_a_staged_parent_is_stored_once_per_commit(tmp_path: Path) -> None:
    """Review R1: a commit received again (a resumed walk) never duplicates its parent rows."""
    import sqlite3

    harness = Harness(tmp_path)
    db = harness.db()
    try:
        with db.write() as cur:
            for _ in range(2):
                cur.execute("INSERT OR IGNORE INTO commit_staging_parents (commit_id, parent) VALUES ('a', 'b')")
        assert len(db.all("SELECT * FROM commit_staging_parents")) == 1
        with pytest.raises(sqlite3.IntegrityError), db.write() as cur:
            cur.execute("INSERT INTO commit_staging_parents (commit_id, parent) VALUES ('a', 'b')")
    finally:
        db.close()
        harness.recorder.close()
