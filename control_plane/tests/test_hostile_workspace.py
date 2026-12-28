"""Hostile workspace content against the workspace walk, the version diffs and the commit reader (M3, L1)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from conftest import make_config, socket_dir
from dulwich import porcelain
from dulwich.repo import Repo
from shared_data.git_worker import GitCommitStart

from src.config import FileSettings
from src.workspace_files import diff, gitlog, walk
from src.workspace_files.walk import open_workspace


def _deep(root: Path, total: int) -> str:
    """Nested 200-character directories until the relative path exceeds *total* characters (openat: no PATH_MAX)."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    parts: list[str] = []
    while sum(len(p) + 1 for p in parts) < total:
        name = "d" * 200
        os.mkdir(name, dir_fd=fd)
        nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        os.close(fd)
        fd = nxt
        parts.append(name)
    out = os.open("f.txt", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd)
    os.write(out, b"x")
    os.close(out)
    os.close(fd)
    return "/".join(parts + ["f.txt"])


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "workspaces" / "alpha"
    ws.mkdir(parents=True)
    return ws


def _walk(tmp_path: Path, **kwargs: int) -> tuple[list[walk.Entry], walk.Listing]:
    fd = open_workspace(tmp_path / "workspaces", "alpha")
    try:
        walker = walk.Walk(fd, **kwargs)  # type: ignore[arg-type]
        return list(walker), walker.listing
    finally:
        os.close(fd)


def _open_fds() -> int:
    return len(os.listdir("/dev/fd"))


def test_the_walk_yields_paths_in_the_order_sqlite_sorts_them(tmp_path: Path, workspace: Path) -> None:
    """Review N11: compared with the stored file list (``ORDER BY path``) one path at a time, never held whole."""
    for path in ("a", "a.txt", "a0", "b/c", "b.d/e", "b-x", "é", "z/y/x", "z.y"):
        if path == "a":
            (workspace / "a").mkdir()
            (workspace / "a" / "in").write_text("x")
            continue
        (workspace / path).parent.mkdir(parents=True, exist_ok=True)
        (workspace / path).write_text("x")
    seen: list[tuple[bytes, int]] = []
    fd = open_workspace(tmp_path / "workspaces", "alpha")
    try:
        walker = walk.Walk(fd, on_dir=lambda dir_fd, rel: seen.append((rel, os.fstat(dir_fd).st_ino)))
        entries, listing = list(walker), walker.listing
    finally:
        os.close(fd)
    paths = [e.path for e in entries]
    assert paths == sorted(paths) and listing.complete
    assert sorted(paths, key=lambda p: p.encode()) == paths  # SQLite's BINARY collation compares UTF-8 bytes
    # Review R4: each directory is handed over open, as listed (the watcher watches it through that descriptor).
    assert seen[0] == (b"", workspace.stat().st_ino) and (b"z/y", (workspace / "z" / "y").stat().st_ino) in seen


def test_unlisted_directories_stay_sorted_and_prefix_free() -> None:
    """Review R3: ``gone`` is one bisection, however many directories could not be listed."""
    listing = walk.Listing()
    for prefix in ("m/", "b/c/", "b/", "x/y/", "b/d/", "a.d/", "x/y/z/"):
        listing.unlist(prefix)
    assert listing.unlisted == ["a.d/", "b/", "m/", "x/y/"]
    assert not listing.gone("b/c/f") and not listing.gone("x/y/z/w") and not listing.gone("a.d/e")
    assert listing.gone("a") and listing.gone("b.txt") and listing.gone("x/z") and listing.gone("n/o")
    listing.unlist("")
    assert listing.unlisted == [""] and not listing.gone("anything")


def test_a_deep_walk_keeps_a_bounded_number_of_directories_open(tmp_path: Path, workspace: Path) -> None:
    """Review N5: one descriptor per level could run the whole operator out of descriptors; a bounded number stay
    open and a closed directory is opened again from its nearest open ancestor."""
    path = workspace
    for depth in range(60):
        path = path / f"d{depth}"
        path.mkdir()
        (path / "side").mkdir()  # a second subdirectory at every level: the walk comes back up for it
        (path / "side" / "f.txt").write_text(str(depth))
    (path / "bottom.txt").write_text("x")
    fd = open_workspace(tmp_path / "workspaces", "alpha")
    try:
        baseline = _open_fds()
        walker = walk.Walk(fd, max_open=3)
        peak, paths = 0, []
        for entry in walker:
            peak = max(peak, _open_fds() - baseline)
            paths.append(entry.path)
    finally:
        os.close(fd)
    assert peak <= 3 + 2  # the bound, the top and one being opened
    assert len(paths) == 61 and walker.listing.complete
    assert paths == sorted(paths)


def test_a_directory_that_cannot_be_listed_is_unknown_not_gone(tmp_path: Path, workspace: Path) -> None:
    """Review N10: one unreadable directory makes its own content unknown, nothing else."""
    (workspace / "locked").mkdir()
    (workspace / "locked" / "in.txt").write_text("x")
    (workspace / "open.txt").write_text("x")
    os.chmod(workspace / "locked", 0)
    try:
        entries, listing = _walk(tmp_path)
    finally:
        os.chmod(workspace / "locked", 0o755)
    if os.geteuid() == 0:
        pytest.skip("root reads any directory")
    assert [e.path for e in entries] == ["open.txt"] and not listing.complete and listing.unreadable == 1
    assert not listing.gone("locked/in.txt") and listing.gone("deleted.txt")


@pytest.mark.skipif(sys.platform != "linux", reason="macOS file systems refuse names that are not UTF-8")
def test_a_name_that_is_not_utf8_is_recorded_escaped(tmp_path: Path, workspace: Path) -> None:
    """Review N10: recorded under an escaped path, read by its real name; a clash with a real name is skipped."""
    os.mkdir(os.fsencode(workspace) + b"/d\xff")
    with open(os.fsencode(workspace) + b"/d\xff/n\xfe.txt", "wb") as handle:
        handle.write(b"content")
    (workspace / "c\\xfd").write_text("real")  # a real name equal to an escaped one
    with open(os.fsencode(workspace) + b"/c\xfd", "wb") as handle:
        handle.write(b"clash")
    entries, listing = _walk(tmp_path)
    by_path = {e.path: e for e in entries}
    assert set(by_path) == {"d\\xff/n\\xfe.txt", "c\\xfd"}
    escaped = by_path["d\\xff/n\\xfe.txt"]
    assert escaped.raw == b"d\xff/n\xfe.txt" and by_path["c\\xfd"].raw is None
    assert listing.escaped == 2 and listing.collided == 1 and not listing.complete
    fd = open_workspace(tmp_path / "workspaces", "alpha")
    try:
        assert walk.read_file(fd, escaped.location, 100)[0] == b"content"  # type: ignore[arg-type]
    finally:
        os.close(fd)


def test_an_over_long_path_is_skipped_and_reported_not_fatal(tmp_path: Path, workspace: Path) -> None:
    (workspace / "README").write_text("backdoor\n")  # the file the long path must not hide
    _deep(workspace, 4200)
    entries, listing = _walk(tmp_path)
    assert [e.path for e in entries if e.kind is walk.EntryKind.FILE] == ["README"]
    assert listing.too_long == 1 and not listing.complete


def test_every_file_is_listed_however_many_and_however_deep(tmp_path: Path, workspace: Path) -> None:
    for i in range(3000):  # wider than any old per-directory cut
        (workspace / f"f{i:04d}").write_text("x")
    fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY)
    for _ in range(1200):  # deeper than any old depth limit and than Python's recursion limit (openat: no PATH_MAX)
        os.mkdir("d", dir_fd=fd)
        nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        os.close(fd)
        fd = nxt
    out = os.open("bottom.txt", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd)
    os.close(out)
    os.close(fd)
    entries, listing = _walk(tmp_path)
    assert len(entries) == 3001 and listing.complete
    assert entries[0].path == "d/" * 1200 + "bottom.txt"


def test_a_symlink_loop_is_recorded_as_a_symlink_never_followed(tmp_path: Path, workspace: Path) -> None:
    (workspace / "sub").mkdir()
    (workspace / "sub" / "a.txt").write_text("a\n")
    (workspace / "sub" / "loop").symlink_to("..")  # a directory loop if links were followed
    (workspace / "self").symlink_to(".")
    entries, _listing = _walk(tmp_path)
    assert [(e.path, e.kind, e.link) for e in entries] == [
        ("self", walk.EntryKind.SYMLINK, "."), ("sub/a.txt", walk.EntryKind.FILE, None),
        ("sub/loop", walk.EntryKind.SYMLINK, ".."),
    ]  # fmt: skip


@pytest.mark.parametrize(
    "old,new",
    [
        ([t for i in range(800) for t in ("x", f"u{i}")], [t for i in range(800) for t in ("x", f"v{i}")]),
        (["x", "y"] * 2000, ["y", "x"] * 2000),
        ([str(i % 100) for i in range(4000)], [str((i * 7) % 100) for i in range(4000)]),
    ],
)
def test_adversarial_diffs_finish_in_bounded_time(old: list[str], new: list[str], monkeypatch) -> None:
    monkeypatch.setattr(diff, "DIFF_TIMEOUT", 2.0)
    started = time.perf_counter()
    hunks, truncated = diff._hunks(old, new)  # noqa: SLF001
    assert time.perf_counter() - started < 6.0
    assert truncated or hunks


def test_small_edits_are_still_diffed_in_process() -> None:
    old = [f"line {i}" for i in range(10_000)]
    new = list(old)
    new[5000] = "changed"
    started = time.perf_counter()
    hunks, truncated = diff._hunks(old, new)  # noqa: SLF001
    assert time.perf_counter() - started < 2.0 and not truncated and len(hunks) == 1


def test_the_worker_diff_matches_the_in_process_one(monkeypatch) -> None:
    old = [f"a{i % 7}" for i in range(60)]
    new = [f"a{(i * 3) % 7}" for i in range(60)]
    expected = diff._grouped_opcodes(old, new)  # noqa: SLF001
    monkeypatch.setattr(diff, "INPROCESS_DIFF_CELLS", 0)
    assert diff._grouped_opcodes(old, new) == expected  # noqa: SLF001


def _repo_with_commit(workspace: Path) -> bytes:
    porcelain.init(str(workspace))
    (workspace / "a.txt").write_text("a\n")
    porcelain.add(str(workspace), paths=[str(workspace / "a.txt")])
    porcelain.commit(str(workspace), message=b"planted commit", author=b"x <x@x>", committer=b"x <x@x>")
    repo = Repo(str(workspace))
    sha = repo.head()
    repo.close()
    return sha


@dataclass
class Got:
    id: str
    parents: list[str] = field(default_factory=list)
    author: str = ""
    message: str = ""


class Collect:
    """A ``gitlog.CommitSink`` that keeps every commit whole (tests only)."""

    def __init__(self) -> None:
        self.commits: list[Got] = []
        self.pieces = 0

    def begin(self, commit: GitCommitStart) -> None:
        self.commits.append(Got(commit.id))

    def parents(self, ids: tuple[str, ...]) -> None:
        self.commits[-1].parents += ids

    def author(self, text: str) -> None:
        self.commits[-1].author += text
        self.pieces += 1

    def message(self, text: str) -> None:
        self.commits[-1].message += text
        self.pieces += 1

    def end(self) -> None:
        pass


def _read(tmp_path: Path, limits: FileSettings | None = None, known: list[str] | None = None,
          start: list[str] | None = None, staged: list[str] | None = None, worker_uid: int | None = None,
          sink: Collect | None = None) -> tuple[list[Got], str | None, str | None]:  # fmt: skip
    """Every commit new since *known* (default: none known, so all of them), newest first; HEAD; the reason."""
    sink = sink or Collect()
    fd = open_workspace(tmp_path / "workspaces", "alpha")
    head = reason = None
    try:
        config = make_config(tmp_path)  # the git worker (conftest.gitlog_worker) serves this test's socket
        head = gitlog.read_commits(
            fd, jobs_dir=config.gitlog_jobs_dir, socket_path=config.gitlog_socket,
            worker_uid=os.getuid() if worker_uid is None else worker_uid, limits=limits or FileSettings(),
            known=[] if known is None else known, start=start or [], staged=staged or [], sink=sink,
        )  # fmt: skip
    except gitlog.GitLogUnavailable as exc:
        reason = str(exc)
    finally:
        os.close(fd)
    return sink.commits, head, reason


def _commit(repo_dir: Path, message: str) -> None:
    (repo_dir / "file.txt").write_text(message)
    porcelain.add(str(repo_dir), paths=[str(repo_dir / "file.txt")])
    porcelain.commit(str(repo_dir), message=message.encode(), author=b"Agent <agent@example.com>",
                     committer=b"Agent <agent@example.com>")  # fmt: skip


def test_commits_are_read_from_a_confined_copy(tmp_path: Path, workspace: Path) -> None:
    porcelain.init(str(workspace))
    _commit(workspace, "first commit")
    _commit(workspace, "second commit\n\nbody")
    commits, head, reason = _read(tmp_path)
    assert reason is None and [c.message for c in commits] == ["second commit\n\nbody", "first commit"]
    assert commits[0].author == "Agent <agent@example.com>" and head == commits[0].id
    assert commits[0].parents == [commits[1].id] and commits[1].parents == []
    assert list(make_config(tmp_path).gitlog_jobs_dir.iterdir()) == []  # the copy is removed


def _git(repo_dir: Path, *args: str) -> str:
    env = {"PATH": os.environ["PATH"], "HOME": str(repo_dir), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "Agent", "GIT_AUTHOR_EMAIL": "agent@example.com",
           "GIT_COMMITTER_NAME": "Agent", "GIT_COMMITTER_EMAIL": "agent@example.com"}  # fmt: skip
    return subprocess.run(["git", "-C", str(repo_dir), *args], env=env, check=True, capture_output=True,
                          text=True).stdout.strip()  # fmt: skip


def test_a_sha256_repository_is_read_with_its_object_format(tmp_path: Path, workspace: Path) -> None:
    _git(workspace, "init", "-q", "-b", "main", "--object-format=sha256")
    for message in ("first commit", "second commit"):
        (workspace / "file.txt").write_text(message)
        _git(workspace, "add", "file.txt")
        _git(workspace, "commit", "-q", "-m", message)
    _git(workspace, "pack-refs", "--all")  # the ids now come from packed-refs as well
    commits, head, reason = _read(tmp_path)
    assert reason is None, reason
    assert [c.message.strip() for c in commits] == ["second commit", "first commit"]
    assert head == _git(workspace, "rev-parse", "HEAD") and len(head) == 64
    assert commits[0].parents == [commits[1].id]


def test_refs_that_mix_object_formats_are_unavailable(tmp_path: Path, workspace: Path) -> None:
    _repo_with_commit(workspace)  # SHA-1
    (workspace / ".git" / "refs" / "heads" / "other").write_text("ab" * 32 + "\n")
    _, _, reason = _read(tmp_path)
    assert reason == "the repository's references mix SHA-1 and SHA-256 object ids"


def test_only_commits_new_since_the_known_ones_stream_in_however_many(tmp_path: Path, workspace: Path) -> None:
    """No cap: every commit reachable from HEAD and from none of the known ones, newest first, each whole, a long
    message in many bounded pieces."""
    porcelain.init(str(workspace))
    _commit(workspace, "known")
    known, head, reason = _read(tmp_path)
    assert reason is None and [c.id for c in known] == [head]
    long_message = "subject\n\n" + "body line\n" * 20_000  # 200 KB: many 64 KiB pieces
    for i in range(260):
        _commit(workspace, long_message if i == 0 else f"new {i}")
    sink = Collect()
    commits, head, reason = _read(tmp_path, known=[known[0].id, "f" * 40], sink=sink)  # an absent id is ignored
    assert reason is None and len(commits) == 260 and commits[0].id == head
    assert commits[-1].message == long_message and [c.message for c in commits[:2]] == ["new 259", "new 258"]
    assert sink.pieces > 2 * 260  # the long message came in several lines
    fd = open_workspace(tmp_path / "workspaces", "alpha")
    try:
        config = make_config(tmp_path)
        head_only = Collect()
        assert gitlog.read_commits(fd, jobs_dir=config.gitlog_jobs_dir, socket_path=config.gitlog_socket,
                                   worker_uid=os.getuid(), limits=FileSettings(), known=None, start=[], staged=[],
                                   sink=head_only) == head  # fmt: skip
    finally:
        os.close(fd)
    assert head_only.commits == []  # a run's first observation only notes HEAD


def test_a_walk_can_go_on_from_the_parents_it_had_not_reached(tmp_path: Path, workspace: Path) -> None:
    """Review N12: newest first, so a walk cut short has sent commits; the next one starts from their parents."""
    porcelain.init(str(workspace))
    _commit(workspace, "base")
    base = _read(tmp_path)[1]
    for i in range(10):
        _commit(workspace, f"c{i}")
    everything, _head, _reason = _read(tmp_path, known=[base])  # type: ignore[list-item]
    first_part = everything[:4]  # as if the read had stopped after four commits
    rest, _head, reason = _read(tmp_path, known=[base], start=first_part[-1].parents)  # type: ignore[list-item]
    assert reason is None and [c.id for c in first_part + rest] == [c.id for c in everything]
    # Review R1: a resumed walk that reaches commits it already sent goes through them without sending them again.
    again, _head, reason = _read(tmp_path, known=[base], staged=[c.id for c in first_part])  # type: ignore[list-item]
    assert reason is None and [c.id for c in again] == [c.id for c in rest]


def test_the_git_worker_must_be_the_worker_uid(tmp_path: Path, workspace: Path) -> None:
    """A socket whose other end is not the git worker's uid is never sent a job (nor believed)."""
    porcelain.init(str(workspace))
    _commit(workspace, "first commit")
    commits, head, reason = _read(tmp_path, worker_uid=os.getuid() + 1)
    assert commits == [] and head is None and reason is not None and "not the worker" in reason


def test_the_git_worker_refuses_other_uids(tmp_path: Path, gitlog_worker) -> None:
    import socket

    gitlog_worker.client_uid = os.getuid() + 1  # as if this process were not the operator
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(str(make_config(tmp_path).gitlog_socket))
        sock.sendall(b'{"job": "' + b"0" * 32 + b'", "new": true, "timeout_seconds": 1}\n')
        try:
            answer = sock.recv(100)
        except ConnectionResetError:  # Linux resets a connection closed with the request unread
            answer = b""
        assert answer == b""  # closed without an answer


def test_commit_reading_ignores_redirections_and_symlinks(tmp_path: Path, workspace: Path) -> None:
    porcelain.init(str(workspace))
    _commit(workspace, "only commit")
    other = tmp_path / "other-repo"
    other.mkdir()
    porcelain.init(str(other))
    _commit(other, "foreign commit")
    git = workspace / ".git"
    (git / "objects" / "info").mkdir(exist_ok=True)
    (git / "objects" / "info" / "alternates").write_text(str(other / ".git" / "objects") + "\n")
    (git / "commondir").write_text(str(other / ".git") + "\n")
    (git / "refs" / "heads" / "evil").symlink_to(other / ".git" / "refs" / "heads" / "master")
    (git / "config").write_text("[include]\n\tpath = /etc/histarium/credentials/anthropic.env\n")
    commits, _head, _reason = _read(tmp_path)
    assert [c.message for c in commits] == ["only commit"]


@pytest.mark.parametrize("kind", ["missing", "file", "symlink"])
def test_commits_unavailable(tmp_path: Path, workspace: Path, kind: str) -> None:
    if kind == "file":
        (workspace / ".git").write_text("gitdir: /var/lib/histarium\n")
    elif kind == "symlink":
        (workspace / ".git").symlink_to(tmp_path)
    commits, _head, reason = _read(tmp_path)
    assert commits == [] and reason


def test_a_repository_of_any_size_is_copied_in_chunks_and_its_commits_read(
    tmp_path: Path, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.workspace_files import gitlog

    monkeypatch.setattr(gitlog, "READ_CHUNK", 1024)  # every object file is copied in many chunks
    porcelain.init(str(workspace))
    (workspace / "big.bin").write_bytes(os.urandom(600_000))  # a large object, formerly over a copy budget
    porcelain.add(str(workspace), paths=[str(workspace / "big.bin")])
    porcelain.commit(str(workspace), message=b"big", author=b"Agent <agent@example.com>",
                     committer=b"Agent <agent@example.com>")  # fmt: skip
    commits, _head, reason = _read(tmp_path)
    assert reason is None and len(commits) == 1


def test_symlinks_on_the_path_and_a_symlinked_workspace_are_refused(tmp_path: Path, workspace: Path) -> None:
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "secret.txt").write_text("secret\n")
    (workspace / "link").symlink_to(tmp_path / "outside")
    fd = open_workspace(tmp_path / "workspaces", "alpha")
    try:
        with pytest.raises(walk.WorkspaceReadError):
            walk.read_file(fd, "link/secret.txt", 1024)
        entries = list(walk.Walk(fd))
    finally:
        os.close(fd)
    assert [(e.path, e.kind) for e in entries] == [("link", walk.EntryKind.SYMLINK)]
    (tmp_path / "workspaces" / "beta").symlink_to(workspace)
    with pytest.raises(walk.WorkspaceReadError):
        open_workspace(tmp_path / "workspaces", "beta")


def test_head_symref_out_of_the_copy_is_refused(tmp_path: Path, workspace: Path) -> None:
    sha = _repo_with_commit(workspace)
    outside = tmp_path / "outside" / "ref-like"  # stand-in for a file only the control plane can read
    outside.parent.mkdir()
    outside.write_bytes(sha + b"\n")
    (workspace / ".git" / "HEAD").write_text(f"ref: {'../' * 40}{str(outside).lstrip('/')}\n")
    for ref in (workspace / ".git" / "refs" / "heads").iterdir():
        ref.unlink()
    commits, _head, reason = _read(tmp_path)
    assert commits == [] and reason == "the repository's HEAD is not a valid reference"


def test_traversing_loose_and_packed_refs_are_dropped(tmp_path: Path, workspace: Path) -> None:
    sha = _repo_with_commit(workspace).decode()
    heads = workspace / ".git" / "refs" / "heads"
    (heads / "evil").write_text("ref: ../../../../etc/passwd\n")
    (workspace / ".git" / "packed-refs").write_text(f"{sha} refs/heads/../../x\n{sha} refs/tags/ok\n")
    commits, _head, _reason = _read(tmp_path)
    assert [c.id for c in commits] == [sha]


@pytest.mark.parametrize(
    "content,ok",
    [
        (b"ref: refs/heads/main\n", True),
        (b"0" * 40 + b"\n", True),
        (b"ref: ../../etc/passwd\n", False),
        (b"ref: refs/heads/../../x\n", False),
        (b"ref: /etc/passwd\n", False),
        (b"ref: refs/heads/.hidden\n", False),
        (b"ref: refs/heads/main\nref: refs/x\n", False),
        (b"zz" * 20, False),
    ],
)
def test_ref_content_validation(content: bytes, ok: bool) -> None:
    assert gitlog.valid_ref_content(content) is ok


def test_a_trickling_git_worker_cannot_hold_the_operator_past_the_deadline(tmp_path: Path) -> None:
    """Review L6: the timeout bounds the whole answer, not each read; one byte every 50 ms never resets it."""
    import socket
    import threading

    from shared_data.git_worker import GitLogRequest

    path = socket_dir(tmp_path) / "w.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(1)
    stop = threading.Event()

    def trickle() -> None:
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            while not stop.is_set():
                try:
                    conn.sendall(b" ")
                except OSError:
                    return
                time.sleep(0.05)

    thread = threading.Thread(target=trickle, daemon=True)
    thread.start()
    started = time.monotonic()
    try:
        with pytest.raises(gitlog.GitLogUnavailable, match="did not answer in time"):
            list(gitlog._worker_lines(path, os.getuid(), GitLogRequest(job="0" * 32, new=True, timeout_seconds=1),
                                      0.5))  # fmt: skip
    finally:
        stop.set()
        server.close()
    assert time.monotonic() - started < 2.0


COMMIT_LINE = {"type": "commit", "id": "a" * 40, "time": 1, "tz": 0}
HALF_LINE = '{"type": "message", "text": "' + "x" * 5000


@pytest.mark.parametrize(
    "script,why",
    [
        ("import time\ntime.sleep(30)\n", "reading the repository timed out"),
        ("import os\nos._exit(9)\n", "the git worker process ended without finishing (exit status 9)"),
        (f"print({json.dumps(COMMIT_LINE)!r}, flush=True)\nimport os\nos._exit(1)\n",
         "the git worker process ended without finishing (exit status 1)"),
        # Killed in the middle of a line: the reason is the signal, not "a commit is too large".
        (f"import os, signal, sys\nsys.stdout.write({HALF_LINE!r}); sys.stdout.flush()\n"
         "os.kill(os.getpid(), signal.SIGKILL)\n", "the git worker process was killed by signal 9 (out of memory?)"),
        ("import os, signal\nos.kill(os.getpid(), signal.SIGXCPU)\n",
         "reading the repository needed more CPU time than the git worker allows"),
        ("print('not json', flush=True)\n", "the repository holds a commit that cannot be shown"),
        ("import sys\nsys.stdout.write('x' * (2 * 1024 * 1024)); sys.stdout.flush()\n",
         "the git worker wrote a line over 1048576 bytes"),
    ],
)
def test_a_worker_past_its_limits_ends_the_stream_with_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, script: str, why: str
) -> None:
    """A worker killed by its memory, CPU or wall-clock limit never leaves a partial log taken as complete, and the
    error says which limit."""
    from pydantic import TypeAdapter
    from shared_data.git_worker import GitLogFailed, GitLogLine, GitLogRequest

    from src.workspace_files import gitlog_service

    worker = tmp_path / "worker.py"
    worker.write_text(script)
    monkeypatch.setattr(gitlog_service, "WORKER", worker)
    job = tmp_path / "jobs" / ("0" * 32)
    (job / "repo.git").mkdir(parents=True)
    (job / "known").write_bytes(b"")
    (job / "start").write_bytes(b"")
    (job / "staged").write_bytes(b"")
    sent: list[bytes] = []
    started = time.monotonic()
    gitlog_service.run_job(tmp_path / "jobs", GitLogRequest(job="0" * 32, new=True, timeout_seconds=1), sent.append)
    assert time.monotonic() - started < 10
    adapter: TypeAdapter[GitLogLine] = TypeAdapter(GitLogLine)
    last = adapter.validate_json(sent[-1])
    assert isinstance(last, GitLogFailed) and last.error == why


def test_a_worker_that_cannot_set_its_limits_reads_nothing(
    tmp_path: Path, workspace: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """It never runs unlimited: a limit that cannot be set is an error line, before the repository is opened."""
    import importlib.util
    import resource

    spec = importlib.util.spec_from_file_location("real_gitlog_worker", gitlog.Path(gitlog.__file__).with_name(
        "gitlog_worker.py"))  # fmt: skip
    assert spec is not None and spec.loader is not None
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)

    def refuse(*args: object) -> None:
        raise ValueError("current limit exceeds maximum limit")

    monkeypatch.setattr(resource, "setrlimit", refuse)
    opened: list[object] = []
    monkeypatch.setattr("dulwich.repo.Repo.__init__", lambda *a, **k: opened.append(a))
    empty = tmp_path / "empty"
    empty.write_text("")
    assert worker.main(["w", str(workspace), str(empty), str(empty), str(empty), "new", "1024", "10"]) == 0
    line = json.loads(capsys.readouterr().out)
    assert line["type"] == "error" and "could not limit its memory and CPU" in line["error"] and opened == []
