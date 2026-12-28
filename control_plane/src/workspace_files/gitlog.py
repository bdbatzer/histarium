"""The agents' commits, read without ever running ``git`` on a workspace (the run recorder's commit entries).

A workspace's ``.git`` is written by the sandbox. Reading it in place with a
git library would follow its symlinks and its redirections (``commondir``,
``objects/info/alternates``, a ``.git`` file pointing elsewhere, config
includes) into the control plane's own files. So:

1. ``.git`` must be a real directory (a ``.git`` file is not followed).
2. Only ``HEAD``, ``packed-refs``, ``refs/`` and ``objects/`` (without
   ``objects/info``) are copied, through ``walk.py`` (no symlink followed),
   whole however large (each file streamed in chunks, so memory stays bounded
   and no repository is refused for its size), into ``<gitlog_jobs_dir>/<job>/repo.git``
   (files 0644, directories 0755: the jobs directory itself, 0750 with group
   ``histarium-gitlog``, is what keeps them from everyone but the git worker).
   A minimal ``config`` is written there; the workspace's is never read. Its object format
   (SHA-1, or SHA-256 with ``extensions.objectformat``) follows the length of the ids the validated refs name;
   refs that mix both make the log unavailable.
   ``HEAD``, every file under ``refs/`` and every line of ``packed-refs`` are
   then validated strictly (``valid_ref_content``): an object id, or
   ``ref: refs/<name>`` with a plain ref name (no ``..``, no
   leading ``/`` or ``.``). Anything else is dropped (an invalid ``HEAD``
   makes the log unavailable), so a symref like ``ref: ../../<path>`` can
   never make the reader open a file outside the copy.
3. The git worker container (``gitlog_service.py``: its own uid, no network, no
   state, credentials or secrets, the jobs directory read-only) reads the copy
   with dulwich in a separate process with memory, CPU and wall-clock limits.
   This process connects to its socket, checks that the other end is the
   worker's uid, sends one ``GitLogRequest`` and parses the streamed
   ``GitLogLine`` lines strictly (``shared_data/git_worker.py``): every commit
   new since the commits the run knows, however many, newest first, each in
   bounded pieces handed on as they arrive (``CommitSink``). A hostile
   repository can only make the log "unavailable" (which the run recorder
   shows as a system alarm) or, at worst, take over a container that reaches
   nothing. The copy is deleted afterwards.

Everything read is informational: the sandbox can rewrite its history, author
names and dates at will.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import socket
import stat
import time
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from pydantic import TypeAdapter, ValidationError
from shared_data.git_worker import (
    GIT_LINE_MAX_BYTES,
    GitCommitParents,
    GitCommitStart,
    GitLogDone,
    GitLogFailed,
    GitLogLine,
    GitLogRequest,
)

from ..config import FileSettings
from ..rpc.framing import peer_uid
from .walk import DIR_FLAGS, READ_CHUNK, EntryKind, Walk, WorkspaceReadError, open_parent, open_regular_file

FILE_MODE = 0o644  # inside the 0750 jobs directory (group histarium-gitlog): readable by the git worker only
DIR_MODE = 0o755
NO_REPOSITORY = "no repository in the workspace"
MINIMAL_CONFIG = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
SHA256_CONFIG = "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
_OBJECT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_REF_NAME = re.compile(r"refs/(?:[A-Za-z0-9_][A-Za-z0-9._-]*/)*[A-Za-z0-9_][A-Za-z0-9._-]*")


def valid_ref_name(name: str) -> bool:
    if not _REF_NAME.fullmatch(name) or ".." in name or name.endswith(".lock"):
        return False
    return all(not part.endswith(".") for part in name.split("/"))


def valid_ref_content(data: bytes) -> bool:
    """A loose ref or HEAD: an object id, or a symref to a plain ``refs/...`` name; one line."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return False
    if text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text:
        return False
    if text.startswith("ref: "):
        return valid_ref_name(text[5:])
    return _OBJECT_ID.fullmatch(text) is not None


def _clean_packed_refs(data: bytes) -> bytes:
    kept: list[str] = []
    for raw in data.decode("ascii", errors="replace").splitlines():
        if raw.startswith("#"):
            kept.append(raw)
        elif raw.startswith("^"):
            if _OBJECT_ID.fullmatch(raw[1:]) and kept and not kept[-1].startswith("#"):
                kept.append(raw)
        else:
            oid, _, name = raw.partition(" ")
            if _OBJECT_ID.fullmatch(oid) and valid_ref_name(name):
                kept.append(raw)
    return ("\n".join(kept) + "\n").encode("ascii") if kept else b""


def _sanitize_refs(dest: Path) -> str | None:
    """Drop every ref that is not strictly valid; returns why the log is unavailable, or None."""
    head = dest / "HEAD"
    if not valid_ref_content(head.read_bytes()):
        return "the repository's HEAD is not a valid reference"
    packed = dest / "packed-refs"
    if packed.exists():
        packed.write_bytes(_clean_packed_refs(packed.read_bytes()))
    refs = dest / "refs"
    for path in sorted(refs.rglob("*")) if refs.exists() else []:
        if path.is_file():
            name = path.relative_to(dest).as_posix()
            if not valid_ref_name(name) or not valid_ref_content(path.read_bytes()):
                path.unlink()
    return None


def _id_lengths(dest: Path) -> set[int]:
    """The lengths of the object ids the (sanitized) refs name: {40} SHA-1, {64} SHA-256, none yet, or both."""
    found: set[int] = set()
    for path in [dest / "HEAD", *(p for p in (dest / "refs").rglob("*") if p.is_file())]:
        text = path.read_bytes().decode("ascii").strip()
        if not text.startswith("ref: "):
            found.add(len(text))
    packed = dest / "packed-refs"
    for line in packed.read_bytes().decode("ascii").splitlines() if packed.exists() else []:
        if line and not line.startswith("#"):
            found.add(len(line.lstrip("^").split(" ", 1)[0]))
    return found


def _mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
    os.chmod(path, DIR_MODE)  # the umask (077) would hide it from the git worker


def _write(path: Path, data: bytes) -> None:
    _write_chunks(path, [data])


def _write_chunks(path: Path, chunks: Iterable[bytes]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, FILE_MODE)
    with os.fdopen(fd, "wb") as handle:
        os.fchmod(fd, FILE_MODE)
        for chunk in chunks:
            handle.write(chunk)


def _copy_stream(src_fd: int, path: str, target: Path) -> bool:
    """Copy one regular file (no symlink followed) in chunks, whatever its size; False if it is not readable."""
    try:
        parent, name = open_parent(src_fd, path)
        try:
            fd, _st = open_regular_file(parent, name)
        finally:
            os.close(parent)
    except WorkspaceReadError:
        return False
    try:
        _write_chunks(target, iter(lambda: os.read(fd, READ_CHUNK), b""))
    finally:
        os.close(fd)
    return True


def _copy_tree(src_fd: int, dest: Path, *, skip: frozenset[str] = frozenset()) -> None:
    for entry in Walk(src_fd, skip_top=skip):  # paths the API cannot name are no git objects or refs
        if entry.kind is not EntryKind.FILE or entry.raw is not None:
            continue  # symlinks are never copied, nor names git never writes
        target = dest / entry.path
        _mkdir(target.parent)
        _copy_stream(src_fd, entry.path, target)


def _copy_file(src_fd: int, name: str, dest: Path) -> bool:
    return _copy_stream(src_fd, name, dest / name)


def _confined_copy(workspace_fd: int, dest: Path, limits: FileSettings) -> str | None:
    """Copy the readable parts of ``.git`` into *dest*; returns why the log is unavailable, or None."""
    try:
        st = os.stat(".git", dir_fd=workspace_fd, follow_symlinks=False)
    except FileNotFoundError:
        return NO_REPOSITORY
    if not stat.S_ISDIR(st.st_mode):
        return ".git is not a directory (links to other repositories are not followed)"
    try:
        git_fd = os.open(".git", DIR_FLAGS, dir_fd=workspace_fd)
    except OSError:
        return ".git cannot be opened safely"
    try:
        _mkdir(dest)
        if not _copy_file(git_fd, "HEAD", dest):
            return "the repository has no readable HEAD"
        _copy_file(git_fd, "packed-refs", dest)
        for name, skip in (("refs", frozenset()), ("objects", frozenset({"info"}))):
            _mkdir(dest / name)
            try:
                sub = os.open(name, DIR_FLAGS, dir_fd=git_fd)
            except OSError:
                continue
            try:
                _copy_tree(sub, dest / name, skip=skip)
            finally:
                os.close(sub)
        invalid = _sanitize_refs(dest)
        if invalid is not None:
            return invalid
        lengths = _id_lengths(dest)
        if len(lengths) > 1:
            return "the repository's references mix SHA-1 and SHA-256 object ids"
        _write(dest / "config", (SHA256_CONFIG if lengths == {64} else MINIMAL_CONFIG).encode())
    finally:
        os.close(git_fd)
    return None


LINE_ADAPTER: TypeAdapter[GitLogLine] = TypeAdapter(GitLogLine)


class GitLogUnavailable(Exception):
    """Why the commit log could not be read (worker-chosen text for log lines only, never shown in an alarm)."""


class CommitSink(Protocol):
    """Receives each commit as it streams in, in pieces: ``begin``, then any ``parents``, ``author`` and
    ``message`` pieces in that order, then ``end``."""

    def begin(self, commit: GitCommitStart) -> None: ...
    def parents(self, ids: tuple[str, ...]) -> None: ...
    def author(self, text: str) -> None: ...
    def message(self, text: str) -> None: ...
    def end(self) -> None: ...


def _worker_lines(socket_path: Path, worker_uid: int, request: GitLogRequest, timeout: float) -> Iterator[GitLogLine]:
    """The git worker's answer, line by line as it arrives (at most ``GIT_LINE_MAX_BYTES`` held; each received
    byte is searched for a newline once). Raises ``GitLogUnavailable``.

    *timeout* bounds the whole exchange, not each read: a worker that trickles its answer a byte at a time
    cannot hold the caller longer.
    """
    deadline = time.monotonic() + timeout
    pending = bytearray()
    searched = 0  # pending[:searched] holds no newline
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(socket_path))
            uid = peer_uid(sock)
            if uid != worker_uid:
                raise GitLogUnavailable(f"the git worker socket belongs to uid {uid}, not the worker's")
            sock.sendall(request.model_dump_json().encode() + b"\n")
            while True:
                newline = pending.find(b"\n", searched)
                if newline < 0:
                    searched = len(pending)
                    if len(pending) > GIT_LINE_MAX_BYTES:
                        raise GitLogUnavailable("the git worker sent a line too large to read")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise GitLogUnavailable("the git worker did not answer in time")
                    sock.settimeout(remaining)
                    chunk = sock.recv(256 * 1024)
                    if not chunk:
                        raise GitLogUnavailable("the git worker ended its answer early")
                    pending += chunk
                    continue
                line = bytes(pending[:newline])
                del pending[: newline + 1]
                searched = 0
                try:
                    parsed = LINE_ADAPTER.validate_json(line)
                except ValidationError:
                    raise GitLogUnavailable("the git worker sent an invalid answer") from None
                yield parsed
                if isinstance(parsed, (GitLogDone, GitLogFailed)):
                    return
    except TimeoutError:
        raise GitLogUnavailable("the git worker did not answer in time") from None
    except OSError as exc:
        raise GitLogUnavailable(f"the git worker is unavailable ({exc.strerror or type(exc).__name__})") from None


_ORDER = {"parents": 1, "author": 2, "message": 3}


def _deliver(lines: Iterable[GitLogLine], sink: CommitSink) -> GitLogDone:
    """Hand every commit in *lines* to *sink*, checking the order of the pieces; the closing ``GitLogDone``."""
    phase = 0  # 0: between commits; else the last piece of the open commit (commit 0.5, then _ORDER)
    for line in lines:
        if isinstance(line, GitCommitStart | GitLogDone | GitLogFailed) and phase:
            sink.end()
            phase = 0
        if isinstance(line, GitCommitStart):
            sink.begin(line)
            phase = 1
            continue
        if isinstance(line, GitLogDone):
            return line
        if isinstance(line, GitLogFailed):
            raise GitLogUnavailable(line.error)
        kind = line.type
        if not phase or _ORDER[kind] < phase or (kind == "parents" and phase > 1):
            raise GitLogUnavailable("the git worker sent the parts of a commit out of order")
        phase = _ORDER[kind]
        if isinstance(line, GitCommitParents):
            sink.parents(line.ids)
        elif kind == "author":
            sink.author(line.text)
        else:
            sink.message(line.text)
    raise GitLogUnavailable("the git worker ended its answer early")


def read_commits(
    workspace_fd: int, *, jobs_dir: Path, socket_path: Path, worker_uid: int, limits: FileSettings,
    known: Iterable[str] | None, start: Iterable[str], staged: Iterable[str], sink: CommitSink,
) -> str | None:
    """With *known* (the commit ids the run already has), every commit reachable from *start* (or HEAD, when it
    is empty) and from none of them, newest first, each to *sink* in pieces as it streams in, however many,
    except the *staged* ones (already received by a walk that stopped part way: walked through, not sent again);
    without, only HEAD's commit (a run's first observation). Returns HEAD's commit id (None before the first
    commit). Raises ``GitLogUnavailable`` (``NO_REPOSITORY`` when there is none; anything else is a fault to show)
    or ``OSError`` (the copy could not be written: a full jobs filesystem)."""
    job = secrets.token_hex(16)
    job_dir = jobs_dir / job
    try:
        reason = _confined_copy(workspace_fd, job_dir / "repo.git", limits)
        if reason is not None:
            raise GitLogUnavailable(reason)
        _write_chunks(job_dir / "known", (f"{commit_id}\n".encode() for commit_id in known or ()))
        _write_chunks(job_dir / "start", (f"{commit_id}\n".encode() for commit_id in start))
        _write_chunks(job_dir / "staged", (f"{commit_id}\n".encode() for commit_id in staged))
        os.chmod(job_dir, DIR_MODE)
        timeout = max(1, int(limits.git_log_timeout_seconds))
        request = GitLogRequest(job=job, new=known is not None, timeout_seconds=timeout)
        return _deliver(_worker_lines(socket_path, worker_uid, request, timeout + 5.0), sink).head
    finally:
        shutil.rmtree(job_dir, ignore_errors=True)


def commit_time(commit: GitCommitStart) -> datetime:
    """The commit's own (claimed) commit time, in its own time zone; the epoch when it cannot be shown."""
    try:
        return datetime.fromtimestamp(commit.time, tz=timezone(timedelta(seconds=commit.tz)))
    except (ValueError, OverflowError, OSError):
        return datetime.fromtimestamp(0, tz=timezone.utc)
