"""Files holding the control plane's own sign-ins: ``<shared_dir>/credentials/`` (0750), each file 0640.

The ChatGPT login (``chatgpt_login.py``) and the Claude sign-in (``anthropic_login.py``) are written only by the
operator process (its sign-in flows, ``signin/``, and every ChatGPT refresh, including the ones the proxy asks
for over the RPC). The sandbox-facing proxy reads them: the shared directory is setgid ``histarium-proxy`` and
mounted read-only into the proxy container, so it can use the credentials but never replace them (a
compromised proxy cannot plant its own account's token for every later session).

Reading checks that the file is a regular file (no symlink is followed), owned by the writer's uid (the
operator's; ``owner_uid``, default this process) and neither writable by its group nor accessible to others.
Writing is atomic: a temporary file in the same directory (``O_EXCL``, 0640), fsync, rename over the old file,
fsync the directory. Writers that read-modify-write (refreshes) hold an exclusive ``flock`` on ``<file>.lock``
(``lock_file``). No value is ever put in an exception message.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import secrets
import stat
from pathlib import Path


class LoginFileError(RuntimeError):
    """A login file exists but is unsafe or unreadable. Messages never include its content."""


FILE_MODE = 0o640
DIR_MODE = 0o750


def read_private(path: Path, max_bytes: int, *, owner_uid: int | None = None) -> str:
    """The text of *path*. Raises ``FileNotFoundError`` when it is missing, ``LoginFileError`` when unsafe."""
    owner = os.geteuid() if owner_uid is None else owner_uid
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise LoginFileError(f"cannot open {path.name}: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise LoginFileError(f"{path.name} is not a regular file")
        if info.st_mode & 0o037:
            raise LoginFileError(f"{path.name} must be mode 0640 (written by its owner only, never world-readable)")
        if info.st_uid != owner:
            raise LoginFileError(f"{path.name} must be owned by the operator's uid ({owner})")
        data = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise LoginFileError(f"{path.name} is larger than {max_bytes} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise LoginFileError(f"{path.name} is not UTF-8") from None


def write_private(path: Path, text: str, *, mode: int = FILE_MODE) -> None:
    """Atomically replace *path* with *text* (*mode*: 0640 for what the proxy reads, 0600 for the operator's own);
    the directory is created if missing (0750, or 0700 for an 0600 file)."""
    directory = path.parent
    directory.mkdir(mode=DIR_MODE if mode & 0o040 else 0o700, parents=True, exist_ok=True)
    tmp = directory / f".{path.name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        os.fchmod(fd, mode)  # the umask (077) would drop the group's read bit
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def lock_file(path: Path) -> int:
    """Open ``<path>.lock`` and take an exclusive flock on it (blocking: run off the event loop).

    Closing the returned descriptor releases the lock.
    """
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
    except BaseException:
        os.close(fd)
        raise
    return fd


def signature(path: Path) -> tuple[int, int, int, int] | None:
    """What changes when *path* is replaced or rewritten (inode, mtime, size, ctime), or None if it is missing."""
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return (info.st_ino, info.st_mtime_ns, info.st_size, info.st_ctime_ns)
