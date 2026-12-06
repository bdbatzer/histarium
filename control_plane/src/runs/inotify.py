"""A minimal inotify binding (Linux, ctypes), used only as a "something changed" trigger.

The workspace watcher never trusts event names for reading: an event only
schedules a rescan through ``walk.py``. Watches are added through
``/proc/self/fd/<fd>`` while the walk holds the directory open (``add_dir``),
never by a path the sandbox could swap in between, with ``IN_ONLYDIR``. That
magic link names the open directory itself, without any path lookup, so it must
be followed: with ``IN_DONT_FOLLOW`` the kernel would look at the link and
refuse (``ENOTDIR``). Each watcher may use a fair share of the uid's watches
(``WatchBudget``), so one huge workspace cannot take them all.
``Inotify.create()`` returns None where inotify is unavailable (macOS, or no
instances left); the watcher then polls.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import struct
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ONLYDIR = 0x01000000
IN_DONT_FOLLOW = 0x02000000
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0o4000
IN_CLOEXEC = 0o2000000

WATCH_MASK = (
    IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF
    | IN_ONLYDIR
)  # fmt: skip  # no IN_DONT_FOLLOW: watches go through /proc/self/fd links, which must be followed (module doc)
MAX_USER_WATCHES = Path("/proc/sys/fs/inotify/max_user_watches")
WATCH_RESERVE = 0.1  # of the uid's watches kept out of the sandboxes' shares
_HEADER = struct.Struct("iIII")


@dataclass(frozen=True)
class Event:
    wd: int
    mask: int
    name: str


class WatchBudget:
    """The uid's inotify watches (``max_user_watches``, less ``WATCH_RESERVE``) shared evenly among the live
    workspace watchers: a watcher over its share polls instead (with its alarm), and the others keep theirs."""

    def __init__(self, total: int) -> None:
        self.total = total
        self._members: set[object] = set()
        self._lock = threading.Lock()

    @classmethod
    def from_kernel(cls) -> WatchBudget:
        """The kernel's limit where there is one (Linux); elsewhere there is no inotify, nothing to share."""
        try:
            limit = int(MAX_USER_WATCHES.read_text().strip())
        except (OSError, ValueError):
            return cls(0)
        return cls(int(limit * (1 - WATCH_RESERVE)))

    def join(self, member: object) -> None:
        with self._lock:
            self._members.add(member)

    def leave(self, member: object) -> None:
        with self._lock:
            self._members.discard(member)

    def share(self) -> int:
        with self._lock:
            return self.total // max(1, len(self._members))


class InotifyLimit(OSError):
    """The kernel refused a watch for want of watches (``fs.inotify.max_user_watches``) or memory."""


class Inotify:
    def __init__(self, fd: int, libc: ctypes.CDLL) -> None:
        self.fd = fd
        self._libc = libc

    @classmethod
    def create(cls) -> Inotify | None:
        if not sys.platform.startswith("linux"):
            return None
        try:
            libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
            fd = libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        except (OSError, AttributeError):
            return None
        return cls(fd, libc) if fd >= 0 else None

    def add_dir(self, dir_fd: int) -> int | None:
        """Watch the directory open as *dir_fd*; None if it cannot be watched. Raises ``InotifyLimit`` when the
        kernel refuses for want of watches (``max_user_watches``) or memory."""
        wd = self._libc.inotify_add_watch(self.fd, f"/proc/self/fd/{dir_fd}".encode(), WATCH_MASK)
        if wd >= 0:
            return int(wd)
        error = ctypes.get_errno()
        if error in (errno.ENOSPC, errno.ENOMEM):
            raise InotifyLimit(error, os.strerror(error))
        return None

    def read(self) -> list[Event]:
        """The events waiting now (non-blocking; empty when there are none)."""
        try:
            data = os.read(self.fd, 256 * 1024)
        except BlockingIOError:
            return []
        events: list[Event] = []
        offset = 0
        while offset + _HEADER.size <= len(data):
            wd, mask, _cookie, length = _HEADER.unpack_from(data, offset)
            offset += _HEADER.size
            name = data[offset : offset + length].split(b"\0", 1)[0].decode("utf-8", errors="surrogateescape")
            offset += length
            events.append(Event(wd, mask, name))
        return events

    def close(self) -> None:
        os.close(self.fd)
