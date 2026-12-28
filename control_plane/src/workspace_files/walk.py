"""Reading an untrusted workspace without following symlinks, with every read bounded.

Everything under a workspace was written by the sandbox. The control plane
reads it only through these helpers:

- Directories are opened one component at a time, relative to an already open
  directory fd, with ``O_DIRECTORY | O_NOFOLLOW``; a symlink anywhere on the
  way fails the open (``ELOOP``/``ENOTDIR``) instead of being followed.
- Files are opened with ``O_NOFOLLOW | O_NONBLOCK`` (a FIFO swapped in cannot
  block the open) and accepted only if ``fstat`` says regular file.
- Symlinks are recorded by their link text (``readlink`` relative to the
  parent fd), never resolved.
- Special files (devices, FIFOs, sockets) are counted and skipped.
- A walk (``Walk``) yields every file and symlink, however many and however
  deep, one at a time in path order (``Entry.path``, as SQLite's ``ORDER BY``
  sorts it), so a caller can compare it with a stored sorted list without
  holding either; only the directory being listed is held whole. It is
  iterative (no recursion limit), and since no symlink is ever followed and a
  directory can be entered only through its real parent, it cannot loop. It
  keeps at most ``MAX_OPEN_DIRS`` directory descriptors open, however deep the
  tree: a directory whose descriptor was closed is opened again from its
  nearest open ancestor, one ``openat`` per level (no symlink followed), and
  must still be the same directory (device and inode), else its unlisted rest
  counts as unreadable.
- A name that is not valid UTF-8 is recorded under an escaped path (each
  invalid byte as ``\\xNN``, ``Entry.raw`` keeping the real bytes to read it
  by) unless that collides with a real name. Paths longer than
  ``operator_api.WORKSPACE_PATH_MAX_LENGTH`` (or with a component over 255
  bytes) cannot be named in the API. Whatever is skipped is counted in the
  walk's ``Listing``, which also tells which missing paths are really gone
  (``Listing.gone``): a path under a directory that could not be listed, or
  one that could not be read, is not.

The workspace root folder itself (``<workspace_root>/<folder>``) is opened the
same way, so a workspace replaced by a symlink is refused.
"""

from __future__ import annotations

import bisect
import os
import stat
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from shared_data.definitions import validate_workspace_folder
from shared_data.operator_api import WORKSPACE_PATH_MAX_LENGTH

O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | O_CLOEXEC
LINK_MAX_BYTES = 4096
READ_CHUNK = 1024 * 1024
BINARY_SNIFF_BYTES = 8192


class WorkspaceReadError(OSError):
    """The path could not be read safely (a symlink on the way, not a regular file, gone, ...)."""


class EntryKind(StrEnum):
    FILE = "file"
    SYMLINK = "symlink"


@dataclass(frozen=True)
class StatKey:
    """Identity of a file version. ``ctime`` is set by the kernel on every change and cannot be forged
    from inside the sandbox (that would need ``CAP_SYS_TIME``), so an unchanged key means unchanged content."""

    dev: int
    ino: int
    size: int
    mtime_ns: int
    ctime_ns: int

    @classmethod
    def of(cls, st: os.stat_result) -> StatKey:
        return cls(st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    def as_list(self) -> list[int]:
        return [self.dev, self.ino, self.size, self.mtime_ns, self.ctime_ns]


@dataclass(frozen=True)
class Entry:
    path: str  # workspace-relative, '/'-separated (invalid UTF-8 escaped)
    kind: EntryKind
    mode: int  # permission bits
    size: int  # file size, or link text length for symlinks
    mtime_ns: int
    key: StatKey
    link: str | None = None  # symlink text (never followed)
    raw: bytes | None = None  # the real relative path, when an escaped name makes it differ from ``path``

    @property
    def location(self) -> str | bytes:
        """What to open it by (``open_parent``, ``lstat_path``)."""
        return self.raw if self.raw is not None else self.path


@dataclass
class Listing:
    """What a walk could not list, filled in as it runs."""

    special: int = 0  # devices, FIFOs, sockets (skipped)
    unreadable: int = 0  # entries or directories that vanished or could not be opened or listed
    too_long: int = 0  # paths the API cannot name (over the length limits; skipped)
    collided: int = 0  # escaped names equal to a real name beside them (skipped)
    escaped: int = 0  # names recorded under an escaped path (not UTF-8)
    unlisted: list[str] = field(default_factory=list)  # "dir/" prefixes whose content is not known: sorted, and
    # none is a prefix of another (``unlist``), so ``gone`` needs one bisection
    unread: set[str] = field(default_factory=set)  # paths that are there but could not be read now

    @property
    def complete(self) -> bool:
        return not (self.unreadable or self.too_long or self.collided)

    def unlist(self, prefix: str) -> None:
        """Note a directory (``"dir/"``, or ``""`` for the top) whose content is not known."""
        at = bisect.bisect_right(self.unlisted, prefix)
        if at and prefix.startswith(self.unlisted[at - 1]):
            return  # already under an unlisted directory
        end = at
        while end < len(self.unlisted) and self.unlisted[end].startswith(prefix):
            end += 1  # directories below it are covered by it now
        self.unlisted[at:end] = [prefix]

    def gone(self, path: str) -> bool:
        """Whether a path the walk did not yield is really gone, not merely unlisted or unreadable now. In a sorted
        prefix-free list, the only prefix of *path* can be the greatest entry not after it."""
        if path in self.unread:
            return False
        at = bisect.bisect_right(self.unlisted, path)
        return not (at and path.startswith(self.unlisted[at - 1]))


MAX_OPEN_DIRS = 16  # directory descriptors a walk keeps open below its top, however deep the tree


_Item = tuple[str, str, bytes, os.stat_result | None]  # (sort key, shown name, real name, lstat or None)


@dataclass
class _Frame:
    path: str  # "" for the top, else "dir/sub/"
    raw: bytes  # the directory's own name (the top: b"")
    ident: tuple[int, int]  # (st_dev, st_ino), checked when it is opened again
    items: list[_Item]  # reversed: popped from the end in order
    fd: int | None


class Walk:
    """Every regular file and symlink below *top_fd*, in path order (directories are descended, not yielded)."""

    def __init__(self, top_fd: int, *, skip_top: frozenset[str] = frozenset({".git"}),
                 skip_paths: frozenset[str] = frozenset(), max_open: int = MAX_OPEN_DIRS,
                 on_dir: Callable[[int, bytes], None] | None = None) -> None:  # fmt: skip
        """*on_dir* is called with each directory's open descriptor and real relative path (``b""``: the top) right
        after it is listed, while the walk holds it open (the watcher adds its inotify watch through it).
        *skip_paths*: relative paths (``data``, ``runs/cache``) neither yielded nor descended, nor counted as
        unlisted (the definition's ``recording.exclude``)."""
        self.listing = Listing()
        self._top_fd = top_fd
        self._skip_top = skip_top
        self._skip_paths = skip_paths
        self._max_open = max_open
        self._on_dir = on_dir

    def __iter__(self) -> Iterator[Entry]:
        listing = self.listing
        top = os.dup(self._top_fd)
        st = os.fstat(top)
        frames = [_Frame("", b"", (st.st_dev, st.st_ino), [], top)]
        try:
            items = self._items(top, "", skip=self._skip_top)
            if items is None:
                listing.unlist("")
                return
            frames[0].items = items
            if self._on_dir is not None:
                self._on_dir(top, b"")
            while frames:
                frame = frames[-1]
                if not frame.items:
                    if frame.fd is not None and len(frames) > 1:
                        os.close(frame.fd)
                    frames.pop()
                    continue
                _key, name, raw, st_or_none = frame.items.pop()
                path = f"{frame.path}{name}"
                if st_or_none is None:  # listed, but its lstat failed: there, but unreadable now
                    listing.unreadable += 1
                    listing.unread.add(path)
                    continue
                entry_st = st_or_none
                if stat.S_ISDIR(entry_st.st_mode):
                    child = self._enter(frames, raw, entry_st, f"{path}/")
                    if child is not None:
                        frames.append(child)
                        if self._on_dir is not None and child.fd is not None:
                            self._on_dir(child.fd, b"/".join(f.raw for f in frames[1:]))
                        self._bound(frames)
                    continue
                entry = self._entry(frames, frame, path, name, raw, entry_st)
                if entry is not None:
                    yield entry
        finally:
            for frame in frames:
                if frame.fd is not None:
                    os.close(frame.fd)

    def _items(self, dir_fd: int, prefix: str, *, skip: frozenset[str] = frozenset()) -> list[_Item] | None:
        """A directory's names with their lstat, sorted as full paths sort (a directory as ``name/``), reversed;
        None if it cannot be listed."""
        listing = self.listing
        try:
            with os.scandir(dir_fd) as entries:
                names = [entry.name for entry in entries if entry.name not in skip]
        except OSError:
            listing.unreadable += 1
            return None
        real = {name for name in names if _representable(name)}
        items: list[_Item] = []
        for name in names:
            raw = os.fsencode(name)
            shown = name
            if name not in real:
                shown = raw.decode("utf-8", errors="backslashreplace")
                if shown in real:
                    listing.collided += 1
                    continue
                listing.escaped += 1
            path = f"{prefix}{shown}"
            if path in self._skip_paths:
                continue
            if len(path) > WORKSPACE_PATH_MAX_LENGTH or len(shown.encode("utf-8")) > 255:
                listing.too_long += 1  # cannot be named in the API; a deeper tree below it is not walked
                continue
            try:
                st: os.stat_result | None = os.stat(raw, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                st = None
            key = f"{shown}/" if st is not None and stat.S_ISDIR(st.st_mode) else shown
            items.append((key, shown, raw, st))
        items.sort(reverse=True)
        return items

    def _fd(self, frames: list[_Frame], index: int) -> int | None:
        """The descriptor of ``frames[index]``, opened again from its nearest open ancestor if it was closed;
        None (its rest then unlisted) if a directory on the way is gone or no longer the same one."""
        if frames[index].fd is not None:
            return frames[index].fd
        start = max(i for i in range(index) if frames[i].fd is not None)
        current = frames[start].fd
        assert current is not None
        opened: int | None = None
        for i in range(start + 1, index + 1):
            try:
                nxt = os.open(frames[i].raw, DIR_FLAGS, dir_fd=current)
            except OSError:
                nxt = -1
            if opened is not None:
                os.close(opened)
            if nxt < 0:
                return None
            st = os.fstat(nxt)
            if (st.st_dev, st.st_ino) != frames[i].ident:
                os.close(nxt)
                return None
            current = opened = nxt
        frames[index].fd = opened
        self._bound(frames, keep=index)
        return opened

    def _lost(self, frame: _Frame) -> None:
        """*frame*'s directory cannot be opened again: what it has not yielded yet is unknown, not gone."""
        self.listing.unreadable += 1
        self.listing.unlist(frame.path)
        frame.items.clear()

    def _enter(self, frames: list[_Frame], raw: bytes, st: os.stat_result, prefix: str) -> _Frame | None:
        parent = self._fd(frames, len(frames) - 1)
        if parent is None:
            self._lost(frames[-1])
            return None
        try:
            child = os.open(raw, DIR_FLAGS, dir_fd=parent)
        except OSError:  # swapped for a symlink or removed since the lstat
            self.listing.unreadable += 1
            self.listing.unlist(prefix)
            return None
        opened = os.fstat(child)
        if (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):  # replaced since the lstat
            os.close(child)
            self.listing.unreadable += 1
            self.listing.unlist(prefix)
            return None
        items = self._items(child, prefix)
        if items is None:
            os.close(child)
            self.listing.unlist(prefix)
            return None
        return _Frame(prefix, raw, (st.st_dev, st.st_ino), items, child)

    def _bound(self, frames: list[_Frame], *, keep: int | None = None) -> None:
        """Close the shallowest descriptors (never the top's, nor *keep*'s) until at most ``max_open`` are open."""
        open_frames = [i for i in range(1, len(frames)) if frames[i].fd is not None]
        for i in open_frames[: max(0, len(open_frames) - self._max_open)]:
            if i == keep or i == len(frames) - 1:
                continue
            os.close(frames[i].fd)  # type: ignore[arg-type]
            frames[i].fd = None

    def _entry(self, frames: list[_Frame], frame: _Frame, path: str, name: str, raw: bytes,
               st: os.stat_result) -> Entry | None:  # fmt: skip
        full_raw = None
        if name != raw.decode("utf-8", errors="surrogateescape") or any(
                not _representable(f.raw.decode("utf-8", errors="surrogateescape")) for f in frames[1:]):  # fmt: skip
            full_raw = b"/".join([*(f.raw for f in frames[1:]), raw])
        if stat.S_ISREG(st.st_mode):
            return Entry(path, EntryKind.FILE, stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns, StatKey.of(st),
                         raw=full_raw)  # fmt: skip
        if stat.S_ISLNK(st.st_mode):
            dir_fd = self._fd(frames, len(frames) - 1)
            if dir_fd is None:
                self._lost(frame)
                return None
            try:
                link = read_link_at(dir_fd, raw)
            except WorkspaceReadError:
                self.listing.unreadable += 1
                self.listing.unread.add(path)
                return None
            return Entry(path, EntryKind.SYMLINK, stat.S_IMODE(st.st_mode), len(link.encode("utf-8", "replace")),
                         st.st_mtime_ns, StatKey.of(st), link=link, raw=full_raw)  # fmt: skip
        self.listing.special += 1
        return None


def open_workspace(workspace_root: Path, folder: str) -> int:
    """Open ``<workspace_root>/<folder>`` as a directory fd, refusing a symlinked folder."""
    root_fd = os.open(workspace_root, os.O_RDONLY | os.O_DIRECTORY | O_CLOEXEC)
    try:
        return os.open(validate_workspace_folder(folder), DIR_FLAGS, dir_fd=root_fd)
    except OSError as exc:
        raise WorkspaceReadError(exc.errno, "workspace folder cannot be opened safely") from None
    finally:
        os.close(root_fd)


def _representable(name: str) -> bool:
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def read_link_at(dir_fd: int, name: str | bytes) -> str:
    try:
        raw = os.readlink(os.fsencode(name), dir_fd=dir_fd)
    except OSError as exc:
        raise WorkspaceReadError(exc.errno, "cannot read link") from None
    return raw[:LINK_MAX_BYTES].decode("utf-8", errors="replace")


def split_path(path: str | bytes) -> list[str] | list[bytes]:
    """Components of an already validated workspace path (``operator_api.validate_workspace_path``), or of an
    ``Entry.raw``."""
    return path.split(b"/") if isinstance(path, bytes) else path.split("/")


def open_parent(top_fd: int, path: str | bytes) -> tuple[int, str | bytes]:
    """Open the directory holding *path* (no symlinks on the way); returns ``(fd, last name)``. Caller closes."""
    parts = split_path(path)
    current = os.dup(top_fd)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, DIR_FLAGS, dir_fd=current)
            os.close(current)
            current = nxt
    except OSError as exc:
        os.close(current)
        raise WorkspaceReadError(exc.errno, "a parent directory is missing or is a symlink") from None
    return current, parts[-1]


def open_regular_file(dir_fd: int, name: str | bytes) -> tuple[int, os.stat_result]:
    """Open a regular file without following a symlink; returns ``(fd, fstat)``. Caller closes."""
    try:
        fd = os.open(name, FILE_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise WorkspaceReadError(exc.errno, "not a readable regular file (symlinks are not followed)") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise WorkspaceReadError(0, "not a regular file")
    return fd, st


def read_bounded(fd: int, limit: int) -> tuple[bytes, bool]:
    """Read at most *limit* bytes; returns ``(data, more_remained)``."""
    chunks: list[bytes] = []
    remaining = limit + 1
    while remaining > 0:
        try:
            chunk = os.read(fd, min(READ_CHUNK, remaining))
        except BlockingIOError:
            break
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    return data[:limit], len(data) > limit


def iter_chunks(fd: int, limit: int) -> Iterator[bytes]:
    """Yield the file's content in chunks, at most *limit* bytes in total."""
    remaining = limit
    while remaining > 0:
        chunk = os.read(fd, min(READ_CHUNK, remaining))
        if not chunk:
            return
        remaining -= len(chunk)
        yield chunk


def read_file(top_fd: int, path: str, limit: int) -> tuple[bytes, bool, os.stat_result]:
    """Read a workspace file by path, confined and bounded: ``(data, truncated, stat)``."""
    parent, name = open_parent(top_fd, path)
    try:
        fd, st = open_regular_file(parent, name)
    finally:
        os.close(parent)
    try:
        data, more = read_bounded(fd, limit)
    finally:
        os.close(fd)
    return data, more, st


def lstat_path(top_fd: int, path: str | bytes) -> os.stat_result | None:
    """``lstat`` of a workspace path (no symlink followed on the way). None if absent."""
    try:
        parent, name = open_parent(top_fd, path)
    except WorkspaceReadError:
        return None
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        return None
    finally:
        os.close(parent)


def looks_binary(data: bytes, *, truncated: bool) -> bool:
    """NUL in the first 8 KiB, or not UTF-8 (an incomplete sequence cut off by truncation is allowed)."""
    if b"\x00" in data[:BINARY_SNIFF_BYTES]:
        return True
    return decode_text(data, truncated=truncated) is None


def decode_text(data: bytes, *, truncated: bool) -> str | None:
    """Strict UTF-8 decoding; when the data was cut off, up to 3 trailing bytes of a split character are dropped."""
    for cut in range(0, 4 if truncated else 1):
        try:
            return data[: len(data) - cut].decode("utf-8")
        except UnicodeDecodeError:
            continue
    return None
