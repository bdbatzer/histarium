"""Attachments: files the operator uploads for a sandbox, which it sees read-only at ``/attachments``.

``<attachments_root>/<sandbox>/`` is created by the launcher on every start
(owner root, group ``histarium-cp``, mode 0775) and mounted read-only into the
sandbox. The control plane writes into it and nothing else:

- the filename is chosen here: the browser's name is reduced to its last path
  component, every character outside ``[A-Za-z0-9._-]`` becomes ``_``, it must
  start with a letter or digit, it is cut to 128 characters and de-duplicated
  (``name-1.ext``, ...), so it matches ``ATTACHMENT_FILENAME_PATTERN`` and can
  be typed into a shell unquoted;
- the root and the per-sandbox directory are opened with ``O_DIRECTORY |
  O_NOFOLLOW``; the upload goes to a hidden temporary file created with
  ``O_CREAT | O_EXCL | O_NOFOLLOW`` relative to that directory fd, mode 0644
  (the sandbox's uid reads it as "other"), and is published with ``link()``,
  which never replaces an existing name;
- size is bounded while streaming (``ATTACHMENT_MAX_BYTES``), plus a per-sandbox
  file-count and total-size cap;
- there is no read-back: the API lists names and sizes only.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import secrets
import stat
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from pathlib import Path

from shared_data.common import is_slug
from shared_data.operator_api import (
    ATTACHMENT_FILENAME_PATTERN,
    ATTACHMENT_MAX_BYTES,
    ATTACHMENTS_MOUNT,
    AttachmentInfo,
    AttachmentList,
    AttachmentUploadResult,
)

from .clock import utc_now

O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | O_CLOEXEC
MAX_FILES_PER_SANDBOX = 1000
MAX_BYTES_PER_SANDBOX = 2 * 1024 * 1024 * 1024
FILE_MODE = 0o644
_NAME_RE = re.compile(ATTACHMENT_FILENAME_PATTERN)
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
MAX_NAME = 128


class AttachmentError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def sanitize_filename(original: str) -> str:
    """A safe, shell-quotable name derived from the browser's filename (never a path)."""
    base = re.split(r"[/\\]", original or "")[-1]
    name = _UNSAFE.sub("_", base.strip())
    name = name.lstrip("._-")
    if not name:
        name = "attachment"
    if len(name) > MAX_NAME:
        stem, dot, ext = name.rpartition(".")
        if dot and 0 < len(ext) <= 16 and stem:
            name = stem[: MAX_NAME - len(ext) - 1] + "." + ext
        else:
            name = name[:MAX_NAME]
    if not _NAME_RE.fullmatch(name):  # defensive; the steps above always produce a match
        name = "attachment"
    return name


def _candidates(name: str) -> list[str]:
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem:
        stem, ext = name, ""
    names = [name]
    for index in range(1, 100):
        suffix = f"-{index}" + (f".{ext}" if ext else "")
        names.append(stem[: MAX_NAME - len(suffix)] + suffix)
    return names


class AttachmentStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def _open_dir(self, sandbox: str) -> int:
        if not is_slug(sandbox):
            raise AttachmentError("not_found", "unknown sandbox")
        try:
            root_fd = os.open(self.root, DIR_FLAGS)
        except OSError:
            raise AttachmentError("unavailable", "the attachments root is not available") from None
        try:
            return os.open(sandbox, DIR_FLAGS, dir_fd=root_fd)
        except FileNotFoundError:
            raise AttachmentError("not_started", "the attachments folder appears at the first start") from None
        except OSError:
            raise AttachmentError("unavailable", "the attachments folder cannot be opened safely") from None
        finally:
            os.close(root_fd)

    @staticmethod
    def _scan(dir_fd: int) -> list[tuple[str, os.stat_result]]:
        found = []
        for name in sorted(os.listdir(dir_fd)):
            if not _NAME_RE.fullmatch(name):
                continue  # temporary uploads and anything else
            try:
                st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                found.append((name, st))
        return found

    def list(self, sandbox: str) -> AttachmentList:
        dir_fd = self._open_dir(sandbox)
        try:
            found = self._scan(dir_fd)
        finally:
            os.close(dir_fd)
        shown = found[:1000]
        return AttachmentList(
            sandbox=sandbox,
            attachments=tuple(
                AttachmentInfo(filename=name, sandbox_path=f"{ATTACHMENTS_MOUNT}/{name}", size_bytes=st.st_size,
                               uploaded_at=datetime.fromtimestamp(st.st_mtime, tz=timezone.utc))  # fmt: skip
                for name, st in shown
            ),
            truncated=len(found) > len(shown),
        )

    async def save(self, sandbox: str, original_name: str, chunks: AsyncIterator[bytes]) -> AttachmentUploadResult:
        """Stream an upload into the sandbox's folder. Raises ``AttachmentError`` (nothing is left behind)."""
        name = sanitize_filename(original_name)
        dir_fd = self._open_dir(sandbox)
        tmp = f".upload-{secrets.token_hex(8)}"
        fd: int | None = None
        try:
            existing = self._scan(dir_fd)
            if len(existing) >= MAX_FILES_PER_SANDBOX:
                raise AttachmentError("too_many", "this sandbox has too many attachments")
            used = sum(st.st_size for _, st in existing)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | O_CLOEXEC, FILE_MODE,
                         dir_fd=dir_fd)  # fmt: skip
            os.fchmod(fd, FILE_MODE)  # the process umask is 077
            digest = hashlib.sha256()
            size = 0
            async for chunk in chunks:
                size += len(chunk)
                if size > ATTACHMENT_MAX_BYTES:
                    raise AttachmentError("too_large", f"attachments are limited to {ATTACHMENT_MAX_BYTES} bytes")
                if used + size > MAX_BYTES_PER_SANDBOX:
                    raise AttachmentError("too_large", "this sandbox's attachments folder is full")
                digest.update(chunk)
                view = memoryview(chunk)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
            os.fsync(fd)
            os.close(fd)
            fd = None
            final = self._publish(dir_fd, tmp, name)
            return AttachmentUploadResult(
                sandbox=sandbox, filename=final, sandbox_path=f"{ATTACHMENTS_MOUNT}/{final}", size_bytes=size,
                sha256=digest.hexdigest(), uploaded_at=utc_now(),
            )  # fmt: skip
        finally:
            if fd is not None:
                os.close(fd)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=dir_fd)
            os.close(dir_fd)

    @staticmethod
    def _publish(dir_fd: int, tmp: str, name: str) -> str:
        for candidate in _candidates(name):
            try:
                os.link(tmp, candidate, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
            except FileExistsError:
                continue
            return candidate
        raise AttachmentError("too_many", "too many attachments with this name")
