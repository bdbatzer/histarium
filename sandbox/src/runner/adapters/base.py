"""What a per-harness adapter provides to the session runner."""

from __future__ import annotations

import logging
import os
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from shared_data.common import Harness
from shared_data.definitions import SandboxMcpTool

logger = logging.getLogger(__name__)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def ensure_private_dir(parent: Path, name: str) -> Path | None:
    """``parent/name`` as a real directory (created 0700 if missing), or None if it cannot be one.

    For the persisted harness state, whose content earlier sessions could write: ``name`` is never
    followed if it is a symlink, and nothing is changed on an existing entry (no chmod, no chown), so
    a planted link or file only turns persistence off for this session. The parent's last component
    is not followed either.
    """
    try:
        parent_fd = os.open(parent, _DIR_FLAGS)
    except OSError as exc:
        logger.warning("harness state %s is not usable (%s); this session is not persisted", parent, exc)
        return None
    try:
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
        os.close(os.open(name, _DIR_FLAGS, dir_fd=parent_fd))
    except OSError as exc:
        logger.warning("harness state %s/%s is not a directory (%s); this session is not persisted", parent, name, exc)
        return None
    finally:
        os.close(parent_fd)
    return parent / name


def ensure_private_file(parent: Path, name: str) -> Path | None:
    """``parent/name`` as a regular file (created empty, 0600, if missing), or None if it cannot be one.

    The file counterpart of ``ensure_private_dir``, for persisted state a harness keeps in one file (Antigravity's
    ``conversation_summaries.db``): ``name`` is never followed if it is a symlink, a directory or another kind of
    file there turns persistence off, and nothing is changed on an existing file.
    """
    try:
        parent_fd = os.open(parent, _DIR_FLAGS)
    except OSError as exc:
        logger.warning("harness state %s is not usable (%s); this session is not persisted", parent, exc)
        return None
    try:
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=parent_fd)  # fmt: skip
        except FileExistsError:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent_fd)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(f"{name} is not a regular file")
        finally:
            os.close(fd)
    except OSError as exc:
        logger.warning("harness state %s/%s is not a regular file (%s); this session is not persisted", parent, name,
                       exc)  # fmt: skip
        return None
    finally:
        os.close(parent_fd)
    return parent / name


@dataclass(frozen=True)
class SessionPaths:
    """Per-session directories, all under the runner's sessions root.

    ``root`` is runner-only (not granted to the harness). ``home`` and ``tmp``
    are granted read-write. ``hook_socket`` sits in ``root`` so the harness can
    connect to it but cannot replace it.
    """

    root: Path
    home: Path
    tmp: Path
    hook_socket: Path

    @classmethod
    def under(cls, sessions_root: Path, session_id: str) -> SessionPaths:
        root = sessions_root / session_id
        return cls(root=root, home=root / "home", tmp=root / "tmp", hook_socket=root / "hook.sock")


@dataclass(frozen=True)
class HarnessInstall:
    """Where a harness is installed in the image. ``read_only_paths`` are granted read-only to the cage."""

    executable: Path
    read_only_paths: tuple[Path, ...]
    bin_dirs: tuple[Path, ...] = ()  # prepended to PATH

    def available(self) -> bool:
        return self.executable.is_file() and os.access(self.executable, os.X_OK)


class HarnessAdapter(Protocol):
    """Harness-specific launch details. Adapters make no security decisions."""

    harness: Harness
    install: HarnessInstall
    has_status_hooks: bool
    # The bytes the harness's own "stop what you're doing" key sends, typed into the PTY on Interrupt.
    # None: the runner falls back to SIGINT to the PTY's foreground group, which suits a cooked-mode
    # program but not a raw-mode TUI (it reads Ctrl-C as a byte; Claude Code exits on a real SIGINT).
    interrupt_key: bytes | None
    # The harness writes OSC 7501 status sequences on its terminal (Antigravity), which the runner turns into
    # status reports (``runner/osc7501.py``).
    reads_osc7501: bool
    # The harness's token check goes to www.googleapis.com, which the forward proxy answers itself for it: the
    # runner fetches the proxy's CA and writes the system roots plus it where ``SSL_CERT_FILE`` points
    # (``antigravity.ca_bundle_path``).
    trusts_userinfo_ca: bool

    def argv(self, *, resume: bool = False) -> list[str]:
        """The harness command line (interactive TUI mode); ``resume`` continues the last conversation."""
        ...

    def environment(self, *, session_token: str, paths: SessionPaths) -> Mapping[str, str]:
        """Harness-specific variables: proxy base URL, the session token and fixed harness switches."""
        ...

    def write_config(
        self,
        paths: SessionPaths,
        *,
        hook_helper: Path,
        workspace: Path,
        mcp_tools: Sequence[SandboxMcpTool],
        state_dir: Path | None = None,
        session_token: str,
    ) -> None:
        """Write the harness's settings, hook registrations and MCP config into the session HOME.

        ``session_token`` is for a harness that reads its (stand-in) login from a file (Codex); it is
        written nowhere else.

        ``state_dir`` (granted read-write to the cage) outlives the session and the container: the
        adapter links only what resuming a conversation needs into HOME, never config, settings or
        hooks, which are written fresh into HOME for every session.
        """
        ...
