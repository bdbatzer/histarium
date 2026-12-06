"""Definitions and host paths for a sandbox, read and checked immediately before each start.

Everything here except ``create_placeholders`` is synchronous filesystem work;
``actions`` runs it with ``asyncio.to_thread`` so the event loop (and with it
every freeze and kill) never waits on the disk or on YAML parsing.

Definitions
    ``read_definition`` opens ``<definitions_root>/<name>/sandbox.yaml`` with
    ``O_NOFOLLOW`` and requires it, its directory and the root to be owned by
    root or the launcher and not group- or world-writable. It returns the
    validated definition and the sha256 of the exact bytes validated; the
    launcher labels the container with that digest so a later ``start`` can
    tell whether the definition changed while the sandbox ran.

Workspace
    Re-resolved with ``resolve_workspace`` right before mounting. The launcher
    refuses to start if another *valid* definition names the same workspace
    (here) or if another running sandbox container mounts it (``actions``,
    from Docker's own record of mounts), so an edited or deleted definition
    cannot let two sandboxes share a workspace.

Protected paths
    Paths inside the workspace that could run code on the host when someone
    later uses ``git`` or opens an editor there: ``.git/hooks``,
    ``.git/config``, ``.envrc``, ``.vscode`` and Antigravity's customization
    folders (``.agents``, ``.agent``, ``_agents``, ``_agent``: hooks, rules,
    skills, plugins and their MCP config), bind-mounted read-only on top
    of the writable workspace. When ``.git`` is a directory it is itself
    bind-mounted read-write first, so it is a mountpoint and cannot be renamed
    away from under the read-only sub-mounts. When ``.git`` is a gitdir pointer
    *file* (a git worktree), the file itself is mounted read-only.

    Missing paths get inert placeholders first (``placeholders.py``), created in
    a short-lived child process that has permanently dropped to the workspace
    directory's owner, with a timeout. If any protected path is still missing
    afterwards (for example the workspace is owned by root), the start fails:
    a path the sandbox could create later would be live on the host.

    A protected path that is a symlink, a special file or a regular file with
    more than one hard link makes the start fail: Docker follows symlinks in a
    bind source, and a hard link would mount another file's inode.

    Known limit (``docs/security-overview.md`` section 3): read-only hooks and
    config do not make a workspace safe for host ``git``. Git also reads
    redirections the sandbox can still write (for example ``.git/commondir``),
    and any source file can be hostile. The host must never run ``git`` or
    editor automation on a workspace.

Attachments
    ``<attachments_root>/<sandbox>`` is created if missing and reset on every
    start to the launcher's uid, the control-plane group and mode ``0775``
    (no setgid: the unit sets ``RestrictSUIDSGID=yes``). The control plane
    writes attachments (group); the sandbox's uid reads them (other r-x)
    through a read-only mount. The attachments root must be owned by the
    launcher and not group/world-writable (checked at startup), so the control
    plane cannot swap the per-sandbox directory for a symlink.

Harness state
    ``<harness_state_root>/<sandbox>`` is created if missing and reset on every
    start to the sandbox's uid and gid and mode ``0700``, then mounted
    read-write at ``/harness-state``. The session runner keeps the harnesses'
    conversation transcripts there, so ``claude --continue`` works after a
    shut down and start. Its content is as untrusted as the workspace: the
    launcher never reads inside it and the control plane does not mount it. A
    per-sandbox directory that is not a real directory, or is owned by anyone
    but the launcher (just created) or the sandbox uid, refuses the start. The
    root must be owned by the launcher and not group/world-writable (checked at
    startup), so the sandbox cannot replace its own directory with a symlink.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import stat
import sys
from pathlib import Path

from shared_data.common import is_slug
from shared_data.definition_loader import (
    DEFINITION_FILENAME,
    MAX_DEFINITION_BYTES,
    ProjectDefinitionError,
    check_unique_workspaces,
    definition_dirs,
    parse_project_definition,
)
from shared_data.definitions import ProjectDefinition, WorkspaceError, resolve_workspace

from . import docker_argv as argvs
from . import placeholders
from .config import ConfigError, LauncherConfig, check_trusted_path, check_trusted_stat
from .docker_argv import WORKSPACE_MOUNT, ProtectedMount, SandboxMounts
from .log import truncate

logger = logging.getLogger(__name__)

ATTACHMENTS_DIR_MODE = 0o775  # no setgid: the unit sets RestrictSUIDSGID=yes
HARNESS_STATE_DIR_MODE = 0o700
PLACEHOLDER_TIMEOUT = 10.0
PLACEHOLDER_SCRIPT = placeholders.__file__
PROTECTED_DIRS = placeholders.EMPTY_DIRS  # directories protected and given empty placeholders
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class WorkspaceStateError(ValueError):
    """The workspace or attachments directory is in a state the launcher refuses to mount."""


# ---------------------------------------------------------------------------
# Definitions
# ---------------------------------------------------------------------------


def definition_exists(config: LauncherConfig, sandbox: str) -> bool:
    """True if ``<definitions_root>/<sandbox>/sandbox.yaml`` exists (any file type). *sandbox* must be a slug."""
    return os.path.lexists(Path(config.definitions_root) / sandbox / DEFINITION_FILENAME)


class WorkspaceMissing(ProjectDefinitionError):
    """The definition is valid but its workspace folder is missing, a symlink, or not a directory."""


def read_definition(config: LauncherConfig, sandbox: str) -> tuple[ProjectDefinition, str]:
    """Load, ownership-check and validate one definition; return it with the sha256 of its bytes.

    Raises ``ProjectDefinitionError``.
    """
    if not is_slug(sandbox):
        raise ProjectDefinitionError("project name is not a valid slug")
    root = Path(config.definitions_root)
    project_dir = root / sandbox
    try:
        check_trusted_path(root, "definitions_root", directory=True)
        check_trusted_path(project_dir, "definition directory", directory=True)
        fd = os.open(project_dir / DEFINITION_FILENAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except ConfigError as exc:
        raise ProjectDefinitionError(str(exc)) from None
    except OSError as exc:
        raise ProjectDefinitionError(f"cannot open {DEFINITION_FILENAME} for {sandbox!r}: {exc.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ProjectDefinitionError(f"{DEFINITION_FILENAME} for {sandbox!r} is not a regular file")
        try:
            check_trusted_stat(st, f"{DEFINITION_FILENAME} for {sandbox!r}")
        except ConfigError as exc:
            raise ProjectDefinitionError(str(exc)) from None
        with os.fdopen(os.dup(fd), "rb") as handle:
            raw = handle.read(MAX_DEFINITION_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_DEFINITION_BYTES:
        raise ProjectDefinitionError(f"{DEFINITION_FILENAME} exceeds {MAX_DEFINITION_BYTES} bytes")
    definition = parse_project_definition(raw)
    if definition.name != sandbox:
        raise ProjectDefinitionError(f"definition name {definition.name!r} does not match directory {sandbox!r}")
    try:
        resolve_workspace(Path(config.workspace_root), definition.workspace)
    except WorkspaceError as exc:
        raise WorkspaceMissing(f"project {sandbox!r}: {exc}") from None
    return definition, hashlib.sha256(raw).hexdigest()


def check_workspace_exclusive(config: LauncherConfig, definition: ProjectDefinition) -> None:
    """Refuse if another *valid* definition uses the same workspace (invalid ones cannot start)."""
    others: list[ProjectDefinition] = []
    for name in definition_dirs(Path(config.definitions_root)):
        if name == definition.name or not is_slug(name):
            continue
        try:
            others.append(read_definition(config, name)[0])
        except ProjectDefinitionError:
            continue
    check_unique_workspaces([definition, *others], workspace_root=Path(config.workspace_root))


def resolve_workspace_path(config: LauncherConfig, definition: ProjectDefinition) -> Path:
    """Exclusivity among definitions, then on-disk resolution. Raises ``ProjectDefinitionError``/``WorkspaceError``."""
    check_workspace_exclusive(config, definition)
    return resolve_workspace(Path(config.workspace_root), definition.workspace)


# ---------------------------------------------------------------------------
# Protected paths
# ---------------------------------------------------------------------------


async def create_placeholders(workspace: Path) -> list[str]:
    """Create missing protected paths in a child process running as the workspace owner. Returns what it created.

    Returns ``[]`` without running anything when the owner is root (never act as
    root inside a workspace) or when the launcher is neither root nor the owner.
    """
    owner = await asyncio.to_thread(os.stat, workspace, follow_symlinks=False)
    euid = os.geteuid()
    drop: dict[str, object] = {}
    if euid == 0:
        if owner.st_uid == 0:
            logger.warning("workspace owned by root; protected-path placeholders not created")
            return []
        drop = {"user": owner.st_uid, "group": owner.st_gid, "extra_groups": []}
    elif owner.st_uid != euid:
        logger.warning("launcher is neither root nor the workspace owner; protected-path placeholders not created")
        return []
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-I", PLACEHOLDER_SCRIPT, str(workspace),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={},
        cwd="/",
        umask=0o022,
        start_new_session=True,
        **drop,  # type: ignore[arg-type]
    )  # fmt: skip
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), PLACEHOLDER_TIMEOUT)
    except BaseException as exc:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        if isinstance(exc, TimeoutError):
            raise WorkspaceStateError("placeholder helper timed out") from None
        raise
    if proc.returncode != 0:
        logger.error("placeholder helper failed", extra={"returncode": proc.returncode, "detail": truncate(stderr)})
        raise WorkspaceStateError("placeholder helper failed")
    try:
        created = json.loads(stdout)
    except ValueError:
        raise WorkspaceStateError("placeholder helper returned invalid output") from None
    if not isinstance(created, list) or not all(isinstance(item, str) for item in created):
        raise WorkspaceStateError("placeholder helper returned invalid output")
    return created


def _protected_entry(workspace: Path, relative: str, *, readonly: bool = True) -> ProtectedMount:
    path = workspace / relative
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise WorkspaceStateError(f"protected path {relative} is missing and would be unprotected") from None
    if stat.S_ISLNK(st.st_mode):
        raise WorkspaceStateError(f"protected path {relative} is a symlink")
    if stat.S_ISREG(st.st_mode):
        if st.st_nlink != 1:
            raise WorkspaceStateError(f"protected path {relative} has more than one hard link")
    elif not stat.S_ISDIR(st.st_mode):
        raise WorkspaceStateError(f"protected path {relative} is not a regular file or directory")
    return ProtectedMount(source=str(path), target=f"{WORKSPACE_MOUNT}/{relative}", readonly=readonly)


def protected_mounts(workspace: Path) -> tuple[ProtectedMount, ...]:
    """Mounts for every protected path, in mount order. Raises ``WorkspaceStateError`` if one is missing or unsafe."""
    git = _protected_entry(workspace, ".git")
    if stat.S_ISREG(os.lstat(git.source).st_mode):
        mounts = [git]  # gitdir pointer file: protect the whole file
    else:
        mounts = [
            _protected_entry(workspace, ".git", readonly=False),  # mountpoint: cannot be renamed
            _protected_entry(workspace, ".git/hooks"),
            _protected_entry(workspace, ".git/config"),
        ]
    mounts.append(_protected_entry(workspace, ".envrc"))
    mounts += [_protected_entry(workspace, name) for name in PROTECTED_DIRS]
    return tuple(mounts)


# ---------------------------------------------------------------------------
# Attachments and assembly
# ---------------------------------------------------------------------------


def ensure_attachments_dir(attachments_root: Path, sandbox: str, gid: int) -> Path:
    """Create (if missing) and normalize ``<attachments_root>/<sandbox>``; return its path."""
    path = attachments_root / sandbox
    with contextlib.suppress(FileExistsError):
        os.mkdir(path, 0o750)
    try:
        fd = os.open(path, _DIR_OPEN_FLAGS)
    except OSError:
        raise WorkspaceStateError("attachments directory is not a real directory") from None
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid():
            raise WorkspaceStateError("attachments directory is not owned by the launcher")
        os.fchown(fd, -1, gid)
        os.fchmod(fd, ATTACHMENTS_DIR_MODE)
    finally:
        os.close(fd)
    return path


def ensure_harness_state_dir(harness_state_root: Path, sandbox: str) -> Path:
    """Create (if missing) ``<harness_state_root>/<sandbox>``, owned by the sandbox uid, 0700; return its path."""
    path = harness_state_root / sandbox
    with contextlib.suppress(FileExistsError):
        os.mkdir(path, HARNESS_STATE_DIR_MODE)
    try:
        fd = os.open(path, _DIR_OPEN_FLAGS)
    except OSError:
        raise WorkspaceStateError("harness state directory is not a real directory") from None
    try:
        st = os.fstat(fd)
        if st.st_uid not in (os.geteuid(), argvs.SANDBOX_UID):
            raise WorkspaceStateError("harness state directory is owned by another user")
        owner_ok = (st.st_uid, st.st_gid) == (argvs.SANDBOX_UID, argvs.SANDBOX_GID)
        if stat.S_IMODE(st.st_mode) != HARNESS_STATE_DIR_MODE:
            # chmod needs ownership: the unit grants CAP_CHOWN but not CAP_FOWNER, so take it back first.
            if st.st_uid != os.geteuid():
                os.fchown(fd, os.geteuid(), -1)
                owner_ok = False
            os.fchmod(fd, HARNESS_STATE_DIR_MODE)
        if not owner_ok:
            os.fchown(fd, argvs.SANDBOX_UID, argvs.SANDBOX_GID)
    finally:
        os.close(fd)
    return path


def finish_mounts(config: LauncherConfig, definition: ProjectDefinition, workspace: Path, gid: int) -> SandboxMounts:
    """Protected-path mounts, the attachments and harness-state dirs, after placeholders. Run in a thread."""
    protected = protected_mounts(workspace)
    attachments = ensure_attachments_dir(Path(config.attachments_root), definition.name, gid)
    state = ensure_harness_state_dir(Path(config.harness_state_root), definition.name)
    return SandboxMounts(
        workspace=str(workspace), attachments=str(attachments), harness_state=str(state), protected=protected
    )


async def resolve_mounts(config: LauncherConfig, definition: ProjectDefinition, gid: int) -> SandboxMounts:
    """Everything the run command mounts, resolved and checked now, off the event loop.

    Raises ``WorkspaceError``, ``WorkspaceStateError`` or ``ProjectDefinitionError``.
    """
    workspace = await asyncio.to_thread(resolve_workspace_path, config, definition)
    created = await create_placeholders(workspace)
    if created:
        logger.info("created protected-path placeholders", extra={"sandbox": definition.name, "paths": created})
    return await asyncio.to_thread(finish_mounts, config, definition, workspace, gid)
