"""Pure builders for every Docker command the launcher runs. No I/O.

The launcher runs Docker only through argv lists produced here and executed
without a shell. ``build_run_argv`` turns a validated ``ProjectDefinition``
plus launcher-resolved host paths into the one ``docker container run`` that
starts a sandbox, and applies the hardening whatever the image or definition
says:

- ``--user 1000:1000``, ``--read-only``, ``--cap-drop ALL``,
  ``--security-opt no-new-privileges``, the launcher's seccomp profile, the
  ``histarium-sandbox`` AppArmor profile;
- ``--pids-limit``/``--memory``/``--memory-swap``/``--cpus`` from ``limits``;
  ``--init``; ``--restart no`` (a killed sandbox stays dead); private IPC and
  cgroup namespaces; ``--no-healthcheck``; ``--stop-signal SIGTERM``;
- bounded logs (``--log-driver local``, 3 x 10 MB);
- tmpfs at ``/tmp`` and at ``SESSION_HOME_PARENT`` (sized, nosuid, nodev);
- exactly one network, the sandbox's own ``histarium-sbx-<name>``;
- bind mounts only for the workspace (rw), the attachments dir (ro), the
  sandbox's harness-state dir (rw, at ``HARNESS_STATE_MOUNT``) and the
  protected workspace paths (ro; ``.git`` itself rw so it is a mountpoint),
  all through ``--mount`` so a missing source is an error instead of a
  root-owned directory created by Docker;
- the image by its local *ID* (resolved by ``docker image inspect`` just
  before), with ``--pull never``, so a tag re-pointed between the check and the
  run cannot change what starts;
- labels identifying the container as a Histarium sandbox, with its workspace
  and the sha256 of the definition it was started from;
- environment variables passed by *name* only, so their values come from the
  Docker CLI's environment (``runner_env``) and never appear in argv:
  ``HISTARIUM_RUNNER_SECRET`` always, ``HISTARIUM_RUNNER_GIT_IDENTITY`` (the
  definition's ``git_identity`` as JSON) when the definition sets one.

Nothing in a definition reaches argv except the slug (validated), the image
reference (re-validated; only as a label) and three bounded numbers. The image
ID is the last argument and no command follows it, so the image's own CMD runs.
``expected_mounts`` is what the post-run inspection must find.
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from shared_data.common import is_slug
from shared_data.definitions import ProjectDefinition, validate_image_ref
from shared_data.operator_api import ATTACHMENTS_MOUNT

from .config import SAFE_PATH

SANDBOX_UID = 1000
SANDBOX_GID = 1000
SANDBOX_USER = f"{SANDBOX_UID}:{SANDBOX_GID}"
APPARMOR_PROFILE = "histarium-sandbox"
"""Host AppArmor profile every sandbox runs under (``deploy/apparmor/histarium-sandbox``)."""
WORKSPACE_MOUNT = "/workspace"
RUNNER_WORKDIR = "/"
"""The runner's working directory: read-only and image-owned, never the workspace (the runner runs outside the
cage; only the caged harness enters the workspace, through the cage's ``--cwd``)."""
HARNESS_STATE_MOUNT = "/harness-state"
"""Per-sandbox harness state (conversation transcripts) that outlives the container; the runner's default."""
SESSION_HOME_PARENT = "/home/agent"
"""Writable tmpfs under which the session runner creates per-session HOME directories."""
TMP_TMPFS_SIZE = "512m"
SESSION_HOME_TMPFS_SIZE = "1g"
LOG_MAX_SIZE = "10m"
LOG_MAX_FILES = "3"
RUNNER_SECRET_ENV = "HISTARIUM_RUNNER_SECRET"
GIT_IDENTITY_ENV = "HISTARIUM_RUNNER_GIT_IDENTITY"
CONTROL_PLANE_ALIAS = "control-plane"
"""DNS name of the control plane's proxy container on each sandbox network (the only one attached)."""

CONTAINER_PREFIX = "histarium-sbx-"
NETWORK_PREFIX = "histarium-sbx-"
LABEL_SANDBOX = "histarium.sandbox"
LABEL_ROLE = "histarium.role"
LABEL_WORKSPACE = "histarium.workspace"
LABEL_DEFINITION_SHA256 = "histarium.definition-sha256"
LABEL_IMAGE = "histarium.image"
ROLE_SANDBOX = "sandbox"
ROLE_SANDBOX_NETWORK = "sandbox-network"
GATEWAY_MODE_OPTION = "com.docker.network.bridge.gateway_mode_ipv4"
ISOLATED_GATEWAY_OPTION = f"{GATEWAY_MODE_OPTION}=isolated"

GIT_DIR_TARGET = f"{WORKSPACE_MOUNT}/.git"
PROTECTED_TARGETS: frozenset[str] = frozenset(
    {
        GIT_DIR_TARGET,  # rw when .git is a directory (mountpoint), ro when it is a gitdir pointer file
        f"{WORKSPACE_MOUNT}/.git/hooks",
        f"{WORKSPACE_MOUNT}/.git/config",
        f"{WORKSPACE_MOUNT}/.envrc",
        f"{WORKSPACE_MOUNT}/.vscode",
        # Antigravity's workspace customizations (hooks, rules, skills, plugins with their own hooks and MCP
        # config), in all four spellings it reads (docs/harness-notes.md, section 3.8).
        f"{WORKSPACE_MOUNT}/.agents",
        f"{WORKSPACE_MOUNT}/.agent",
        f"{WORKSPACE_MOUNT}/_agents",
        f"{WORKSPACE_MOUNT}/_agent",
    }
)

_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CONTAINER_ID = re.compile(r"^[0-9a-f]{12,64}$")
_DOCKER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class ArgvError(ValueError):
    """An input would produce an unsafe or malformed Docker command."""


@dataclass(frozen=True)
class ProtectedMount:
    source: str  # absolute host path inside the workspace
    target: str  # one of PROTECTED_TARGETS
    readonly: bool = True


@dataclass(frozen=True)
class SandboxMounts:
    """Host paths the launcher resolved and checked immediately before this start."""

    workspace: str
    attachments: str
    harness_state: str
    protected: tuple[ProtectedMount, ...] = field(default_factory=tuple)


def container_name(sandbox: str) -> str:
    return CONTAINER_PREFIX + _slug(sandbox)


def network_name(sandbox: str) -> str:
    return NETWORK_PREFIX + _slug(sandbox)


def _slug(sandbox: str) -> str:
    if not isinstance(sandbox, str) or not is_slug(sandbox):
        raise ArgvError("sandbox name is not a valid slug")
    return sandbox


def _docker_name(value: str, what: str) -> str:
    if not isinstance(value, str) or not _DOCKER_NAME.fullmatch(value):
        raise ArgvError(f"{what} is invalid")
    return value


def _host_path(value: str, what: str) -> str:
    if not isinstance(value, str) or not value.startswith("/"):
        raise ArgvError(f"{what} must be an absolute host path")
    if not SAFE_PATH.fullmatch(value):
        raise ArgvError(f"{what} contains characters that are unsafe in a mount specification")
    if os.path.normpath(value) != value or ".." in PurePosixPath(value).parts:
        raise ArgvError(f"{what} must be a normalized path")
    return value


def _bind(source: str, target: str, *, readonly: bool) -> list[str]:
    spec = f"type=bind,source={source},target={target}"
    return ["--mount", spec + ",readonly" if readonly else spec]


def checked_mounts(mounts: SandboxMounts) -> list[tuple[str, str, bool]]:
    """(target, source, readonly) for every bind mount, in order, after validation. Raises ``ArgvError``."""
    workspace = _host_path(mounts.workspace, "workspace source")
    result = [
        (WORKSPACE_MOUNT, workspace, False),
        (ATTACHMENTS_MOUNT, _host_path(mounts.attachments, "attachments source"), True),
        (HARNESS_STATE_MOUNT, _host_path(mounts.harness_state, "harness state source"), False),
    ]
    seen: set[str] = set()
    for mount in mounts.protected:
        if mount.target not in PROTECTED_TARGETS or mount.target in seen:
            raise ArgvError("protected mount target is not an allowed, unique protected path")
        if not mount.readonly and mount.target != GIT_DIR_TARGET:
            raise ArgvError("only the .git mountpoint may be writable")
        seen.add(mount.target)
        source = _host_path(mount.source, "protected mount source")
        if source != workspace + mount.target.removeprefix(WORKSPACE_MOUNT):
            raise ArgvError("protected mount source must be the same path inside the workspace")
        result.append((mount.target, source, mount.readonly))
    return result


def build_run_argv(
    docker: str,
    definition: ProjectDefinition,
    mounts: SandboxMounts,
    *,
    seccomp_profile: str,
    image_id: str,
    definition_sha256: str,
) -> tuple[str, ...]:
    """The ``docker container run`` argv for *definition*. Raises ``ArgvError`` on unsafe input."""
    if not isinstance(definition, ProjectDefinition):
        raise ArgvError("definition must be a validated ProjectDefinition")
    name = _slug(definition.name)
    try:
        image = validate_image_ref(definition.image)
    except ValueError:
        raise ArgvError("image is not a local image reference") from None
    if not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id):
        raise ArgvError("image id must be sha256:<64 hex>")
    if not isinstance(definition_sha256, str) or not _SHA256.fullmatch(definition_sha256):
        raise ArgvError("definition digest must be 64 hex characters")
    docker = _host_path(docker, "docker binary")
    seccomp = _host_path(seccomp_profile, "seccomp profile")
    binds = checked_mounts(mounts)

    limits = definition.limits
    argv: list[str] = [
        docker, "container", "run",
        "--detach",
        "--name", container_name(name),
        "--label", f"{LABEL_SANDBOX}={name}",
        "--label", f"{LABEL_ROLE}={ROLE_SANDBOX}",
        "--label", f"{LABEL_WORKSPACE}={binds[0][1]}",
        "--label", f"{LABEL_DEFINITION_SHA256}={definition_sha256}",
        "--label", f"{LABEL_IMAGE}={image}",
        "--pull", "never",
        "--user", SANDBOX_USER,
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--security-opt", f"seccomp={seccomp}",
        "--security-opt", f"apparmor={APPARMOR_PROFILE}",
        "--init",
        "--restart", "no",
        "--ipc", "private",
        "--cgroupns", "private",
        "--no-healthcheck",
        "--stop-signal", "SIGTERM",
        "--log-driver", "local",
        "--log-opt", f"max-size={LOG_MAX_SIZE}",
        "--log-opt", f"max-file={LOG_MAX_FILES}",
        "--pids-limit", str(int(limits.pids)),
        "--memory", f"{int(limits.memory_mib)}m",
        "--memory-swap", f"{int(limits.memory_mib)}m",
        "--cpus", f"{float(limits.cpus):g}",
        "--network", network_name(name),
        "--tmpfs", f"/tmp:rw,nosuid,nodev,exec,size={TMP_TMPFS_SIZE},mode=1777",
        "--tmpfs",
        f"{SESSION_HOME_PARENT}:rw,nosuid,nodev,exec,size={SESSION_HOME_TMPFS_SIZE},uid=1000,gid=1000,mode=0700",
        "--workdir", RUNNER_WORKDIR,
        "--env", RUNNER_SECRET_ENV,
    ]  # fmt: skip
    if definition.git_identity is not None:
        argv += ["--env", GIT_IDENTITY_ENV]
    for target, source, readonly in binds:
        argv += _bind(source, target, readonly=readonly)
    argv.append(image_id)
    return tuple(argv)


def runner_env(definition: ProjectDefinition, runner_secret: str) -> dict[str, str]:
    """Values for the variables ``build_run_argv`` names with ``--env`` (set in the Docker CLI's environment)."""
    env = {RUNNER_SECRET_ENV: runner_secret}
    if definition.git_identity is not None:
        env[GIT_IDENTITY_ENV] = definition.git_identity.model_dump_json()
    return env


# ---------------------------------------------------------------------------
# The other, fixed commands
# ---------------------------------------------------------------------------


def inspect_container_argv(docker: str, sandbox: str) -> tuple[str, ...]:
    return (docker, "container", "inspect", container_name(sandbox))


def inspect_named_container_argv(docker: str, name: str) -> tuple[str, ...]:
    return (docker, "container", "inspect", _docker_name(name, "container name"))


def list_sandbox_containers_argv(docker: str) -> tuple[str, ...]:
    """IDs of running (and paused) containers labelled as Histarium sandboxes."""
    return (docker, "container", "ls", "--no-trunc", "--quiet", "--filter", f"label={LABEL_ROLE}={ROLE_SANDBOX}")


def inspect_containers_argv(docker: str, ids: Sequence[str]) -> tuple[str, ...]:
    if not ids or not all(isinstance(i, str) and _CONTAINER_ID.fullmatch(i) for i in ids):
        raise ArgvError("container ids must be hex")
    return (docker, "container", "inspect", *ids)


def image_inspect_argv(docker: str, image: str) -> tuple[str, ...]:
    try:
        return (docker, "image", "inspect", validate_image_ref(image))
    except ValueError:
        raise ArgvError("image is not a local image reference") from None


def stop_argv(docker: str, sandbox: str, timeout_seconds: int) -> tuple[str, ...]:
    if not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 300:
        raise ArgvError("stop timeout out of range")
    return (docker, "container", "stop", "--time", str(timeout_seconds), container_name(sandbox))


def kill_argv(docker: str, sandbox: str) -> tuple[str, ...]:
    return (docker, "container", "kill", container_name(sandbox))


def remove_argv(docker: str, sandbox: str) -> tuple[str, ...]:
    return (docker, "container", "rm", "--force", "--volumes", container_name(sandbox))


def pause_argv(docker: str, sandbox: str) -> tuple[str, ...]:
    return (docker, "container", "pause", container_name(sandbox))


def unpause_argv(docker: str, sandbox: str) -> tuple[str, ...]:
    return (docker, "container", "unpause", container_name(sandbox))


def server_version_argv(docker: str) -> tuple[str, ...]:
    return (docker, "version", "--format", "{{.Server.Version}}")


def cgroup_version_argv(docker: str) -> tuple[str, ...]:
    return (docker, "info", "--format", "{{.CgroupVersion}}")


def inspect_network_argv(docker: str, sandbox: str) -> tuple[str, ...]:
    return (docker, "network", "inspect", network_name(sandbox))


def create_network_argv(docker: str, sandbox: str, *, isolated_gateway: bool) -> tuple[str, ...]:
    name = _slug(sandbox)
    argv: list[str] = [
        docker, "network", "create",
        "--driver", "bridge",
        "--internal",
        "--ipv6=false",
        "--label", f"{LABEL_SANDBOX}={name}",
        "--label", f"{LABEL_ROLE}={ROLE_SANDBOX_NETWORK}",
    ]  # fmt: skip
    if isolated_gateway:
        argv += ["--opt", ISOLATED_GATEWAY_OPTION]
    argv.append(network_name(name))
    return tuple(argv)


def remove_network_argv(docker: str, sandbox: str) -> tuple[str, ...]:
    return (docker, "network", "rm", network_name(sandbox))


def connect_network_argv(docker: str, sandbox: str, proxy_container: str) -> tuple[str, ...]:
    cp = _docker_name(proxy_container, "proxy container name")
    return (docker, "network", "connect", "--alias", CONTROL_PLANE_ALIAS, network_name(sandbox), cp)


def disconnect_network_argv(docker: str, sandbox: str, proxy_container: str) -> tuple[str, ...]:
    cp = _docker_name(proxy_container, "proxy container name")
    return (docker, "network", "disconnect", network_name(sandbox), cp)


def describe_argv(argv: Sequence[str]) -> str:
    """Argv for the journal. Safe: argv never holds secrets (the runner secret travels by env)."""
    return " ".join(argv)
