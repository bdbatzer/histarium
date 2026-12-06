"""Launcher configuration: a small TOML file, loaded strictly and checked against the host.

Two layers of checks:

- ``LauncherConfig`` (pure): unknown keys are errors; every path is absolute,
  normalized and made only of ``[A-Za-z0-9._+/-]`` (nothing that could change
  a Docker ``--mount`` value or a log line); the five data roots (definitions,
  workspaces, attachments, harness state, runner secrets) neither equal nor
  nest inside each other; the seccomp profile and the socket may not live under a root that a
  sandbox or the control plane can write; and the seccomp profile's sha256 is
  pinned (``seccomp_profile_sha256``).
- ``check_host`` (filesystem): repeats the overlap check on resolved paths
  (symlinks can make two distinct-looking roots the same directory), requires
  the roots to exist, requires the roots the launcher creates entries in to be
  owned by the launcher and not group- or world-writable (so the control plane
  cannot swap a per-sandbox directory for a symlink), and runs
  ``check_trusted_inputs``.

``check_trusted_inputs`` is also run before every start: the definitions and
workspace roots, the seccomp profile and the Docker CLI must be owned by root
or the launcher and not group- or world-writable, and the profile must still
match its pinned hash and deny unlisted syscalls (default action ERRNO or a
KILL variant; never ALLOW, LOG, TRACE, TRAP or NOTIFY).

The launcher refuses to run if any layer fails at startup.

The control plane is two containers (roadmap step 4c), each with its own contract (``proxy_mounts``,
``operator_mounts``; checked in ``engine.control_plane_problems`` before every start): only the proxy is ever
attached to a sandbox network, and its mounts may never include a launcher root, the launcher's socket
directory or the Docker socket.
"""

from __future__ import annotations

import grp
import hashlib
import json
import os
import re
import stat
import tomllib
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    ValidationError,
    model_validator,
)

MAX_CONFIG_BYTES = 64 * 1024
MAX_SECCOMP_BYTES = 1024 * 1024
DEFAULT_CONFIG_PATH = Path("/etc/histarium/launcher.toml")
MAX_STOP_TIMEOUT_SECONDS = 60

SAFE_PATH = re.compile(r"^(/[A-Za-z0-9._+-]+)+$")

SECCOMP_DENY_ACTIONS = frozenset({"SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_KILL_THREAD"})
SECCOMP_RULE_ACTIONS = SECCOMP_DENY_ACTIONS | {"SCMP_ACT_ALLOW"}


class ConfigError(ValueError):
    """The launcher configuration is invalid or does not match the host."""


def _safe_absolute_path(value: str) -> str:
    if value != "/" and value.endswith("/"):
        value = value.rstrip("/")
    if not SAFE_PATH.fullmatch(value):
        raise ValueError("path must be absolute and use only letters, digits and . _ + - / (no '//')")
    if ".." in PurePosixPath(value).parts or os.path.normpath(value) != value:
        raise ValueError("path must be normalized (no '.', '..' or repeated slashes)")
    return value


SafePath = Annotated[str, StringConstraints(min_length=2, max_length=1024), AfterValidator(_safe_absolute_path)]
DockerName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")]
GroupName = Annotated[str, StringConstraints(pattern=r"^[a-z_][a-z0-9_-]{0,31}$")]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
MountMode = Literal["ro", "rw"]
DOCKER_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock")

# The control plane's containers as ``deploy`` runs them (host path = container path): destination -> mode.
DEFAULT_PROXY_MOUNTS: dict[str, MountMode] = {
    "/var/lib/histarium-shared": "ro",  # access.db, the sign-ins and the operator's RPC socket (operator-written)
    "/var/lib/histarium-proxy": "rw",  # the proxy's own logs and its runner relay socket
    "/etc/histarium/credentials": "ro",
    "/etc/histarium/control-plane.toml": "ro",
}
DEFAULT_OPERATOR_MOUNTS: dict[str, MountMode] = {
    "/var/lib/histarium": "rw",
    "/var/lib/histarium-runs": "rw",  # recorded runs, on their own filesystem
    "/var/lib/histarium-shared": "rw",
    "/var/lib/histarium-proxy/relay": "ro",
    "/var/lib/histarium-gitlog/jobs": "rw",
    "/var/lib/histarium-gitlog/run": "ro",
    "/run/histarium": "ro",
    "/srv/histarium/sandboxes": "ro",
    "/srv/histarium/workspaces": "ro",
    "/srv/histarium/attachments": "rw",
    "/etc/histarium/credentials": "ro",
    "/etc/histarium/control-plane.toml": "ro",
}


def paths_overlap(a: Path | PurePosixPath, b: Path | PurePosixPath) -> bool:
    """True if *a* and *b* are the same path or one contains the other (lexically)."""
    pa, pb = PurePosixPath(a), PurePosixPath(b)
    return pa == pb or pa.is_relative_to(pb) or pb.is_relative_to(pa)


class LauncherConfig(BaseModel):
    """The whole launcher configuration. Defaults follow the roadmap's server layout."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    definitions_root: SafePath = "/srv/histarium/sandboxes"
    workspace_root: SafePath = "/srv/histarium/workspaces"
    attachments_root: SafePath = "/srv/histarium/attachments"
    # <sandbox>/ per sandbox, owned by the sandbox uid, mounted rw at /harness-state (harness conversations).
    harness_state_root: SafePath = "/srv/histarium/harness-state"
    runner_secrets_dir: SafePath = "/run/histarium/runner-secrets"
    seccomp_profile: SafePath = "/etc/histarium/seccomp.json"
    # Required: sha256 of the seccomp profile file, re-checked before every start.
    seccomp_profile_sha256: Sha256
    socket_path: SafePath = "/run/histarium/launcher.sock"
    docker_binary: SafePath = "/usr/bin/docker"
    # The sandbox-facing proxy: the only control-plane container attached to sandbox networks (alias control-plane).
    proxy_container: DockerName = "histarium-proxy"
    # The operator and supervisor: holds this socket and the runner secrets; never attached to a sandbox network.
    operator_container: DockerName = "histarium-operator"
    # Group of the operator container only: owns the socket, runner-secret files and attachments dirs.
    control_plane_group: GroupName = "histarium-cp"
    # The host uids each container must run as and the host AppArmor profile each must be under.
    # Required, no default: the proxy container's host uid (deploy.toml proxy_uid), checked before every start.
    proxy_uid: StrictInt = Field(ge=1, le=2**31 - 1)
    # Required, no default: the operator container's host uid (deploy.toml operator_uid). Its contract is checked
    # before every start, and it is the only peer whose thaw (the operator's Resume) is accepted.
    operator_uid: StrictInt = Field(ge=1, le=2**31 - 1)
    proxy_apparmor_profile: DockerName = "histarium-proxy"
    operator_apparmor_profile: DockerName = "histarium-operator"
    # Exactly the bind mounts each container must have (destination -> ro/rw, source = destination).
    proxy_mounts: dict[SafePath, MountMode] = Field(default_factory=lambda: dict(DEFAULT_PROXY_MOUNTS), max_length=32)
    operator_mounts: dict[SafePath, MountMode] = Field(default_factory=lambda: dict(DEFAULT_OPERATOR_MOUNTS),
                                                       max_length=32)  # fmt: skip
    stop_timeout_seconds: StrictInt = Field(default=10, ge=1, le=MAX_STOP_TIMEOUT_SECONDS)
    # Refuse to start sandboxes on Docker older than 28.0 (no isolated gateway mode). Setting this to
    # false is an explicit opt-out for development; every start then logs a SECURITY warning.
    require_isolated_gateway: StrictBool = True
    # When non-empty, only these peer uids (SO_PEERCRED, Linux) may use the socket.
    allowed_peer_uids: tuple[StrictInt, ...] = Field(default=(), max_length=16)
    # Peer uid 0 is refused unless this is true (a root control plane would defeat the ownership checks).
    allow_root_peer: StrictBool = False

    @model_validator(mode="after")
    def _check_layout(self) -> LauncherConfig:
        roots = self.roots()
        names = list(roots)
        for i, first in enumerate(names):
            for second in names[i + 1 :]:
                if paths_overlap(roots[first], roots[second]):
                    raise ValueError(f"{first} and {second} must not be the same directory or nested")
        writable_by_others = ("workspace_root", "attachments_root", "harness_state_root", "runner_secrets_dir")
        for field in ("seccomp_profile", "socket_path"):
            for root in writable_by_others if field == "seccomp_profile" else names:
                if paths_overlap(Path(getattr(self, field)), roots[root]):
                    raise ValueError(f"{field} must not be inside {root}")
        if self.proxy_container == self.operator_container:
            raise ValueError("proxy_container and operator_container must differ")
        if self.proxy_uid == self.operator_uid:
            raise ValueError("proxy_uid and operator_uid must differ")
        for path in self.proxy_mounts:
            reason = self.forbidden_for_proxy(path)
            if reason is not None:
                raise ValueError(f"proxy_mounts must not include {path} ({reason})")
        return self

    def forbidden_for_proxy(self, source: str) -> str | None:
        """Why the proxy container may not mount *source* (a launcher root, its socket, Docker); None if it may."""
        forbidden = [*self.roots().items(), ("the launcher socket's directory", Path(self.socket_path).parent)]
        forbidden += [("the Docker socket", Path(p)) for p in DOCKER_SOCKETS]
        for name, path in forbidden:
            if paths_overlap(Path(source), path):
                return name
        return None

    def roots(self) -> dict[str, Path]:
        return {
            "definitions_root": Path(self.definitions_root),
            "workspace_root": Path(self.workspace_root),
            "attachments_root": Path(self.attachments_root),
            "harness_state_root": Path(self.harness_state_root),
            "runner_secrets_dir": Path(self.runner_secrets_dir),
        }


def parse_config(text: str) -> LauncherConfig:
    """Parse TOML text into a validated config. Raises ``ConfigError``."""
    if len(text.encode()) > MAX_CONFIG_BYTES:
        raise ConfigError(f"config exceeds {MAX_CONFIG_BYTES} bytes")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML: {exc}") from None
    try:
        return LauncherConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid launcher config:\n{exc}") from None


def load_config(path: Path = DEFAULT_CONFIG_PATH) -> LauncherConfig:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from None
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        raise ConfigError("config must be UTF-8") from None
    return parse_config(text)


def resolve_group(name: str) -> int:
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        raise ConfigError(f"group {name!r} does not exist") from None


# ---------------------------------------------------------------------------
# Ownership and mode checks
# ---------------------------------------------------------------------------


def check_trusted_stat(st: os.stat_result, what: str) -> None:
    """Owned by root or the launcher, and not writable by group or others."""
    if st.st_uid not in (0, os.geteuid()):
        raise ConfigError(f"{what} must be owned by root or the launcher user")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConfigError(f"{what} must not be writable by group or others")


def check_trusted_path(path: Path, what: str, *, directory: bool, follow: bool = False) -> os.stat_result:
    """Stat *path* (without following a final symlink unless *follow*) and require a trusted dir or file."""
    try:
        st = os.stat(path) if follow else os.lstat(path)
    except OSError as exc:
        raise ConfigError(f"{what} {path}: {exc.strerror}") from None
    kind_ok = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)
    if not kind_ok:
        raise ConfigError(f"{what} {path} must be a {'directory' if directory else 'regular file'} (not a symlink)")
    check_trusted_stat(st, f"{what} {path}")
    return st


def check_owned_not_writable(path: Path, what: str) -> None:
    """Require *path* to be a real directory owned by the launcher itself and not group/world-writable."""
    st = check_trusted_path(path, what, directory=True)
    if st.st_uid != os.geteuid():
        raise ConfigError(f"{what} {path} must be owned by the launcher user (uid {os.geteuid()})")


def verify_seccomp_profile(config: LauncherConfig) -> None:
    """Trusted file, matching the pinned sha256, denying unlisted syscalls. Raises ``ConfigError``."""
    path = Path(config.seccomp_profile)
    check_trusted_path(path, "seccomp_profile", directory=False, follow=True)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_SECCOMP_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"seccomp_profile {path}: {exc.strerror}") from None
    if len(raw) > MAX_SECCOMP_BYTES:
        raise ConfigError("seccomp_profile is too large")
    if hashlib.sha256(raw).hexdigest() != config.seccomp_profile_sha256:
        raise ConfigError("seccomp_profile does not match seccomp_profile_sha256")
    check_seccomp_content(raw)


def check_seccomp_content(raw: bytes) -> None:
    try:
        profile = json.loads(raw)
    except ValueError:
        raise ConfigError("seccomp_profile is not valid JSON") from None
    if not isinstance(profile, dict) or profile.get("defaultAction") not in SECCOMP_DENY_ACTIONS:
        raise ConfigError("seccomp_profile defaultAction must be SCMP_ACT_ERRNO or a SCMP_ACT_KILL variant")
    rules = profile.get("syscalls", [])
    if not isinstance(rules, list):
        raise ConfigError("seccomp_profile syscalls must be a list")
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("action") not in SECCOMP_RULE_ACTIONS:
            raise ConfigError("seccomp_profile rule actions must be ALLOW, ERRNO or a KILL variant")


def check_trusted_inputs(config: LauncherConfig) -> None:
    """Run at startup and before every start. Raises ``ConfigError``."""
    check_trusted_path(Path(config.definitions_root), "definitions_root", directory=True)
    check_trusted_path(Path(config.workspace_root), "workspace_root", directory=True)
    verify_seccomp_profile(config)
    docker = Path(config.docker_binary)
    check_trusted_path(docker, "docker_binary", directory=False, follow=True)
    if not os.access(docker, os.X_OK):
        raise ConfigError(f"docker_binary {docker} is not executable")


def check_host(config: LauncherConfig) -> int:
    """Check the config against the filesystem; return the control-plane group id. Raises ``ConfigError``.

    The runner-secrets directory may be missing (it usually lives on ``/run``);
    ``secrets_store.prepare_secrets_dir`` creates it afterwards.
    """
    gid = resolve_group(config.control_plane_group)
    roots = config.roots()
    resolved: dict[str, Path] = {}
    for name, path in roots.items():
        if name != "runner_secrets_dir" and not path.is_dir():
            raise ConfigError(f"{name} {path} does not exist or is not a directory")
        resolved[name] = Path(os.path.realpath(path))
    names = list(resolved)
    for i, first in enumerate(names):
        for second in names[i + 1 :]:
            if paths_overlap(resolved[first], resolved[second]):
                raise ConfigError(f"{first} and {second} resolve to the same or nested directories")
    for root in ("workspace_root", "attachments_root", "harness_state_root", "runner_secrets_dir"):
        for field in ("seccomp_profile", "socket_path"):
            real = Path(os.path.realpath(getattr(config, field)))
            if paths_overlap(real, resolved[root]):
                raise ConfigError(f"{field} resolves inside {root}")
    check_owned_not_writable(roots["attachments_root"], "attachments_root")
    check_owned_not_writable(roots["harness_state_root"], "harness_state_root")
    if roots["runner_secrets_dir"].exists() or roots["runner_secrets_dir"].is_symlink():
        check_owned_not_writable(roots["runner_secrets_dir"], "runner_secrets_dir")
    check_trusted_inputs(config)
    return gid
