"""Docker access: run fixed argv lists through ``subprocess`` (no shell) and read observed state.

Why the Docker CLI and not the Docker SDK: the launcher needs a dozen fixed
commands, the CLI is already installed wherever Docker is, and argv lists are
easy to review and to unit-test as data. The SDK would add a dependency and a
second HTTP client to audit for no new capability.

``DockerRunner`` is the seam the tests replace with a fake. ``DockerEngine``
turns command results into observations: container state comes only from
``docker container inspect``, never from what the launcher just asked for.
A container that has the sandbox's name but not the launcher's labels is
never touched (``ForeignContainer``).

Engine requirements, checked before every start (cached once known):
- cgroup v2 (resource limits and the freezer behave as documented);
- Docker Engine 28.0 or later, for isolated gateway mode on internal networks
  (and well past the CVE-2024-29018 internal-network DNS fix). Older engines
  are refused unless ``require_isolated_gateway = false``, which logs a
  warning on every start.

Networks: ``ensure_network`` (re)creates ``histarium-sbx-<name>`` as an internal
bridge with IPv6 off and, where supported, isolated gateway mode; a
launcher-labelled network whose options are stale is recreated when nothing but
the proxy is attached; any other attached container refuses the start, and the
operator container above all (it must never be on a sandbox network).

The control plane is two containers (roadmap step 4c), and both are checked
before every start against their own contract (``control_plane_problems``):
running; exactly the configured uid (``proxy_uid`` / ``operator_uid``) with a
primary gid that is not 0 (nor, for the proxy, the ``control_plane_group``);
all capabilities dropped, none added, unprivileged; ``no-new-privileges`` and
no unconfined seccomp; its own AppArmor profile (``proxy_apparmor_profile`` /
``operator_apparmor_profile``); its own pid, ipc and user namespaces (no
``host`` or ``container:`` sharing) and no host network; no devices; a
read-only root filesystem; ``--init``; exactly the configured bind mounts
(``proxy_mounts`` / ``operator_mounts``) and nothing forbidden (the Docker
socket; for the proxy also the launcher's roots and socket directory); the
operator in the ``control_plane_group`` (the socket and runner secrets) and on
no sandbox network, the proxy not in that group. Only the proxy is attached to
a sandbox network, under the alias ``control-plane``. The uid checks assume
nothing else on the host runs as those uids and Docker does no user-namespace
remapping (``docs/security-overview.md``).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from shared_data.launcher import LAUNCHER_MESSAGE_MAX, LauncherReason, SandboxState

from . import docker_argv as argvs
from .config import DOCKER_SOCKETS, LauncherConfig, paths_overlap, resolve_group
from .log import truncate

logger = logging.getLogger(__name__)

DEFAULT_COMMAND_TIMEOUT = 30.0
RUN_COMMAND_TIMEOUT = 120.0
REMOVE_DEADLINE = 30.0
REMOVE_ATTEMPTS = 3
ISOLATED_GATEWAY_MIN_VERSION = (28, 0)
"""Docker Engine release that added ``gateway_mode_ipv4=isolated`` for internal bridge networks."""
FIXED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_PASSTHROUGH_ENV = ("DOCKER_HOST", "DOCKER_CONFIG", "HOME")
_NO_SUCH_CONTAINER = re.compile(rb"no such (container|object)", re.IGNORECASE)
_NO_SUCH_NETWORK = re.compile(rb"no such network|network \S+ not found", re.IGNORECASE)
_NO_SUCH_IMAGE = re.compile(rb"no such image", re.IGNORECASE)
_NUMERIC_USER = re.compile(r"^([0-9]+):([0-9]+)$")
_NNP = ("no-new-privileges", "no-new-privileges:true", "no-new-privileges=true")
_DAEMON_UNREACHABLE = re.compile(rb"cannot connect to the docker daemon|is the docker daemon running", re.IGNORECASE)
_SAFE_MESSAGE = re.compile(r"[^A-Za-z0-9 _.,:;()'+-]")


class EngineFailure(Exception):
    """Docker failed, timed out, or returned something the launcher will not act on.

    The text is for the journal; ``reason`` and ``message`` (fixed words, or a
    configured container name and a field) are what the response carries.
    """

    def __init__(self, text: str, reason: LauncherReason = LauncherReason.DOCKER_FAILED,
                 message: str | None = None) -> None:  # fmt: skip
        super().__init__(text)
        self.reason = reason
        self.message = message


class ForeignContainer(EngineFailure):
    """A container with the sandbox's name exists but was not created by the launcher."""

    def __init__(self, text: str) -> None:
        super().__init__(text, LauncherReason.FOREIGN_CONTAINER)


class ImageRefused(Exception):
    """The definition's image is missing locally or unsuitable (for example it declares a VOLUME)."""

    def __init__(self, text: str, reason: LauncherReason) -> None:
        super().__init__(text)
        self.reason = reason


def contract_message(container: str, problem: str, more: int) -> str:
    """``<container> does not match its contract: <field>``, kept inside the response's character set."""
    text = f"{container} does not match its contract: {problem}" + (f" (and {more} more)" if more else "")
    return _SAFE_MESSAGE.sub("_", text)[:LAUNCHER_MESSAGE_MAX]


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True)
class Observation:
    state: SandboxState
    labels: Mapping[str, str]


class DockerRunner(Protocol):
    async def run(
        self, argv: Sequence[str], *, extra_env: Mapping[str, str] | None = None, timeout: float
    ) -> CommandResult: ...


class SubprocessDockerRunner:
    """Runs argv with ``asyncio.create_subprocess_exec``: no shell, fixed PATH, minimal environment."""

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        source = os.environ if environ is None else environ
        self._base_env = {"PATH": FIXED_PATH, "LANG": "C.UTF-8"}
        self._base_env.update({key: source[key] for key in _PASSTHROUGH_ENV if key in source})

    async def run(
        self, argv: Sequence[str], *, extra_env: Mapping[str, str] | None = None, timeout: float
    ) -> CommandResult:
        env = dict(self._base_env)
        env.update(extra_env or {})
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout)
        except BaseException:  # timeout or cancellation: never leave a docker CLI running
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
            raise
        assert proc.returncode is not None
        return CommandResult(proc.returncode, stdout, stderr)


def map_state(status: str, paused: bool) -> SandboxState:
    if paused or status == "paused":
        return SandboxState.FROZEN
    if status == "running":
        return SandboxState.RUNNING
    if status in ("created", "exited", "dead"):
        return SandboxState.STOPPED
    return SandboxState.UNKNOWN  # restarting, removing, or anything new


def parse_version(text: str) -> tuple[int, int] | None:
    match = re.match(r"^\s*(\d+)\.(\d+)", text)
    return (int(match.group(1)), int(match.group(2))) if match else None


def _json_list(stdout: bytes) -> list[dict[str, Any]]:
    try:
        data = json.loads(stdout)
    except ValueError:
        raise EngineFailure("docker returned invalid JSON") from None
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise EngineFailure("docker returned an unexpected inspect shape")
    return data


def _first_json_object(stdout: bytes) -> dict[str, Any]:
    data = _json_list(stdout)
    if len(data) != 1:
        raise EngineFailure("docker returned an unexpected inspect shape")
    return data[0]


def _labels(info: Mapping[str, Any]) -> dict[str, str]:
    labels = (info.get("Config") or {}).get("Labels") or {}
    return {str(k): str(v) for k, v in labels.items()} if isinstance(labels, dict) else {}


def container_problems(
    info: Mapping[str, Any], expected_binds: Sequence[tuple[str, str, bool]], network: str
) -> list[str]:
    """Differences between an inspected sandbox container and what the launcher asked for."""
    problems: list[str] = []
    hc = info.get("HostConfig") or {}
    config = info.get("Config") or {}
    if hc.get("ReadonlyRootfs") is not True:
        problems.append("root filesystem is writable")
    if [str(c).upper().removeprefix("CAP_") for c in hc.get("CapDrop") or []] != ["ALL"]:
        problems.append("capabilities are not all dropped")
    if hc.get("CapAdd"):
        problems.append("capabilities were added")
    if hc.get("Privileged"):
        problems.append("container is privileged")
    if config.get("User") != argvs.SANDBOX_USER:
        problems.append("container user differs")
    security = [str(opt) for opt in hc.get("SecurityOpt") or []]
    if not any(opt in _NNP for opt in security):
        problems.append("no-new-privileges is not set")
    if not any(opt.startswith("seccomp") and "unconfined" not in opt for opt in security):
        problems.append("seccomp profile is not set")
    if info.get("AppArmorProfile") != argvs.APPARMOR_PROFILE:
        problems.append("AppArmor profile differs")
    if hc.get("NetworkMode") != network or set((info.get("NetworkSettings") or {}).get("Networks") or {}) != {network}:
        problems.append("container networks differ")
    mounts = info.get("Mounts") or []
    if any(m.get("Type") != "bind" for m in mounts):
        problems.append("container has a non-bind mount (volume)")
    actual = sorted((str(m.get("Destination")), str(m.get("Source")), not m.get("RW", True)) for m in mounts)
    if actual != sorted(expected_binds):
        problems.append("container mounts differ")
    return problems


def control_plane_problems(
    info: Mapping[str, Any], *, role: str, config: LauncherConfig, cp_gid: int
) -> list[str]:
    """Differences between an inspected control-plane container and its contract (*role*: proxy or operator)."""
    problems: list[str] = []
    hc = info.get("HostConfig") or {}
    if not (info.get("State") or {}).get("Running"):
        problems.append("not running")
    groups = {str(g) for g in hc.get("GroupAdd") or []}
    in_cp_group = str(cp_gid) in groups or config.control_plane_group in groups
    user = _NUMERIC_USER.fullmatch(str((info.get("Config") or {}).get("User") or ""))
    expected_uid = config.proxy_uid if role == "proxy" else config.operator_uid
    if user is None:
        problems.append("user is not a numeric uid:gid")
    else:
        if int(user.group(1)) != expected_uid:
            problems.append(f"uid is not {expected_uid}")
        if int(user.group(2)) == 0:
            problems.append("primary gid is 0")
        elif role == "proxy" and int(user.group(2)) == cp_gid:
            problems.append(f"primary gid is the {config.control_plane_group} group")
    security = [str(opt) for opt in hc.get("SecurityOpt") or []]
    if not any(opt in _NNP for opt in security):
        problems.append("no-new-privileges is not set")
    if any(opt.startswith("seccomp") and "unconfined" in opt for opt in security):
        problems.append("seccomp is unconfined")
    profile = config.proxy_apparmor_profile if role == "proxy" else config.operator_apparmor_profile
    if info.get("AppArmorProfile") != profile:
        problems.append(f"AppArmor profile is not {profile}")
    if hc.get("PidMode") or hc.get("UsernsMode"):
        problems.append("shares a pid or user namespace")
    if str(hc.get("IpcMode") or "private") not in ("private", "shareable", "none"):
        problems.append("shares an ipc namespace")
    network_mode = str(hc.get("NetworkMode") or "")
    if network_mode == "host" or network_mode.startswith("container:"):
        problems.append("uses the host's or another container's network")
    if hc.get("Devices"):
        problems.append("has devices")
    if [str(c).upper().removeprefix("CAP_") for c in hc.get("CapDrop") or []] != ["ALL"]:
        problems.append("capabilities are not all dropped")
    if hc.get("CapAdd"):
        problems.append("has added capabilities")
    if hc.get("Privileged"):
        problems.append("is privileged")
    if hc.get("ReadonlyRootfs") is not True:
        problems.append("root filesystem is writable")
    if hc.get("Init") is not True:
        problems.append("does not run with --init")
    expected = config.proxy_mounts if role == "proxy" else config.operator_mounts
    mounts = info.get("Mounts") or []
    if any(m.get("Type") != "bind" for m in mounts):
        problems.append("has a mount that is not a bind mount")
    actual = {str(m.get("Destination")): ("ro" if not m.get("RW", True) else "rw") for m in mounts}
    if actual != dict(expected) or any(str(m.get("Source")) != str(m.get("Destination")) for m in mounts):
        problems.append("mounts differ from its contract")
    for mount in mounts:
        source = str(mount.get("Source"))
        if any(paths_overlap(Path(source), Path(sock)) for sock in DOCKER_SOCKETS):
            problems.append("mounts the Docker socket")
        reason = config.forbidden_for_proxy(source) if role == "proxy" else None
        if reason is not None:
            problems.append(f"mounts {reason}")
    networks = set((info.get("NetworkSettings") or {}).get("Networks") or {})
    if role == "operator":
        if not in_cp_group:
            problems.append(f"is not in the {config.control_plane_group} group")
        if any(n.startswith(argvs.NETWORK_PREFIX) for n in networks):
            problems.append("is attached to a sandbox network")
    elif in_cp_group:
        problems.append(f"is in the {config.control_plane_group} group (launcher socket and runner secrets)")
    return problems


def network_problems(network: Mapping[str, Any], *, isolated: bool) -> list[str]:
    """Option drift on a launcher-labelled network (recreated when nothing else is attached)."""
    problems: list[str] = []
    if network.get("Driver") != "bridge":
        problems.append("driver is not bridge")
    if network.get("Internal") is not True:
        problems.append("network is not internal")
    if network.get("EnableIPv6"):
        problems.append("IPv6 is enabled")
    mode = (network.get("Options") or {}).get(argvs.GATEWAY_MODE_OPTION)
    if isolated and mode != "isolated":
        problems.append("isolated gateway mode is not set")
    return problems


def _contract_failure(operator: str, problems: Sequence[tuple[str, str]]) -> EngineFailure:
    """The response for broken contracts: the operator on a sandbox network has its own reason (it is the worst)."""
    if (operator, "is attached to a sandbox network") in problems:
        return EngineFailure("the operator container is on a sandbox network",
                             LauncherReason.OPERATOR_ON_SANDBOX_NETWORK)  # fmt: skip
    container, problem = problems[0]
    return EngineFailure("control-plane containers do not match their contracts", LauncherReason.CONTROL_PLANE_CONTRACT,
                         contract_message(container, problem, len(problems) - 1))  # fmt: skip


class DockerEngine:
    remove_settle_interval = 0.5  # seconds between removal checks after a failed or preempted run

    def __init__(self, config: LauncherConfig, runner: DockerRunner) -> None:
        self._config = config
        self._runner = runner
        self._docker = config.docker_binary
        self._version: tuple[int, int] | None = None
        self._cgroup: str | None = None

    async def _run(
        self,
        argv: Sequence[str],
        *,
        timeout: float = DEFAULT_COMMAND_TIMEOUT,
        extra_env: Mapping[str, str] | None = None,
        check: bool = True,
    ) -> CommandResult:
        try:
            result = await self._runner.run(argv, extra_env=extra_env, timeout=timeout)
        except TimeoutError:
            logger.error("docker command timed out", extra={"argv": argvs.describe_argv(argv), "timeout": timeout})
            raise EngineFailure("docker command timed out", LauncherReason.DOCKER_UNAVAILABLE) from None
        except OSError as exc:
            logger.error("docker command could not run", extra={"argv": argvs.describe_argv(argv), "detail": str(exc)})
            raise EngineFailure("docker command could not run", LauncherReason.DOCKER_UNAVAILABLE) from None
        if check and result.returncode != 0:
            self._log_failure(argv, result)
            raise self._failure("docker command failed", result)
        return result

    @staticmethod
    def _failure(text: str, result: CommandResult) -> EngineFailure:
        """A failed command; a daemon that is down is ``docker_unavailable`` (Docker's words stay in the journal)."""
        unreachable = _DAEMON_UNREACHABLE.search(result.stderr)
        return EngineFailure(text, LauncherReason.DOCKER_UNAVAILABLE if unreachable else LauncherReason.DOCKER_FAILED)

    @staticmethod
    def _log_failure(argv: Sequence[str], result: CommandResult) -> None:
        logger.error(
            "docker command failed",
            extra={
                "argv": argvs.describe_argv(argv),
                "returncode": result.returncode,
                "detail": truncate(result.stderr),
            },
        )

    # -- engine requirements -----------------------------------------------

    async def server_version(self) -> tuple[int, int] | None:
        if self._version is None:
            try:
                result = await self._run(argvs.server_version_argv(self._docker))
                self._version = parse_version(result.stdout.decode("ascii", errors="replace"))
            except EngineFailure:
                pass
            if self._version is not None:
                logger.info("docker server version", extra={"docker_version": ".".join(map(str, self._version))})
        return self._version

    async def cgroup_version(self) -> str | None:
        if self._cgroup is None:
            try:
                result = await self._run(argvs.cgroup_version_argv(self._docker))
                value = result.stdout.decode("ascii", errors="replace").strip()
                self._cgroup = value if value.isdigit() else None
            except EngineFailure:
                pass
        return self._cgroup

    async def isolated_gateway_supported(self) -> bool:
        version = await self.server_version()
        return version is not None and version >= ISOLATED_GATEWAY_MIN_VERSION

    async def check_requirements(self) -> None:
        """Raise ``EngineFailure`` unless the engine may host a sandbox."""
        cgroup = await self.cgroup_version()
        if cgroup != "2":
            logger.error("docker does not report cgroup v2; refusing to start sandboxes", extra={"cgroup": cgroup})
            raise EngineFailure("cgroup v2 required", LauncherReason.ENGINE_UNSUPPORTED)
        if not await self.isolated_gateway_supported():
            if self._config.require_isolated_gateway:
                logger.error("Docker Engine 28.0 or later is required (isolated gateway mode); refusing to start")
                raise EngineFailure("docker too old for isolated gateway mode", LauncherReason.ENGINE_UNSUPPORTED)
            logger.warning(
                "SECURITY: require_isolated_gateway = false and Docker is older than 28.0 or unreadable: sandboxes "
                "can reach the host's bridge address; host firewall rules are the only barrier"
            )

    # -- observation -------------------------------------------------------

    async def _inspect_sandbox(self, sandbox: str) -> dict[str, Any] | None:
        argv = argvs.inspect_container_argv(self._docker, sandbox)
        result = await self._run(argv, check=False)
        if result.returncode != 0:
            if _NO_SUCH_CONTAINER.search(result.stderr):
                return None
            self._log_failure(argv, result)
            raise self._failure("docker inspect failed", result)
        info = _first_json_object(result.stdout)
        labels = _labels(info)
        if labels.get(argvs.LABEL_SANDBOX) != sandbox or labels.get(argvs.LABEL_ROLE) != argvs.ROLE_SANDBOX:
            logger.error("container with sandbox name lacks launcher labels; refusing to touch it",
                         extra={"sandbox": sandbox})  # fmt: skip
            raise ForeignContainer("container is not a launcher-managed sandbox")
        return info

    async def observe_full(self, sandbox: str) -> Observation:
        info = await self._inspect_sandbox(sandbox)
        if info is None:
            return Observation(SandboxState.ABSENT, {})
        state = info.get("State") or {}
        return Observation(map_state(str(state.get("Status", "")), bool(state.get("Paused", False))), _labels(info))

    async def observe(self, sandbox: str) -> SandboxState:
        """Observed container state. Raises ``EngineFailure`` (incl. ``ForeignContainer``)."""
        return (await self.observe_full(sandbox)).state

    async def container_problems(
        self, sandbox: str, expected_binds: Sequence[tuple[str, str, bool]]
    ) -> list[str]:
        info = await self._inspect_sandbox(sandbox)
        if info is None:
            return ["container disappeared"]
        return container_problems(info, expected_binds, argvs.network_name(sandbox))

    async def sandboxes_using(self, workspace: str, exclude_sandbox: str) -> list[str]:
        """Names of other running or paused sandbox containers whose bind mounts or label overlap *workspace*."""
        listing = await self._run(argvs.list_sandbox_containers_argv(self._docker))
        ids = [line for line in listing.stdout.decode("ascii", errors="replace").split() if line]
        if not ids:
            return []
        infos = _json_list((await self._run(argvs.inspect_containers_argv(self._docker, ids))).stdout)
        own = argvs.container_name(exclude_sandbox)
        users: list[str] = []
        for info in infos:
            name = str(info.get("Name", "")).lstrip("/")
            if name == own:
                continue
            sources = [str(m.get("Source", "")) for m in info.get("Mounts") or [] if m.get("Type") == "bind"]
            label = _labels(info).get(argvs.LABEL_WORKSPACE)
            if label:
                sources.append(label)
            if any(src.startswith("/") and paths_overlap(Path(src), Path(workspace)) for src in sources):
                users.append(name or "?")
        return users

    async def resolve_image(self, image: str) -> str:
        """The local image ID for *image*. Raises ``ImageRefused`` or ``EngineFailure``."""
        argv = argvs.image_inspect_argv(self._docker, image)
        result = await self._run(argv, check=False)
        if result.returncode != 0:
            if _NO_SUCH_IMAGE.search(result.stderr):
                raise ImageRefused("image is not present locally", LauncherReason.IMAGE_MISSING)
            self._log_failure(argv, result)
            raise self._failure("docker image inspect failed", result)
        info = _first_json_object(result.stdout)
        if (info.get("Config") or {}).get("Volumes"):
            raise ImageRefused("image declares a VOLUME, which would create writable host storage",
                               LauncherReason.IMAGE_REFUSED)  # fmt: skip
        image_id = str(info.get("Id", ""))
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            raise EngineFailure("docker returned an unexpected image id")
        return image_id

    # -- lifecycle ---------------------------------------------------------

    async def run_container(self, argv: Sequence[str], env: Mapping[str, str]) -> None:
        """Run *argv*; *env* holds the values of the variables it names with ``--env`` (``argvs.runner_env``)."""
        await self._run(argv, timeout=RUN_COMMAND_TIMEOUT, extra_env=env)

    async def stop(self, sandbox: str) -> bool:
        timeout = self._config.stop_timeout_seconds
        argv = argvs.stop_argv(self._docker, sandbox, timeout)
        result = await self._run(argv, timeout=timeout + DEFAULT_COMMAND_TIMEOUT, check=False)
        if result.returncode != 0:
            self._log_failure(argv, result)
        return result.returncode == 0

    async def kill(self, sandbox: str) -> bool:
        argv = argvs.kill_argv(self._docker, sandbox)
        result = await self._run(argv, check=False)
        if result.returncode != 0:
            self._log_failure(argv, result)
        return result.returncode == 0

    async def remove(self, sandbox: str) -> None:
        argv = argvs.remove_argv(self._docker, sandbox)
        result = await self._run(argv, check=False)
        if result.returncode != 0 and not _NO_SUCH_CONTAINER.search(result.stderr):
            self._log_failure(argv, result)
            raise self._failure("docker rm failed", result)

    async def remove_until_absent(
        self, sandbox: str, *, settle: bool, deadline: float = REMOVE_DEADLINE
    ) -> SandboxState:
        """``rm --force --volumes`` and inspect until absent; with *settle*, require it to stay absent.

        *settle* covers a ``docker run`` whose CLI was killed (timeout or preemption)
        while the daemon was still creating the container, which can then appear
        after a first removal; it keeps trying until *deadline*. Without it (stop,
        kill, leftovers) the launcher makes ``REMOVE_ATTEMPTS`` attempts. Returns the
        last observed state.
        """
        end = time.monotonic() + deadline
        absent_streak = 0
        attempts = 0
        state = SandboxState.UNKNOWN
        while True:
            attempts += 1
            try:
                await self.remove(sandbox)
                state = await self.observe(sandbox)
            except EngineFailure:
                state = SandboxState.UNKNOWN
            if state is SandboxState.ABSENT:
                absent_streak += 1
                if not settle or absent_streak >= 3:
                    return state
            else:
                absent_streak = 0
            if time.monotonic() >= end or (not settle and attempts >= REMOVE_ATTEMPTS):
                logger.error("container still present after removal deadline", extra={"sandbox": sandbox})
                return state
            await asyncio.sleep(self.remove_settle_interval)

    async def pause(self, sandbox: str) -> None:
        await self._run(argvs.pause_argv(self._docker, sandbox))

    async def unpause(self, sandbox: str) -> None:
        await self._run(argvs.unpause_argv(self._docker, sandbox))

    # -- network -----------------------------------------------------------

    async def _inspect_network(self, sandbox: str) -> dict[str, Any] | None:
        argv = argvs.inspect_network_argv(self._docker, sandbox)
        result = await self._run(argv, check=False)
        if result.returncode != 0:
            if _NO_SUCH_NETWORK.search(result.stderr):
                return None
            self._log_failure(argv, result)
            raise self._failure("docker network inspect failed", result)
        return _first_json_object(result.stdout)

    async def _control_plane(self) -> dict[str, Any]:
        """Inspect both control-plane containers, check each against its contract; return the proxy's inspect."""
        config = self._config
        found: dict[str, dict[str, Any]] = {}
        problems: list[tuple[str, str]] = []  # (container, problem)
        cp_gid = resolve_group(config.control_plane_group)
        for role, name in (("operator", config.operator_container), ("proxy", config.proxy_container)):
            argv = argvs.inspect_named_container_argv(self._docker, name)
            result = await self._run(argv, check=False)
            if result.returncode != 0:
                if not _NO_SUCH_CONTAINER.search(result.stderr):
                    self._log_failure(argv, result)
                    raise self._failure("docker inspect of a control-plane container failed", result)
                logger.error("control-plane container does not exist", extra={"container": name})
                raise EngineFailure("control-plane container missing", LauncherReason.CONTROL_PLANE_MISSING,
                                    _SAFE_MESSAGE.sub("_", f"{name} does not exist (run deploy up)"))  # fmt: skip
            info = _first_json_object(result.stdout)
            found[role] = info
            problems += [(name, p) for p in control_plane_problems(info, role=role, config=config, cp_gid=cp_gid)]
        if problems:
            logger.error("control-plane containers refused", extra={"problems": [f"{c} {p}" for c, p in problems]})
            raise _contract_failure(config.operator_container, problems)
        return found["proxy"]

    async def ensure_network(self, sandbox: str) -> None:
        """Create or validate the sandbox's internal network and attach the proxy (only the proxy) to it."""
        proxy = self._config.proxy_container
        operator = self._config.operator_container
        own = argvs.container_name(sandbox)
        name = argvs.network_name(sandbox)
        await self._control_plane()
        isolated = await self.isolated_gateway_supported()
        network = await self._inspect_network(sandbox)
        if network is not None:
            labels = network.get("Labels") or {}
            if labels.get(argvs.LABEL_SANDBOX) != sandbox or labels.get(argvs.LABEL_ROLE) != argvs.ROLE_SANDBOX_NETWORK:
                logger.error("existing network is not launcher-made; refusing to use it", extra={"network": name})
                raise EngineFailure("network is not a Histarium sandbox network",
                                    LauncherReason.SANDBOX_NETWORK_CONFLICT)
            attached = {str(c.get("Name")) for c in (network.get("Containers") or {}).values() if isinstance(c, dict)}
            if operator in attached:
                logger.error("the operator container is on a sandbox network", extra={"network": name})
                raise EngineFailure("the operator container must never be on a sandbox network",
                                    LauncherReason.OPERATOR_ON_SANDBOX_NETWORK)  # fmt: skip
            extra = attached - {proxy, own}
            if extra:
                logger.error("unexpected containers on sandbox network",
                             extra={"network": name, "containers": sorted(extra)})  # fmt: skip
                raise EngineFailure("sandbox network has unexpected containers",
                                    LauncherReason.SANDBOX_NETWORK_CONFLICT)  # fmt: skip
            stale = network_problems(network, isolated=isolated)
            if stale:
                if own in attached:
                    raise EngineFailure("stale sandbox network still has its sandbox attached",
                                        LauncherReason.SANDBOX_NETWORK_CONFLICT)  # fmt: skip
                logger.warning("recreating stale sandbox network", extra={"network": name, "problems": stale})
                if proxy in attached:
                    await self._run(argvs.disconnect_network_argv(self._docker, sandbox, proxy))
                await self._run(argvs.remove_network_argv(self._docker, sandbox))
                network = None
        if network is None:
            await self._run(argvs.create_network_argv(self._docker, sandbox, isolated_gateway=isolated))
            network = await self._inspect_network(sandbox)
            if network is None or network_problems(network, isolated=isolated):
                raise EngineFailure("new sandbox network does not have the expected options",
                                    LauncherReason.SANDBOX_NETWORK_INVALID)  # fmt: skip
        if isolated:
            logger.info("sandbox network uses isolated gateway mode", extra={"network": name})
        else:
            logger.warning("SECURITY: sandbox network without isolated gateway mode; the host bridge is reachable",
                           extra={"network": name})  # fmt: skip
        attached = {str(c.get("Name")) for c in (network.get("Containers") or {}).values() if isinstance(c, dict)}
        if proxy not in attached:
            await self._run(argvs.connect_network_argv(self._docker, sandbox, proxy))
        info = await self._control_plane()
        aliases = (((info.get("NetworkSettings") or {}).get("Networks") or {}).get(name) or {}).get("Aliases") or []
        if argvs.CONTROL_PLANE_ALIAS not in aliases:
            logger.error("the proxy is attached without its alias", extra={"network": name})
            raise EngineFailure("the proxy lacks the control-plane alias on the sandbox network",
                                LauncherReason.CONTROL_PLANE_CONTRACT,
                                contract_message(self._config.proxy_container, "no control-plane alias on the sandbox "
                                                 "network", 0))  # fmt: skip
