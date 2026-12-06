"""Shared fixtures: a temporary host layout, a launcher config for it, and a fake Docker runner."""

from __future__ import annotations

import asyncio
import grp
import hashlib
import json
import os
import shutil
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from histarium_launcher.config import DEFAULT_OPERATOR_MOUNTS, DEFAULT_PROXY_MOUNTS, LauncherConfig
from histarium_launcher.engine import CommandResult

REPO_ROOT = Path(__file__).resolve().parents[2]
SECCOMP_SOURCE = REPO_ROOT / "deploy" / "seccomp.json"
TEMPLATE = REPO_ROOT / "launcher" / "examples" / "sandbox-template"
CP_NAME = "histarium-proxy"  # the control-plane container attached to sandbox networks
OPERATOR_NAME = "histarium-operator"


def control_plane_container(name: str, role: str) -> dict[str, Any]:
    """An inspected control-plane container that matches its contract (``engine.control_plane_problems``)."""
    mounts = DEFAULT_PROXY_MOUNTS if role == "proxy" else DEFAULT_OPERATOR_MOUNTS
    return {
        "Name": "/" + name,
        "State": {"Status": "running", "Running": True, "Paused": False},
        "Config": {"Labels": {}, "User": "10002:10002" if role == "proxy" else "10001:10001"},
        "AppArmorProfile": f"histarium-{role}",
        "HostConfig": {"CapAdd": None, "CapDrop": ["ALL"], "Privileged": False, "ReadonlyRootfs": True, "Init": True,
                       "GroupAdd": ["4242"] if role == "proxy" else [str(os.getgid())],
                       "SecurityOpt": ["no-new-privileges:true", f"apparmor=histarium-{role}"],
                       "PidMode": "", "IpcMode": "private", "UsernsMode": "", "NetworkMode": f"histarium-{role}",
                       "Devices": []},  # fmt: skip
        "NetworkSettings": {"Networks": {f"histarium-{role}": {"Aliases": None}}},
        "Mounts": [{"Type": "bind", "Source": d, "Destination": d, "RW": mode == "rw"} for d, mode in mounts.items()],
    }


def current_group_name() -> str:
    return grp.getgrgid(os.getgid()).gr_name


@dataclass
class Host:
    base: Path
    definitions: Path
    workspaces: Path
    attachments: Path
    harness_state: Path
    secrets: Path
    seccomp: Path
    docker: Path
    socket: Path
    config: LauncherConfig
    gid: int

    def add_project(
        self, name: str, *, image: str = "histarium-sandbox-demo:1", git: bool = True, extra: str = ""
    ) -> Path:
        workspace = self.workspaces / name
        workspace.mkdir(exist_ok=True)
        if git:
            (workspace / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
            (workspace / ".git" / "config").write_text("[core]\n")
        project_dir = self.definitions / name
        project_dir.mkdir(exist_ok=True)
        os.chmod(project_dir, 0o755)  # explicit: don't depend on the umask (Ubuntu's default 002 is group-writable)
        shutil.copyfile(TEMPLATE / ".dockerignore", project_dir / ".dockerignore")
        definition = project_dir / "sandbox.yaml"
        definition.write_text(
            f"name: {name}\nworkspace: {name}\nharnesses: [claude-code]\nimage: {image}\n"
            "limits: {memory_mib: 2048, cpus: 2, pids: 256}\nsecurity: {freeze_timeout_minutes: 60}\n" + extra
        )
        os.chmod(definition, 0o644)
        return workspace


def make_host(base: Path, **overrides: Any) -> Host:
    definitions = base / "defs"
    workspaces = base / "ws"
    attachments = base / "att"
    harness_state = base / "hs"
    secrets = base / "run" / "secrets"
    etc = base / "etc"
    for directory in (definitions, workspaces, attachments, harness_state, etc, base / "run"):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o755)
    seccomp = etc / "seccomp.json"
    shutil.copyfile(SECCOMP_SOURCE, seccomp)
    os.chmod(seccomp, 0o644)  # explicit: don't depend on the umask
    docker = etc / "docker"
    docker.write_text("#!/bin/sh\nexit 0\n")
    docker.chmod(0o755)
    socket_path = base / "run" / "l.sock"
    values: dict[str, Any] = {
        "seccomp_profile_sha256": hashlib.sha256(seccomp.read_bytes()).hexdigest(),
        "operator_uid": 10001,
        "proxy_uid": 10002,
        "definitions_root": str(definitions),
        "workspace_root": str(workspaces),
        "attachments_root": str(attachments),
        "harness_state_root": str(harness_state),
        "runner_secrets_dir": str(secrets),
        "seccomp_profile": str(seccomp),
        "socket_path": str(socket_path),
        "docker_binary": str(docker),
        "proxy_container": CP_NAME,
        "operator_container": OPERATOR_NAME,
        "control_plane_group": current_group_name(),
        "stop_timeout_seconds": 3,
    }
    values.update(overrides)
    config = LauncherConfig.model_validate(values)
    return Host(
        base=base,
        definitions=definitions,
        workspaces=workspaces,
        attachments=attachments,
        harness_state=harness_state,
        secrets=secrets,
        seccomp=seccomp,
        docker=docker,
        socket=socket_path,
        config=config,
        gid=os.getgid(),
    )


@pytest.fixture
def short_base() -> Iterator[Path]:
    # Unix socket paths are limited to ~104 bytes on macOS; pytest's tmp_path can exceed that.
    base = Path(os.path.realpath(tempfile.mkdtemp(prefix="gl")))
    os.chmod(base, 0o755)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


@pytest.fixture
def host(short_base: Path) -> Host:
    return make_host(short_base)


# ---------------------------------------------------------------------------
# Fake Docker
# ---------------------------------------------------------------------------


def _labels(argv: Sequence[str]) -> dict[str, str]:
    labels: dict[str, str] = {}
    for flag, value in zip(argv, argv[1:]):
        if flag == "--label":
            key, _, val = value.partition("=")
            labels[key] = val
    return labels


def _flag_values(argv: Sequence[str], flag: str) -> list[str]:
    return [value for current, value in zip(argv, argv[1:]) if current == flag]


def _flag_value(argv: Sequence[str], flag: str) -> str | None:
    values = _flag_values(argv, flag)
    return values[0] if values else None


def fake_id(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


def image_id(ref: str) -> str:
    return "sha256:" + hashlib.sha256(ref.encode()).hexdigest()


@dataclass
class FakeDocker:
    """In-memory stand-in for the Docker CLI. Records every argv and the extra env it got.

    Containers are dicts with the subset of ``docker container inspect`` the
    launcher reads. ``run_tamper`` can alter a container right after ``run``.
    """

    server_version: str = "28.1.1"
    cgroup_version: str = "2"
    cp_name: str = CP_NAME
    run_exits_immediately: bool = False
    calls: list[tuple[str, ...]] = field(default_factory=list)
    envs: list[dict[str, str]] = field(default_factory=list)
    containers: dict[str, dict[str, Any]] = field(default_factory=dict)
    networks: dict[str, dict[str, Any]] = field(default_factory=dict)
    images: dict[str, dict[str, Any]] = field(default_factory=dict)
    gates: dict[str, asyncio.Event] = field(default_factory=dict)
    entered: dict[str, asyncio.Event] = field(default_factory=dict)
    fail: set[str] = field(default_factory=set)
    run_tamper: Callable[[dict[str, Any]], None] | None = None
    late_container: bool = False  # 'container run' times out; the container appears two inspects later
    pending_late: tuple[str, dict[str, Any]] | None = None
    late_countdown: int = 0

    def __post_init__(self) -> None:
        self.containers[self.cp_name] = control_plane_container(self.cp_name, "proxy")
        self.containers[OPERATOR_NAME] = control_plane_container(OPERATOR_NAME, "operator")

    def keys(self) -> list[str]:
        return [" ".join(call[1:3]) for call in self.calls]

    def gate(self, key: str) -> tuple[asyncio.Event, asyncio.Event]:
        self.gates[key] = asyncio.Event()
        self.entered[key] = asyncio.Event()
        return self.gates[key], self.entered[key]

    def status(self, name: str) -> str | None:
        c = self.containers.get(name)
        if c is None:
            return None
        return "paused" if c["State"]["Paused"] else c["State"]["Status"]

    def add_container(self, name: str, sandbox: str | None, status: str = "running", paused: bool = False,
                      mounts: list[dict[str, Any]] | None = None, labels: dict[str, str] | None = None) -> None:
        base = {"histarium.sandbox": sandbox, "histarium.role": "sandbox"} if sandbox else {"other": "x"}
        self.containers[name] = {
            "Name": "/" + name,
            "State": {"Status": status, "Running": status == "running", "Paused": paused},
            "Config": {"Labels": {**base, **(labels or {})}, "User": "1000:1000"},
            "HostConfig": {},
            "NetworkSettings": {"Networks": {}},
            "Mounts": mounts or [],
        }

    async def run(
        self, argv: Sequence[str], *, extra_env: Mapping[str, str] | None = None, timeout: float
    ) -> CommandResult:
        argv = tuple(argv)
        self.calls.append(argv)
        self.envs.append(dict(extra_env or {}))
        key = " ".join(argv[1:3])
        if key in self.entered:
            self.entered[key].set()
        if key in self.gates:
            await self.gates[key].wait()
        if key in self.fail:
            return CommandResult(1, b"", b"simulated failure")
        return getattr(self, "_" + key.replace(" ", "_").replace("-", ""))(argv)

    @staticmethod
    def _ok(stdout: bytes = b"") -> CommandResult:
        return CommandResult(0, stdout, b"")

    @staticmethod
    def _no_container(name: str) -> CommandResult:
        return CommandResult(1, b"", f"Error response from daemon: No such container: {name}".encode())

    def _by_ref(self, ref: str) -> dict[str, Any] | None:
        if ref in self.containers:
            return self.containers[ref]
        for name, c in self.containers.items():
            if fake_id(name) == ref:
                return c
        return None

    def _container_inspect(self, argv: tuple[str, ...]) -> CommandResult:
        if self.pending_late is not None:
            self.late_countdown -= 1
            if self.late_countdown <= 0:
                name, container = self.pending_late
                self.containers[name] = container
                self.pending_late = None
        found = []
        for ref in argv[3:]:
            c = self._by_ref(ref)
            if c is None:
                return CommandResult(1, b"[]", f"Error: No such container: {ref}".encode())
            found.append(c)
        return self._ok(json.dumps(found).encode())

    def _container_ls(self, argv: tuple[str, ...]) -> CommandResult:
        ids = [
            fake_id(name)
            for name, c in self.containers.items()
            if c["Config"]["Labels"].get("histarium.role") == "sandbox" and c["State"]["Status"] == "running"
        ]
        return self._ok("".join(i + "\n" for i in ids).encode())

    def _container_run(self, argv: tuple[str, ...]) -> CommandResult:
        name = _flag_value(argv, "--name")
        assert name is not None
        if name in self.containers:
            return CommandResult(125, b"", b"Conflict. The container name is already in use")
        mounts = []
        for spec in _flag_values(argv, "--mount"):
            fields = dict(part.partition("=")[::2] for part in spec.split(","))
            mounts.append({"Type": fields["type"], "Source": fields["source"], "Destination": fields["target"],
                           "RW": "readonly" not in spec.split(",")})  # fmt: skip
        network = _flag_value(argv, "--network")
        status = "exited" if self.run_exits_immediately else "running"
        container = {
            "Name": "/" + name,
            "State": {"Status": status, "Running": status == "running", "Paused": False},
            "AppArmorProfile": next(
                (o.split("=", 1)[1] for o in _flag_values(argv, "--security-opt") if o.startswith("apparmor=")), ""
            ),
            "Config": {"Labels": _labels(argv), "User": _flag_value(argv, "--user")},
            "HostConfig": {
                "ReadonlyRootfs": "--read-only" in argv,
                "CapDrop": _flag_values(argv, "--cap-drop"),
                "CapAdd": None,
                "Privileged": False,
                "SecurityOpt": _flag_values(argv, "--security-opt"),
                "NetworkMode": network,
            },
            "NetworkSettings": {"Networks": {network: {"Aliases": None}}},
            "Mounts": mounts,
            "argv": argv,
            "env": dict(self.envs[-1]),
        }
        if self.run_tamper is not None:
            self.run_tamper(container)
        self.containers[name] = container
        if self.late_container:
            self.late_container = False
            del self.containers[name]
            self.pending_late = (name, container)
            self.late_countdown = 2
            raise TimeoutError()
        return self._ok(b"abc123\n")

    def _set_status(self, c: dict[str, Any], status: str, paused: bool = False) -> None:
        c["State"].update({"Status": status, "Running": status == "running", "Paused": paused})

    def _container_stop(self, argv: tuple[str, ...]) -> CommandResult:
        c = self.containers.get(argv[-1])
        if c is None:
            return self._no_container(argv[-1])
        if not c["State"]["Paused"]:
            self._set_status(c, "exited")
        return self._ok()

    def _container_kill(self, argv: tuple[str, ...]) -> CommandResult:
        c = self.containers.get(argv[-1])
        if c is None:
            return self._no_container(argv[-1])
        if c["State"]["Status"] != "running":
            return CommandResult(1, b"", b"container is not running")
        self._set_status(c, "exited")
        return self._ok()

    def _container_rm(self, argv: tuple[str, ...]) -> CommandResult:
        if self.containers.pop(argv[-1], None) is None:
            return self._no_container(argv[-1])
        for network in self.networks.values():
            network["Containers"] = {k: v for k, v in network["Containers"].items() if v["Name"] != argv[-1]}
        return self._ok()

    def _container_pause(self, argv: tuple[str, ...]) -> CommandResult:
        c = self.containers.get(argv[-1])
        if c is None or c["State"]["Status"] != "running":
            return CommandResult(1, b"", b"container is not running")
        c["State"]["Paused"] = True
        return self._ok()

    def _container_unpause(self, argv: tuple[str, ...]) -> CommandResult:
        c = self.containers.get(argv[-1])
        if c is None or not c["State"]["Paused"]:
            return CommandResult(1, b"", b"container is not paused")
        c["State"]["Paused"] = False
        return self._ok()

    def _image_inspect(self, argv: tuple[str, ...]) -> CommandResult:
        ref = argv[3]
        info = self.images.get(ref, {"Id": image_id(ref), "Config": {"Volumes": None}})
        if info is None:
            return CommandResult(1, b"[]", f"Error response from daemon: No such image: {ref}".encode())
        return self._ok(json.dumps([info]).encode())

    def _version_format(self, argv: tuple[str, ...]) -> CommandResult:
        return self._ok(self.server_version.encode() + b"\n")

    def _info_format(self, argv: tuple[str, ...]) -> CommandResult:
        return self._ok(self.cgroup_version.encode() + b"\n")

    def _network_inspect(self, argv: tuple[str, ...]) -> CommandResult:
        network = self.networks.get(argv[3])
        if network is None:
            return CommandResult(1, b"[]", f"Error response from daemon: network {argv[3]} not found".encode())
        return self._ok(json.dumps([network]).encode())

    def _network_create(self, argv: tuple[str, ...]) -> CommandResult:
        options = {}
        for flag, value in zip(argv, argv[1:]):
            if flag == "--opt":
                key, _, val = value.partition("=")
                options[key] = val
        self.networks[argv[-1]] = {
            "Name": argv[-1],
            "Driver": _flag_value(argv, "--driver") or "bridge",
            "Internal": "--internal" in argv,
            "EnableIPv6": "--ipv6=false" not in argv,
            "Labels": _labels(argv),
            "Options": options,
            "Containers": {},
        }
        return self._ok(b"netid\n")

    def _network_rm(self, argv: tuple[str, ...]) -> CommandResult:
        if self.networks.pop(argv[-1], None) is None:
            return CommandResult(1, b"", b"network not found")
        return self._ok()

    def _network_connect(self, argv: tuple[str, ...]) -> CommandResult:
        network = self.networks.get(argv[-2])
        container = self.containers.get(argv[-1])
        if network is None or container is None:
            return CommandResult(1, b"", b"No such container or network")
        network["Containers"][fake_id(argv[-1])] = {"Name": argv[-1]}
        aliases = _flag_values(argv, "--alias")
        container["NetworkSettings"]["Networks"][argv[-2]] = {"Aliases": aliases or None}
        return self._ok()

    def _network_disconnect(self, argv: tuple[str, ...]) -> CommandResult:
        network = self.networks.get(argv[-2])
        container = self.containers.get(argv[-1])
        if network is None or container is None:
            return CommandResult(1, b"", b"No such container or network")
        network["Containers"] = {k: v for k, v in network["Containers"].items() if v["Name"] != argv[-1]}
        container["NetworkSettings"]["Networks"].pop(argv[-2], None)
        return self._ok()


@pytest.fixture(autouse=True)
def sandbox_owner_is_the_test_user(monkeypatch: pytest.MonkeyPatch) -> None:
    """The harness-state dir is chowned to the sandbox uid (1000), which needs root; use our own ids."""
    from histarium_launcher import docker_argv

    monkeypatch.setattr(docker_argv, "SANDBOX_UID", os.getuid())
    monkeypatch.setattr(docker_argv, "SANDBOX_GID", os.getgid())


@pytest.fixture(autouse=True)
def fast_removal_settle(monkeypatch: pytest.MonkeyPatch) -> None:
    from histarium_launcher.engine import DockerEngine

    monkeypatch.setattr(DockerEngine, "remove_settle_interval", 0.01)
