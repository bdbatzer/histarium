"""Request handling over a real Unix socket with a fake Docker runner."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import socket
import stat
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from conftest import CP_NAME, OPERATOR_NAME, FakeDocker, Host
from histarium_launcher.actions import Launcher
from histarium_launcher.engine import DockerEngine
from histarium_launcher.secrets_store import prepare_secrets_dir
from histarium_launcher.server import LauncherServer, SocketPathError, bind_socket
from shared_data.launcher import LAUNCHER_MAX_MESSAGE_BYTES, REASON_MESSAGES, LauncherReason

CONTAINER = "histarium-sbx-demo"
NETWORK = "histarium-sbx-demo"


def done(action: str, state: str) -> dict[str, Any]:
    return {"action": action, "sandbox": "demo", "ok": True, "state": state, "reason": None, "message": None}


def refused(action: str | None, sandbox: str | None, state: str, reason: str) -> dict[str, Any]:
    """The whole response for a refusal: its reason and that reason's fixed message."""
    return {"action": action, "sandbox": sandbox, "ok": False, "state": state, "reason": reason,
            "message": REASON_MESSAGES[LauncherReason(reason)]}  # fmt: skip


@dataclass
class Running:
    host: Host
    docker: FakeDocker
    server: LauncherServer

    async def send_raw(self, data: bytes, *, close_write: bool = False) -> bytes:
        reader, writer = await asyncio.open_unix_connection(str(self.host.socket))
        writer.write(data)
        await writer.drain()
        if close_write:
            writer.write_eof()
        response = await asyncio.wait_for(reader.read(), 10)
        writer.close()
        return response

    async def request(self, action: str, sandbox: str = "demo") -> dict[str, Any]:
        raw = await self.send_raw(json.dumps({"action": action, "sandbox": sandbox}).encode() + b"\n")
        assert raw.endswith(b"\n") and raw.count(b"\n") == 1
        return json.loads(raw)


async def _serve(host: Host, docker: FakeDocker, **server_kwargs: Any) -> AsyncIterator[Running]:
    prepare_secrets_dir(host.secrets, host.gid)
    launcher = Launcher(host.config, DockerEngine(host.config, docker), host.gid)
    server_kwargs.setdefault("operator_uid", host.config.operator_uid)
    server = LauncherServer(launcher, **server_kwargs)
    await server.start(bind_socket(host.socket, host.gid))
    try:
        yield Running(host, docker, server)
    finally:
        await server.close()


@pytest.fixture
async def running(host: Host) -> AsyncIterator[Running]:
    host.add_project("demo")
    async for value in _serve(host, FakeDocker()):
        yield value


def secret_file(r: Running) -> str | None:
    path = r.host.secrets / "demo"
    return path.read_text() if path.exists() else None


# ---------------------------------------------------------------------------
# Socket
# ---------------------------------------------------------------------------


async def test_socket_mode_and_group(running: Running) -> None:
    st = os.lstat(running.host.socket)
    assert stat.S_ISSOCK(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == 0o660
    assert st.st_gid == running.host.gid


def test_bind_refuses_non_socket_path(host: Host) -> None:
    host.socket.write_text("not a socket")
    with pytest.raises(SocketPathError):
        bind_socket(host.socket, host.gid)


def test_bind_replaces_stale_socket(host: Host) -> None:
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(host.socket))
    stale.close()
    bind_socket(host.socket, host.gid).close()
    assert stat.S_ISSOCK(os.lstat(host.socket).st_mode)


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------


async def test_start_happy_path(running: Running) -> None:
    response = await running.request("start")
    assert response == done("start", "running")
    docker = running.docker
    keys = docker.keys()
    assert keys.index("network create") < keys.index("network connect") < keys.index("container run")
    create = next(c for c in docker.calls if c[1:3] == ("network", "create"))
    assert "--internal" in create and "com.docker.network.bridge.gateway_mode_ipv4=isolated" in create
    connect = next(c for c in docker.calls if c[1:3] == ("network", "connect"))
    assert connect[-2:] == (NETWORK, CP_NAME)
    run_index = keys.index("container run")
    secret = secret_file(running)
    assert secret is not None and len(secret) == 64
    assert docker.envs[run_index] == {"HISTARIUM_RUNNER_SECRET": secret}
    assert secret not in " ".join(docker.calls[run_index])
    assert all(env == {} for i, env in enumerate(docker.envs) if i != run_index)
    assert (running.host.attachments / "demo").is_dir()
    assert (running.host.harness_state / "demo").is_dir()


async def test_nothing_but_the_sandbox_own_folders_is_mounted(host: Host) -> None:
    """Isolation regression (docs/security-overview.md, "What a sandbox can never see"): definitions, build
    files, other projects' workspaces and attachments, the launcher's socket and runner secrets, the seccomp
    profile and the config are never bind-mounted into a sandbox; the root filesystem is read-only, and
    /attachments and the protected workspace paths are read-only mounts."""
    host.add_project("demo")
    other = host.add_project("other")
    (host.definitions / "demo" / "Dockerfile").write_text("FROM histarium-sandbox-base:latest\n")
    (host.definitions / "demo" / "requirements.lock").write_text("x==1\n")
    (host.attachments / "other").mkdir()
    async for running in _serve(host, FakeDocker()):
        assert (await running.request("start"))["ok"] is True
        run = next(c for c in running.docker.calls if c[1:3] == ("container", "run"))
    mounts = [run[i + 1] for i, word in enumerate(run) if word == "--mount"]
    specs = [dict(part.split("=", 1) if "=" in part else (part, "") for part in m.split(",")) for m in mounts]
    sources = {Path(spec["source"]) for spec in specs}
    workspace = host.workspaces / "demo"
    allowed = {workspace, host.attachments / "demo", host.harness_state / "demo"}
    for source in sources:
        assert source in allowed or source.is_relative_to(workspace), source
    forbidden = (host.definitions, host.secrets, host.socket.parent, host.seccomp, host.seccomp.parent, other,
                 host.attachments / "other", host.harness_state / "other")  # fmt: skip
    for source in sources:
        for path in forbidden:
            assert not (source == path or source.is_relative_to(path) or path.is_relative_to(source)), (source, path)
    readonly = {spec["target"] for spec in specs if "readonly" in spec}
    assert {"/attachments", "/workspace/.git/hooks", "/workspace/.git/config", "/workspace/.envrc",
            "/workspace/.vscode", "/workspace/.agents", "/workspace/.agent", "/workspace/_agents",
            "/workspace/_agent"} <= readonly  # fmt: skip
    assert "/workspace" not in readonly and "/harness-state" not in readonly
    assert "--read-only" in run and "--volume" not in run and "-v" not in run
    assert not any(word.startswith("--volumes-from") or word == "--privileged" for word in run)


async def test_start_passes_the_git_identity_to_the_runner(host: Host) -> None:
    host.add_project("demo", extra="git_identity: {name: Demo Agents, email: agents@example.com}\n")
    async for running in _serve(host, FakeDocker()):
        assert (await running.request("start"))["ok"] is True
        run_index = running.docker.keys().index("container run")
        env = running.docker.envs[run_index]
        assert env["HISTARIUM_RUNNER_GIT_IDENTITY"] == '{"name":"Demo Agents","email":"agents@example.com"}'
        assert "agents@example.com" not in " ".join(running.docker.calls[run_index])


async def test_start_twice_is_noop_and_keeps_secret(running: Running) -> None:
    await running.request("start")
    first = secret_file(running)
    response = await running.request("start")
    assert response["ok"] and response["state"] == "running"
    assert running.docker.keys().count("container run") == 1
    assert secret_file(running) == first


async def test_restart_gets_fresh_secret(running: Running) -> None:
    await running.request("start")
    first = secret_file(running)
    await running.request("stop")
    await running.request("start")
    assert secret_file(running) not in (None, first)


async def test_existing_network_reused_and_cp_not_reconnected(running: Running) -> None:
    await running.request("start")
    await running.request("kill")
    await running.request("start")
    assert running.docker.keys().count("network create") == 1
    assert running.docker.keys().count("network connect") == 1


async def test_status(running: Running) -> None:
    assert (await running.request("status"))["state"] == "absent"
    await running.request("start")
    response = await running.request("status")
    assert response == done("status", "running")


async def test_stop_removes_container_and_secret(running: Running) -> None:
    await running.request("start")
    response = await running.request("stop")
    assert response == done("stop", "absent")
    stop = next(c for c in running.docker.calls if c[1:3] == ("container", "stop"))
    assert stop[-3:] == ("--time", "3", CONTAINER)
    assert "container rm" in running.docker.keys()
    assert secret_file(running) is None


async def test_freeze_pauses(running: Running) -> None:
    await running.request("start")
    response = await running.request("freeze")
    assert response == done("freeze", "frozen")
    assert secret_file(running) is not None
    again = await running.request("freeze")
    assert again["ok"] and running.docker.keys().count("container pause") == 1


async def test_freeze_absent_is_ok_and_reports_absent(running: Running) -> None:
    response = await running.request("freeze")
    assert response["ok"] and response["state"] == "absent"


async def test_kill(running: Running) -> None:
    await running.request("start")
    response = await running.request("kill")
    assert response == done("kill", "absent")
    keys = running.docker.keys()
    assert keys.index("container kill") < keys.index("container rm")
    assert secret_file(running) is None


async def test_kill_frozen(running: Running) -> None:
    await running.request("start")
    await running.request("freeze")
    response = await running.request("kill")
    assert response["ok"] and response["state"] == "absent"


async def test_stop_frozen_kills_without_thawing(running: Running) -> None:
    await running.request("start")
    await running.request("freeze")
    response = await running.request("stop")
    assert response["ok"] and response["state"] == "absent"
    assert "container unpause" not in running.docker.keys()
    assert "container stop" not in running.docker.keys()
    assert secret_file(running) is None


async def test_start_replaces_frozen_leftover(running: Running) -> None:
    await running.request("start")
    first = secret_file(running)
    await running.request("freeze")
    response = await running.request("start")
    assert response["ok"] and response["state"] == "running"
    keys = running.docker.keys()
    assert keys.count("container run") == 2 and "container rm" in keys
    assert "container unpause" not in keys
    assert secret_file(running) != first


# ---------------------------------------------------------------------------
# Thaw: the operator's Resume, from the operator container's uid only
# ---------------------------------------------------------------------------


@pytest.fixture
def as_operator(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    """SO_PEERCRED reports the operator container's uid (the tests' own uid is not it, and macOS has none)."""
    from histarium_launcher import server as server_mod

    monkeypatch.setattr(server_mod, "peer_credentials", lambda writer: (4242, host.config.operator_uid, 4242))


async def test_thaw_unpauses_a_frozen_sandbox_for_the_operator(running: Running, as_operator: None) -> None:
    await running.request("start")
    secret = secret_file(running)
    assert (await running.request("freeze"))["state"] == "frozen"
    response = await running.request("thaw")
    assert response == done("thaw", "running")
    keys = running.docker.keys()
    assert keys.count("container unpause") == 1 and keys.count("container run") == 1  # the same container
    assert secret_file(running) == secret  # the same processes keep the same runner secret
    again = await running.request("thaw")  # running already: nothing to do, ok
    assert again == done("thaw", "running") and running.docker.keys().count("container unpause") == 1


@pytest.mark.parametrize("peer", [None, (1, 10002, 10002), (1, 0, 0), (1, 1000, 1000)])
async def test_thaw_is_refused_unless_the_peer_is_the_operator_container(
    host: Host, monkeypatch: pytest.MonkeyPatch, peer: tuple[int, int, int] | None
) -> None:
    """No SO_PEERCRED, the proxy's uid, root (even when root peers are allowed) or any other uid: refused, and
    nothing is touched."""
    from histarium_launcher import server as server_mod

    host.add_project("demo")
    async for r in _serve(host, FakeDocker(), allow_root_peer=True):
        monkeypatch.setattr(server_mod, "peer_credentials", lambda writer: (1, host.config.operator_uid, 1))
        await r.request("start")
        await r.request("freeze")
        monkeypatch.setattr(server_mod, "peer_credentials", lambda writer: peer)
        before = len(r.docker.calls)
        response = await r.request("thaw")
        assert response == refused("thaw", "demo", "unknown", "peer_not_allowed")
        assert r.docker.calls[before:] == []  # not even inspected
        assert r.docker.containers[CONTAINER]["State"]["Paused"] is True


async def test_thaw_of_a_sandbox_that_is_not_frozen_is_not_reached(running: Running, as_operator: None) -> None:
    response = await running.request("thaw")
    assert response == refused("thaw", "demo", "absent", "state_not_reached")
    assert "container unpause" not in running.docker.keys()


async def test_a_failed_unpause_reports_the_observed_state(running: Running, as_operator: None) -> None:
    await running.request("start")
    await running.request("freeze")
    running.docker.fail.add("container unpause")
    assert await running.request("thaw") == refused("thaw", "demo", "frozen", "state_not_reached")


async def test_freeze_preempts_a_thaw(running: Running, as_operator: None) -> None:
    await running.request("start")
    await running.request("freeze")
    running.docker.gates["container unpause"] = asyncio.Event()
    running.docker.entered["container unpause"] = asyncio.Event()
    thaw = asyncio.create_task(running.request("thaw"))
    await asyncio.wait_for(running.docker.entered["container unpause"].wait(), 5)
    frozen = await asyncio.wait_for(running.request("freeze"), 5)
    assert frozen == done("freeze", "frozen")
    assert (await asyncio.wait_for(thaw, 5))["reason"] == "busy"
    assert running.docker.containers[CONTAINER]["State"]["Paused"] is True


async def test_a_freeze_that_preempted_a_thaw_catches_a_late_unpause(host: Host, as_operator: None) -> None:
    """The unpause whose CLI the freeze killed may still land in the daemon: the freeze looks again after a settle and
    pauses once more (Fable review F6)."""
    host.add_project("demo")
    async for r in _serve(host, FakeDocker()):
        launcher = r.server._launcher  # noqa: SLF001
        launcher.thaw_settle = 0.3
        await r.request("start")
        await r.request("freeze")
        r.docker.gates["container unpause"] = asyncio.Event()
        r.docker.entered["container unpause"] = asyncio.Event()
        thaw = asyncio.create_task(r.request("thaw"))
        await asyncio.wait_for(r.docker.entered["container unpause"].wait(), 5)
        container = r.docker.containers[CONTAINER]

        async def late_unpause() -> None:  # the daemon finishes the killed unpause during the settle
            await asyncio.sleep(0.1)
            container["State"]["Paused"] = False

        late = asyncio.create_task(late_unpause())
        pauses = r.docker.keys().count("container pause")
        frozen = await asyncio.wait_for(r.request("freeze"), 5)
        await late
        assert frozen == done("freeze", "frozen")
        assert container["State"]["Paused"] is True
        assert r.docker.keys().count("container pause") == pauses + 1  # paused again after the late unpause
        assert (await asyncio.wait_for(thaw, 5))["reason"] == "busy"


async def test_actions_report_observed_not_assumed_state(running: Running) -> None:
    await running.request("start")
    running.docker.fail.add("container pause")
    response = await running.request("freeze")
    assert response == refused("freeze", "demo", "running", "state_not_reached")


async def test_stop_failure_reported_with_observed_state(running: Running) -> None:
    await running.request("start")
    running.docker.fail.update({"container stop", "container rm"})
    response = await running.request("stop")
    assert response["ok"] is False and response["reason"] == "state_not_reached" and response["state"] == "running"


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["start", "stop", "freeze", "kill", "status"])
async def test_unknown_sandbox(running: Running, action: str) -> None:
    response = await running.request(action, "nope")
    expected = refused(action, "nope", "unknown", "unknown_sandbox")
    assert response == expected
    assert all(c[1:3] == ("container", "inspect") for c in running.docker.calls)


async def test_labelled_container_without_definition_can_still_be_killed(running: Running) -> None:
    running.docker.add_container("histarium-sbx-ghost", "ghost")
    assert (await running.request("start", "ghost"))["reason"] == "unknown_sandbox"
    response = await running.request("kill", "ghost")
    assert response["ok"] and response["state"] == "absent"


async def test_foreign_container_is_never_touched(running: Running, as_operator: None) -> None:
    running.docker.add_container(CONTAINER, None)
    for action in ("start", "stop", "freeze", "thaw", "kill"):
        response = await running.request(action)
        assert response["ok"] is False and response["reason"] == "foreign_container" and response["state"] == "unknown"
    mutating = {"container kill", "container rm", "container pause", "container unpause", "container stop",
                "container run"}
    assert not mutating & set(running.docker.keys())
    assert CONTAINER in running.docker.containers


async def test_invalid_definition(running: Running) -> None:
    (running.host.definitions / "demo" / "sandbox.yaml").write_text("name: demo\nprivileged: true\n")
    response = await running.request("start")
    assert response == refused("start", "demo", "absent", "definition_invalid")
    assert "container run" not in running.docker.keys()
    # A broken definition never blocks stopping the sandbox.
    assert (await running.request("kill"))["ok"] is True


async def test_workspace_symlink_refused_at_start(running: Running) -> None:
    ws = running.host.workspaces / "demo"
    os.rename(ws, running.host.base / "elsewhere")
    ws.symlink_to(running.host.base / "elsewhere")
    response = await running.request("start")
    assert response["reason"] == "workspace_missing"
    assert "container run" not in running.docker.keys()


async def test_symlinked_hooks_refused_at_start(running: Running) -> None:
    hooks = running.host.workspaces / "demo" / ".git" / "hooks"
    hooks.rmdir()
    hooks.symlink_to(running.host.base)
    response = await running.request("start")
    assert response["reason"] == "workspace_missing"
    assert "container run" not in running.docker.keys()
    assert secret_file(running) is None


async def test_run_failure_cleans_up_secret(running: Running) -> None:
    running.docker.fail.add("container run")
    response = await running.request("start")
    assert response == refused("start", "demo", "absent", "docker_failed")
    assert secret_file(running) is None


async def test_container_exiting_immediately_is_not_ok(running: Running) -> None:
    running.docker.run_exits_immediately = True
    response = await running.request("start")
    assert response == refused("start", "demo", "stopped", "exited_after_start")
    assert secret_file(running) is None


async def test_cp_connect_failure_aborts_start(running: Running) -> None:
    running.docker.fail.add("network connect")
    response = await running.request("start")
    assert response["reason"] == "docker_failed"
    assert "container run" not in running.docker.keys()
    assert secret_file(running) is None


async def test_existing_non_internal_network_refused(running: Running) -> None:
    running.docker.networks[NETWORK] = {"Internal": False, "Labels": {}, "Options": {}, "Containers": {}}
    response = await running.request("start")
    assert response["reason"] == "sandbox_network_conflict"
    assert "container run" not in running.docker.keys()


async def test_old_docker_refused_by_default(host: Host) -> None:
    host.add_project("demo")
    async for r in _serve(host, FakeDocker(server_version="27.5.1")):
        response = await r.request("start")
        assert response["reason"] == "engine_unsupported"
        assert "container run" not in r.docker.keys() and "network create" not in r.docker.keys()


async def test_old_docker_with_explicit_opt_out_gets_plain_internal_network(short_base: Any) -> None:
    from conftest import make_host

    host = make_host(short_base, require_isolated_gateway=False)
    host.add_project("demo")
    async for r in _serve(host, FakeDocker(server_version="27.5.1")):
        assert (await r.request("start"))["ok"]
        create = next(c for c in r.docker.calls if c[1:3] == ("network", "create"))
        assert "--internal" in create and "--ipv6=false" in create and "--opt" not in create


async def test_cgroup_v1_refused(host: Host) -> None:
    host.add_project("demo")
    async for r in _serve(host, FakeDocker(cgroup_version="1")):
        assert (await r.request("start"))["reason"] == "engine_unsupported"
        assert "container run" not in r.docker.keys()
        r.docker.add_container(CONTAINER, "demo")
        assert (await r.request("kill"))["ok"] is True  # security actions still work


async def test_unreadable_docker_version_refused(host: Host) -> None:
    host.add_project("demo")
    docker = FakeDocker()
    docker.fail.add("version --format")
    async for r in _serve(host, docker):
        assert (await r.request("start"))["reason"] == "engine_unsupported"


# ---------------------------------------------------------------------------
# Malformed input
# ---------------------------------------------------------------------------

INVALID = refused(None, None, "unknown", "invalid_request")


@pytest.mark.parametrize(
    "payload",
    [
        b"not json\n",
        b"\n",
        b"[]\n",
        b'{"action": "start"}\n',
        b'{"action": "start", "sandbox": "demo", "image": "evil"}\n',
        b'{"action": "exec", "sandbox": "demo"}\n',
        b'{"action": "start", "sandbox": "../etc"}\n',
        b'{"action": "start", "sandbox": "Demo"}\n',
        b'{"action": "start", "sandbox": 5}\n',
        b"\xff\xfe\n",
    ],
)
async def test_malformed_requests(running: Running, payload: bytes) -> None:
    raw = await running.send_raw(payload)
    assert json.loads(raw) == INVALID
    assert running.docker.calls == []


async def test_error_never_echoes_request(running: Running) -> None:
    raw = await running.send_raw(b'{"action": "start", "sandbox": "demo", "s3cr3t-field": "hunter2"}\n')
    assert b"hunter2" not in raw and b"s3cr3t" not in raw


async def test_oversized_request(running: Running) -> None:
    payload = b'{"action": "start", "sandbox": "demo", "pad": "' + b"x" * 2000 + b'"}\n'
    assert json.loads(await running.send_raw(payload)) == INVALID
    assert running.docker.calls == []


async def test_max_size_request_accepted(running: Running) -> None:
    body = json.dumps({"action": "status", "sandbox": "demo"})
    body = body[:-1] + " " * (LAUNCHER_MAX_MESSAGE_BYTES - len(body)) + "}"
    assert len(body) == LAUNCHER_MAX_MESSAGE_BYTES
    assert json.loads(await running.send_raw(body.encode() + b"\n"))["ok"] is True


async def test_incomplete_request(running: Running) -> None:
    raw = await running.send_raw(b'{"action": "start", "sandbox": "demo"}', close_write=True)
    assert json.loads(raw) == INVALID
    assert running.docker.calls == []


async def test_slow_request_times_out(host: Host) -> None:
    host.add_project("demo")
    async for r in _serve(host, FakeDocker(), read_timeout=0.2):
        reader, writer = await asyncio.open_unix_connection(str(host.socket))
        writer.write(b'{"action": ')
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        assert json.loads(raw) == INVALID
        assert r.docker.calls == []


async def test_one_exchange_per_connection(running: Running) -> None:
    raw = await running.send_raw(b'{"action": "status", "sandbox": "demo"}\n{"action": "start", "sandbox": "demo"}\n')
    assert raw.count(b"\n") == 1
    assert "container run" not in running.docker.keys()


@pytest.mark.skipif(hasattr(socket, "SO_PEERCRED"), reason="checks the fallback where SO_PEERCRED is missing")
async def test_allowed_peer_uids_without_peercred_refuses(host: Host) -> None:
    host.add_project("demo")
    async for r in _serve(host, FakeDocker(), allowed_peer_uids=(os.getuid(),)):
        assert await r.send_raw(b'{"action": "status", "sandbox": "demo"}\n') == b""


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="needs SO_PEERCRED (Linux)")
async def test_allowed_peer_uids_enforced(host: Host) -> None:
    host.add_project("demo")
    async for r in _serve(host, FakeDocker(), allowed_peer_uids=(os.getuid(),)):
        assert (await r.request("status"))["ok"] is True
    async for r in _serve(host, FakeDocker(), allowed_peer_uids=(os.getuid() + 12345,)):
        assert await r.send_raw(b'{"action": "status", "sandbox": "demo"}\n') == b""


# ---------------------------------------------------------------------------
# Concurrency and disconnects
# ---------------------------------------------------------------------------


async def test_concurrent_actions_on_one_sandbox(running: Running) -> None:
    release, entered = running.docker.gate("container run")
    start = asyncio.create_task(running.request("start"))
    await asyncio.wait_for(entered.wait(), 5)

    stop = await running.request("stop")
    assert stop["ok"] is False and stop["reason"] == "busy"
    again = await running.request("start")
    assert again["reason"] == "busy"
    status = await running.request("status")  # lock-free
    assert status["ok"] is True

    killed = await asyncio.wait_for(running.request("kill"), 5)  # preempts the start; never waits for it
    assert killed["ok"] and killed["state"] == "absent"
    started = await start
    assert started["ok"] is False and started["reason"] == "busy"
    release.set()
    assert CONTAINER not in running.docker.containers
    assert secret_file(running) is None


async def test_different_sandboxes_do_not_block_each_other(running: Running) -> None:
    running.host.add_project("other")
    release, entered = running.docker.gate("container run")
    start = asyncio.create_task(running.request("start"))
    await asyncio.wait_for(entered.wait(), 5)
    other = await running.request("stop", "other")
    assert other["ok"] is True and other["state"] == "absent"
    release.set()
    await start


async def test_client_disconnect_does_not_abort_action(running: Running) -> None:
    release, entered = running.docker.gate("container run")
    reader, writer = await asyncio.open_unix_connection(str(running.host.socket))
    writer.write(b'{"action": "start", "sandbox": "demo"}\n')
    await writer.drain()
    await asyncio.wait_for(entered.wait(), 5)
    writer.close()
    await writer.wait_closed()
    release.set()
    for _ in range(100):
        if running.docker.status(CONTAINER) == "running":
            break
        await asyncio.sleep(0.02)
    del running.docker.gates["container run"]
    status = await running.request("status")
    assert status["state"] == "running"
    for _ in range(100):  # the start handler may still be observing; the lock must then be released
        stop = await running.request("stop")
        if stop["reason"] != "busy":
            break
        await asyncio.sleep(0.02)
    assert stop["ok"] is True


async def test_disconnect_before_sending(running: Running) -> None:
    _, writer = await asyncio.open_unix_connection(str(running.host.socket))
    writer.close()
    await writer.wait_closed()
    assert (await running.request("status"))["ok"] is True


async def test_idle_connections_never_block_a_kill(running: Running) -> None:
    await running.request("start")
    idle = [await asyncio.open_unix_connection(str(running.host.socket)) for _ in range(40)]
    await asyncio.sleep(0.05)
    killed = await running.request("kill")
    assert killed["ok"] and killed["state"] == "absent"
    assert "container kill" in running.docker.keys()
    for _, writer in idle:
        writer.close()


async def test_lifecycle_cap_replies_busy_but_never_caps_kill(host: Host) -> None:
    host.add_project("demo")
    host.add_project("other")
    async for r in _serve(host, FakeDocker(), max_lifecycle_exchanges=1):
        release, entered = r.docker.gate("container run")
        start = asyncio.create_task(r.request("start"))
        await asyncio.wait_for(entered.wait(), 5)
        capped = await r.request("status", "other")
        assert capped == refused("status", "other", "unknown", "busy")
        assert (await r.request("kill", "other"))["ok"] is True
        assert (await r.request("freeze", "other"))["ok"] is True
        release.set()
        await start


async def test_unexpected_error_still_answers(running: Running, monkeypatch: pytest.MonkeyPatch) -> None:
    from histarium_launcher import mounts

    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(mounts, "resolve_mounts", boom)
    response = await running.request("start")
    assert response == refused("start", "demo", "absent", "internal_error")


async def test_start_rechecks_seccomp_profile_hash(running: Running) -> None:
    running.host.seccomp.write_text(running.host.seccomp.read_text() + " ")
    response = await running.request("start")
    assert response["ok"] is False and response["reason"] == "host_config_invalid"
    assert "container run" not in running.docker.keys()


async def test_start_rechecks_trusted_inputs(running: Running) -> None:
    os.chmod(running.host.definitions, 0o777)
    response = await running.request("start")
    assert response["reason"] == "host_config_invalid"
    assert "container run" not in running.docker.keys()



# ---------------------------------------------------------------------------
# Preemption and late containers (H2, L7)
# ---------------------------------------------------------------------------


async def test_kill_preempts_start_stuck_before_run(running: Running) -> None:
    release, entered = running.docker.gate("network connect")
    start = asyncio.create_task(running.request("start"))
    await asyncio.wait_for(entered.wait(), 5)
    killed = await asyncio.wait_for(running.request("kill"), 5)
    assert killed["ok"] and killed["state"] == "absent"
    assert (await start)["reason"] == "busy"
    release.set()
    await asyncio.sleep(0.05)
    assert CONTAINER not in running.docker.containers
    assert "container run" not in running.docker.keys()
    assert secret_file(running) is None


async def test_freeze_preempts_start_and_nothing_runs(running: Running) -> None:
    release, entered = running.docker.gate("container run")
    start = asyncio.create_task(running.request("start"))
    await asyncio.wait_for(entered.wait(), 5)
    frozen = await asyncio.wait_for(running.request("freeze"), 5)
    assert frozen["ok"] and frozen["state"] in ("absent", "frozen", "stopped")
    assert (await start)["reason"] == "busy"
    release.set()


async def test_start_refused_while_security_action_runs(running: Running) -> None:
    await running.request("start")
    release, entered = running.docker.gate("container kill")
    kill = asyncio.create_task(running.request("kill"))
    await asyncio.wait_for(entered.wait(), 5)
    assert (await running.request("start"))["reason"] == "busy"
    release.set()
    assert (await kill)["ok"] is True


async def test_late_container_after_run_timeout_is_removed(running: Running) -> None:
    running.docker.late_container = True
    response = await running.request("start")
    assert response["ok"] is False and response["reason"] == "docker_unavailable"
    assert CONTAINER not in running.docker.containers
    assert running.docker.keys().count("container rm") >= 2
    assert secret_file(running) is None


# ---------------------------------------------------------------------------
# Workspace exclusivity and definition drift (H3)
# ---------------------------------------------------------------------------


async def test_start_with_changed_definition_is_refused(running: Running) -> None:
    await running.request("start")
    yaml_path = running.host.definitions / "demo" / "sandbox.yaml"
    yaml_path.write_text(yaml_path.read_text().replace("pids: 256", "pids: 512"))
    response = await running.request("start")
    assert response == refused("start", "demo", "running", "definition_changed")  # fmt: skip
    assert running.docker.keys().count("container run") == 1


async def test_container_labels_carry_workspace_and_digest(running: Running) -> None:
    await running.request("start")
    labels = running.docker.containers[CONTAINER]["Config"]["Labels"]
    yaml_bytes = (running.host.definitions / "demo" / "sandbox.yaml").read_bytes()
    assert labels["histarium.definition-sha256"] == hashlib.sha256(yaml_bytes).hexdigest()
    assert labels["histarium.workspace"] == str(running.host.workspaces / "demo")


async def test_workspace_mounted_by_another_running_sandbox_is_refused(running: Running) -> None:
    await running.request("start")
    # The admin repoints demo at a new workspace without restarting it, then defines other on demo's old one.
    (running.host.workspaces / "demo2").mkdir()
    (running.host.definitions / "demo" / "sandbox.yaml").write_text(
        "name: demo\nworkspace: demo2\nharnesses: [claude-code]\nimage: histarium-sandbox-demo:1\n"
        "security: {freeze_timeout_minutes: 60}\n"
    )
    (running.host.definitions / "other").mkdir()
    (running.host.definitions / "other" / "sandbox.yaml").write_text(
        "name: other\nworkspace: demo\nharnesses: [claude-code]\nimage: histarium-sandbox-demo:1\n"
        "security: {freeze_timeout_minutes: 60}\n"
    )
    response = await running.request("start", "other")
    assert response["reason"] == "workspace_in_use"
    assert "histarium-sbx-other" not in running.docker.containers
    shutil.rmtree(running.host.definitions / "demo")
    status = await running.request("status")
    assert status["ok"] and status["state"] == "running"  # still controllable through its labels


# ---------------------------------------------------------------------------
# Images and post-run verification (M2)
# ---------------------------------------------------------------------------


async def test_image_with_volume_is_refused(running: Running) -> None:
    running.docker.images["histarium-sandbox-demo:1"] = {"Id": "sha256:" + "d" * 64,
                                                          "Config": {"Volumes": {"/data": {}}}}
    response = await running.request("start")
    assert response["reason"] == "image_refused"
    assert "container run" not in running.docker.keys()
    assert secret_file(running) is None


async def test_missing_image_is_refused(running: Running) -> None:
    running.docker.images["histarium-sandbox-demo:1"] = None
    assert (await running.request("start"))["reason"] == "image_missing"


async def test_run_uses_the_inspected_image_id(running: Running) -> None:
    await running.request("start")
    run = next(c for c in running.docker.calls if c[1:3] == ("container", "run"))
    assert run[-1] == "sha256:" + hashlib.sha256(b"histarium-sandbox-demo:1").hexdigest()


def _drop_readonly(container: dict[str, Any]) -> None:
    for mount in container["Mounts"]:
        mount["RW"] = True


def _add_volume(container: dict[str, Any]) -> None:
    volume = {"Type": "volume", "Source": "/var/lib/docker/volumes/x", "Destination": "/x", "RW": True}
    container["Mounts"].append(volume)


def _add_cap(container: dict[str, Any]) -> None:
    container["HostConfig"]["CapAdd"] = ["SYS_ADMIN"]


def _writable_root(container: dict[str, Any]) -> None:
    container["HostConfig"]["ReadonlyRootfs"] = False


def _no_nnp(container: dict[str, Any]) -> None:
    container["HostConfig"]["SecurityOpt"] = [o for o in container["HostConfig"]["SecurityOpt"] if "seccomp" in o]


def _root_user(container: dict[str, Any]) -> None:
    container["Config"]["User"] = "0:0"


@pytest.mark.parametrize("tamper", [_drop_readonly, _add_volume, _add_cap, _writable_root, _no_nnp, _root_user])
async def test_container_not_matching_request_is_killed(running: Running, tamper: Any) -> None:
    running.docker.run_tamper = tamper
    response = await running.request("start")
    assert response["ok"] is False and response["reason"] == "container_settings_differ"
    assert CONTAINER not in running.docker.containers
    assert secret_file(running) is None


# ---------------------------------------------------------------------------
# Networks and the control-plane container (M4, L4, L6)
# ---------------------------------------------------------------------------


def _labelled_network(**overrides: Any) -> dict[str, Any]:
    network = {
        "Name": NETWORK, "Driver": "bridge", "Internal": True, "EnableIPv6": False,
        "Labels": {"histarium.sandbox": "demo", "histarium.role": "sandbox-network"},
        "Options": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}, "Containers": {},
    }  # fmt: skip
    network.update(overrides)
    return network


@pytest.mark.parametrize(
    "stale",
    [{"Options": {}}, {"EnableIPv6": True}, {"Internal": False}, {"Driver": "macvlan"}],
)
async def test_stale_network_is_recreated(running: Running, stale: dict[str, Any]) -> None:
    from conftest import fake_id

    running.docker.networks[NETWORK] = _labelled_network(**stale)
    running.docker.networks[NETWORK]["Containers"] = {fake_id(CP_NAME): {"Name": CP_NAME}}
    running.docker.containers[CP_NAME]["NetworkSettings"]["Networks"][NETWORK] = {"Aliases": ["control-plane"]}
    assert (await running.request("start"))["ok"] is True
    keys = running.docker.keys()
    assert keys.index("network disconnect") < keys.index("network rm") < keys.index("network create")
    assert not running.docker.networks[NETWORK]["EnableIPv6"]


async def test_network_with_extra_container_is_refused(running: Running) -> None:
    running.docker.networks[NETWORK] = _labelled_network(Containers={"abc": {"Name": "intruder"}})
    assert (await running.request("start"))["reason"] == "sandbox_network_conflict"
    assert "container run" not in running.docker.keys()


async def test_control_plane_attached_without_alias_is_refused(running: Running) -> None:
    from conftest import fake_id

    running.docker.networks[NETWORK] = _labelled_network(Containers={fake_id(CP_NAME): {"Name": CP_NAME}})
    running.docker.containers[CP_NAME]["NetworkSettings"]["Networks"][NETWORK] = {"Aliases": None}
    assert (await running.request("start"))["reason"] == "control_plane_contract"
    assert "container run" not in running.docker.keys()


def _set(container: dict[str, Any], path: str, value: Any) -> None:
    section, _, key = path.partition(".")
    if key:
        container[section][key] = value
    else:
        container[section] = value


@pytest.mark.parametrize("role", ["proxy", "operator"])
@pytest.mark.parametrize(
    "path,value",
    [
        ("Config.User", ""),
        ("Config.User", "0"),
        ("Config.User", "root"),
        ("Config.User", "0:1500"),
        ("Config.User", "10002"),  # no gid: the primary group would be whatever the image says
        ("Config.User", "10001:0"),
        ("Config.User", "10002:0"),
        ("HostConfig.SecurityOpt", ["apparmor=histarium-proxy"]),  # no no-new-privileges
        ("HostConfig.SecurityOpt", ["no-new-privileges:true", "seccomp=unconfined"]),
        ("AppArmorProfile", "unconfined"),
        ("AppArmorProfile", ""),
        ("HostConfig.PidMode", "host"),
        ("HostConfig.PidMode", "container:histarium-sbx-demo"),
        ("HostConfig.IpcMode", "host"),
        ("HostConfig.IpcMode", "container:histarium-sbx-demo"),
        ("HostConfig.UsernsMode", "host"),
        ("HostConfig.NetworkMode", "host"),
        ("HostConfig.NetworkMode", "container:histarium-sbx-demo"),
        ("HostConfig.Devices", [{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm"}]),
        ("HostConfig.CapAdd", ["NET_ADMIN"]),
        ("HostConfig.CapDrop", []),
        ("HostConfig.Privileged", True),
        ("HostConfig.ReadonlyRootfs", False),
        ("HostConfig.Init", False),
        ("State.Running", False),
    ],
)
async def test_each_control_plane_container_is_checked_against_its_contract(
    running: Running, role: str, path: str, value: Any
) -> None:
    _set(running.docker.containers[CP_NAME if role == "proxy" else OPERATOR_NAME], path, value)
    assert (await running.request("start"))["reason"] == "control_plane_contract"
    assert "network connect" not in running.docker.keys() and "container run" not in running.docker.keys()


@pytest.mark.parametrize(
    "role,change",
    [
        # Only the operator holds the launcher socket and the runner secrets (group histarium-cp).
        ("proxy", lambda c: c["HostConfig"].update(GroupAdd=[str(os.getgid())])),
        ("operator", lambda c: c["HostConfig"].update(GroupAdd=[])),
        # The proxy never mounts the launcher's socket directory, its roots or the Docker socket.
        ("proxy", lambda c: c["Mounts"].append({"Type": "bind", "Source": "/run/histarium",
                                                 "Destination": "/run/histarium", "RW": False})),
        ("proxy", lambda c: c["Mounts"].append({"Type": "bind", "Source": "/var/run/docker.sock",
                                                 "Destination": "/var/run/docker.sock", "RW": False})),
        ("operator", lambda c: c["Mounts"].append({"Type": "bind", "Source": "/var/run/docker.sock",
                                                    "Destination": "/var/run/docker.sock", "RW": False})),
        # Exactly the contract's mounts: none missing, none read-write that should be read-only, no other source.
        ("proxy", lambda c: c["Mounts"].pop()),
        ("operator", lambda c: c["Mounts"][0].update(RW=False)),
        ("proxy", lambda c: c["Mounts"][0].update(RW=True)),
        ("operator", lambda c: c["Mounts"][0].update(Source="/home/elsewhere")),
        ("proxy", lambda c: c["Mounts"].append({"Type": "volume", "Source": "v", "Destination": "/data", "RW": True})),
        # The operator is never on a sandbox network, not even another sandbox's.
        ("operator", lambda c: c["NetworkSettings"]["Networks"].update({"histarium-sbx-other": {"Aliases": None}})),
        # Exactly the configured uids (launcher.toml), so not each other's either.
        ("proxy", lambda c: c["Config"].update(User="10001:10001")),
        ("operator", lambda c: c["Config"].update(User="10002:10002")),
        # The proxy's primary group is never the operator's control-plane group.
        ("proxy", lambda c: c["Config"].update(User=f"10002:{os.getgid()}")),
    ],
)
async def test_control_plane_contract_violations_are_refused(running: Running, role: str, change: Any) -> None:
    name = CP_NAME if role == "proxy" else OPERATOR_NAME
    container = running.docker.containers[name]
    change(container)
    response = await running.request("start")
    if role == "operator" and any(n.startswith("histarium-sbx-") for n in container["NetworkSettings"]["Networks"]):
        assert response == refused("start", "demo", "absent", "operator_on_sandbox_network")
    else:
        assert response["reason"] == "control_plane_contract"
        assert response["message"].startswith(f"{name} does not match its contract: ")
        assert "/" not in response["message"]
    assert "network connect" not in running.docker.keys() and "container run" not in running.docker.keys()


async def test_the_operator_on_a_sandbox_network_is_named_as_the_reason(running: Running) -> None:
    """The VM case: the operator container left on a sandbox network refuses every start, and says so."""
    running.docker.containers[OPERATOR_NAME]["NetworkSettings"]["Networks"]["histarium-sbx-other"] = {"Aliases": None}
    response = await running.request("start")
    assert response == refused("start", "demo", "absent", "operator_on_sandbox_network")
    assert response["message"] == "the operator container is attached to a sandbox network"


async def test_a_broken_contract_names_the_container_and_the_field(running: Running) -> None:
    running.docker.containers[CP_NAME]["HostConfig"]["ReadonlyRootfs"] = False
    response = await running.request("start")
    assert response["reason"] == "control_plane_contract" and response["state"] == "absent"
    assert response["message"] == "histarium-proxy does not match its contract: root filesystem is writable"


async def test_a_missing_control_plane_container_is_named(running: Running) -> None:
    del running.docker.containers[CP_NAME]
    response = await running.request("start")
    assert response["reason"] == "control_plane_missing"
    assert response["message"] == "histarium-proxy does not exist (run deploy up)"


async def test_dockers_own_words_never_reach_the_client(running: Running) -> None:
    """A failed Docker command answers with fixed words; its stderr (host paths) stays in the journal."""
    leak = b"Error response from daemon: invalid mount config: /srv/secret-host-path/x"

    async def failing(argv: Any, *, extra_env: Any = None, timeout: float) -> Any:
        from histarium_launcher.engine import CommandResult

        running.docker.calls.append(tuple(argv))
        return CommandResult(125, b"", leak)

    real = running.docker.run

    async def run(argv: Any, *, extra_env: Any = None, timeout: float) -> Any:
        if tuple(argv[1:3]) == ("container", "run"):
            return await failing(argv, extra_env=extra_env, timeout=timeout)
        return await real(argv, extra_env=extra_env, timeout=timeout)

    running.docker.run = run
    raw = await running.send_raw(json.dumps({"action": "start", "sandbox": "demo"}).encode() + b"\n")
    assert b"secret-host-path" not in raw and b"daemon" not in raw
    assert json.loads(raw) == refused("start", "demo", "absent", "docker_failed")


async def test_a_docker_daemon_that_is_down_is_docker_unavailable(running: Running) -> None:
    real = running.docker.run

    async def run(argv: Any, *, extra_env: Any = None, timeout: float) -> Any:
        from histarium_launcher.engine import CommandResult

        if tuple(argv[1:3]) == ("network", "inspect"):
            return CommandResult(1, b"", b"Cannot connect to the Docker daemon at unix:///var/run/docker.sock.")
        return await real(argv, extra_env=extra_env, timeout=timeout)

    running.docker.run = run
    assert (await running.request("start"))["reason"] == "docker_unavailable"


async def test_only_the_proxy_is_attached_and_the_operator_on_the_network_is_refused(running: Running) -> None:
    from conftest import fake_id

    assert (await running.request("start"))["ok"] is True
    connects = [c for c in running.docker.calls if c[1:3] == ("network", "connect")]
    assert [c[-1] for c in connects] == [CP_NAME]
    assert NETWORK not in running.docker.containers[OPERATOR_NAME]["NetworkSettings"]["Networks"]
    assert (await running.request("stop"))["ok"] is True
    # Someone attached the operator container to the sandbox network: the next start is refused.
    running.docker.networks[NETWORK]["Containers"][fake_id(OPERATOR_NAME)] = {"Name": OPERATOR_NAME}
    before = len(running.docker.calls)
    assert (await running.request("start"))["reason"] == "operator_on_sandbox_network"
    assert all(c[1:3] != ("container", "run") for c in running.docker.calls[before:])


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="needs SO_PEERCRED (Linux)")
async def test_root_peer_refused_by_default(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    from histarium_launcher import server as server_mod

    host.add_project("demo")
    monkeypatch.setattr(server_mod, "peer_credentials", lambda writer: (1, 0, 0))
    async for r in _serve(host, FakeDocker()):
        assert await r.send_raw(b'{"action": "status", "sandbox": "demo"}\n') == b""
    async for r in _serve(host, FakeDocker(), allow_root_peer=True):
        assert (await r.request("status"))["ok"] is True
