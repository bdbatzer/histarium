"""The operator and proxy entrypoints run apart (roadmap step 4c): two OS processes, each with its own port.

The end-to-end check drives a security stop across the boundary the way it runs in production: the proxy process
sees a ``stop_sandbox`` match, blocks the sandbox, and asks the operator process over the RPC; the operator cuts
access off in the store, freezes the sandbox through the launcher, and the proxy's acknowledgement arrives back
over the RPC. The proxy process never opens the state store for writing and holds no launcher socket.
"""

from __future__ import annotations

import asyncio
import os
import signal
import socket
import stat
import sys
import time
import urllib.request
from pathlib import Path

import aiohttp
import httpx
from conftest import make_config, make_definition, seed_session, socket_dir
from fakes import FakeLauncher
from shared_data.launcher import LauncherAction
from shared_data.operator_api import AccessState

from src.operator_app.app import create_operator_app
from src.store import AsyncStore


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _healthy(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as resp:
            return bool(resp.status == 200)
    except OSError:
        return False


async def _wait(predicate, timeout: float = 20.0) -> bool:  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if await asyncio.to_thread(predicate):
            return True
        await asyncio.sleep(0.1)
    return False


# The test's runs and state directories share tmp_path's filesystem; the real entry point refuses that, so the
# test runs it through this wrapper (production code has no switch for it).
OPERATOR_ON_ONE_FILESYSTEM = (
    "import sys, src.operator_app.__main__ as m; m.separate_filesystems = lambda a, b: True; sys.exit(m.main())"
)


def _write_config(tmp_path: Path, launcher: FakeLauncher, proxy_port: int, operator_port: int) -> Path:
    sockets = socket_dir(tmp_path)
    uid = os.getuid()
    config = tmp_path / "cp.toml"
    config.write_text(
        f'state_dir = "{tmp_path / "state"}"\n'
        f'runs_dir = "{tmp_path / "runs"}"\n'
        f'shared_dir = "{tmp_path / "shared"}"\n'
        f'rpc_socket = "{sockets / "operator.sock"}"\n'
        f'proxy_state_dir = "{tmp_path / "proxy"}"\n'
        f'relay_socket = "{sockets / "relay.sock"}"\n'
        f'gitlog_socket = "{sockets / "gitlog.sock"}"\n'
        f'definitions_root = "{tmp_path / "sandboxes"}"\n'
        f'credentials_dir = "{tmp_path / "credentials"}"\n'
        f'launcher_socket = "{launcher.socket_path}"\n'
        "network_binding = false\n"
        f'[sandbox_facing]\nhost = "127.0.0.1"\nport = {proxy_port}\nwatch_interval_seconds = 0.05\n'
        "max_held_bytes_per_sandbox = 67108864\n"
        f'[operator]\nhost = "127.0.0.1"\nport = {operator_port}\n'
        f"[uids]\noperator = {uid}\nproxy = {uid}\ngitlog = {uid}\n"
    )
    (tmp_path / "sandboxes").mkdir(exist_ok=True)
    return config


async def test_operator_and_proxy_processes_run_apart_and_stop_a_sandbox_together(tmp_path: Path) -> None:
    launcher = await FakeLauncher().start()
    proxy_port, operator_port = _free_port(), _free_port()
    config_path = _write_config(tmp_path, launcher, proxy_port, operator_port)
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "HISTARIUM_CP_CONFIG": str(config_path), "PYTHONPATH": f"{root}:{root.parent}"}
    operator = await asyncio.create_subprocess_exec(sys.executable, "-c", OPERATOR_ON_ONE_FILESYSTEM, cwd=root, env=env)
    proxy = None
    store = None
    try:
        assert await _wait(lambda: _healthy(operator_port))
        proxy = await asyncio.create_subprocess_exec(sys.executable, "-m", "src.sandbox_facing", cwd=root, env=env)
        assert await _wait(lambda: _healthy(proxy_port))
        state, shared = tmp_path / "state", tmp_path / "shared"
        assert stat.S_IMODE(os.stat(state / "state.db").st_mode) == 0o600
        assert stat.S_IMODE(os.stat(shared / "access.db").st_mode) == 0o640  # the published snapshot
        assert stat.S_IMODE(os.stat(state / "access.db").st_mode) == 0o600  # the operator's own tables
        assert stat.S_ISSOCK(os.stat(socket_dir(tmp_path) / "operator.sock").st_mode)
        assert stat.S_ISSOCK(os.stat(socket_dir(tmp_path) / "relay.sock").st_mode)
        assert not (tmp_path / "proxy" / "state.db").exists()

        # Neither port serves the other's routes.
        headers = {"Host": "localhost:8090", "Origin": "http://localhost:8090", "X-Histarium-CSRF": "1"}
        async with httpx.AsyncClient() as client:
            operator_url = f"http://127.0.0.1:{operator_port}"
            proxied = await client.post(f"{operator_url}/proxy/anthropic/v1/messages", headers=headers)
            assert proxied.status_code == 404
            assert (await client.get(f"http://127.0.0.1:{proxy_port}/api/sandboxes")).status_code == 404
            assert (await client.get(f"{operator_url}/api/sandboxes", headers=headers)).status_code == 401

        # A stop_sandbox match in the proxy process stops the sandbox through the operator process.
        config = make_config(tmp_path, shared_dir=shared)
        store = await AsyncStore.open(config.state_db, publish_to=config.access_db)
        definition = make_definition(secret_rules=[{"name": "canary", "action": "stop_sandbox",
                                                    "contains": "canary-0123456789"}])  # fmt: skip
        token = await seed_session(store, definition)
        async with aiohttp.ClientSession() as http:
            async with http.post(f"http://127.0.0.1:{proxy_port}/proxy/anthropic/v1/messages",
                                 json={"messages": [{"role": "user", "content": "canary-0123456789"}]},
                                 headers={"x-api-key": token}) as response:  # fmt: skip
                assert response.status == 403

        async def stopped() -> bool:
            record = await store.run(lambda s: s.get_sandbox("alpha"))
            cutoffs = await store.run(lambda s: s.unacked_cutoffs("sandbox_facing"))
            return (record is not None and record.access is AccessState.SUSPENDED and not cutoffs
                    and (LauncherAction.FREEZE, "alpha") in launcher.calls)  # fmt: skip

        deadline = time.monotonic() + 15
        while not await stopped():
            assert time.monotonic() < deadline, launcher.calls
            await asyncio.sleep(0.1)
        events = [e.kind.value for _seq, e in await store.run(lambda s: s.security_events_after(0, limit=100))]
        assert "secret_rule_match" in events and "access_cut_off" in events
    finally:
        if store is not None:
            await store.close()
        for proc in (proxy, operator):
            if proc is not None and proc.returncode is None:
                proc.send_signal(signal.SIGTERM)
                await asyncio.wait_for(proc.wait(), 20)
        await launcher.close()


class _NoSupervisor:
    store = None


async def test_operator_app_health(tmp_path: Path) -> None:
    app = create_operator_app(make_config(tmp_path), supervisor=_NoSupervisor())  # type: ignore[arg-type]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://operator") as client:
        response = await client.get("/health")
    assert response.json() == {"status": "ok"}
