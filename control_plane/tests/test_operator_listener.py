"""The operator port stays on the operator container's own network (review finding H1, step 4c, H4 bounds).

Covers the bind-address self-check, the interface check (the operator container on a second network refuses to
serve), the per-connection policy in the guard, the sandbox-network check the proxy applies before it learns a
network binding (M1), the request-head timeout of the operator port and the Sec-Fetch-Site check on API reads (L7).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from pathlib import Path

import httpx
import pytest
from conftest import MINIMAL_CONFIG, MINIMAL_TOML, OPERATOR_HEADERS, OPERATOR_ORIGIN, make_config, serve

from src.config import ConfigError, parse_config
from src.netinfo import sandbox_peer_problem
from src.operator_app import __main__ as operator_main
from src.operator_app import http as operator_http
from src.operator_app import listener
from src.operator_app.app import create_operator_app
from src.operator_app.listener import ListenerError, check_interfaces, check_listener, open_listener

EGRESS = "172.18.0.2"
SANDBOX_CP = "172.30.0.2"
SANDBOX = "172.30.0.3"


@pytest.mark.parametrize(
    "address,ok",
    [
        ("0.0.0.0", False),
        ("::", False),
        (SANDBOX_CP, False),  # neither loopback nor the egress address: some other network
        ("172.31.0.2", False),
        (EGRESS, True),
        ("127.0.0.1", True),
    ],
)
def test_listener_self_check(address: str, ok: bool) -> None:
    problem = check_listener(address, egress=EGRESS)
    assert (problem is None) is ok, problem


def test_listener_self_check_needs_a_known_egress_address() -> None:
    assert check_listener(EGRESS, egress=None) is not None


def test_open_listener_checks_the_bound_socket() -> None:
    sock = open_listener("127.0.0.1", 0)
    try:
        assert sock.getsockname()[0] == "127.0.0.1"
    finally:
        sock.close()


def test_the_operator_container_on_a_second_network_refuses_to_serve(monkeypatch) -> None:
    """Defense in depth for step 4c: the launcher never attaches the operator to a sandbox network; if anything
    did, the operator process would not serve."""
    own = [ipaddress.IPv4Interface("127.0.0.1/8"), ipaddress.IPv4Interface(f"{EGRESS}/16")]
    assert check_interfaces(own) is None
    assert check_interfaces(None) is None  # not Linux
    attached = [*own, ipaddress.IPv4Interface(f"{SANDBOX_CP}/24")]
    assert check_interfaces(attached) is not None
    monkeypatch.setattr(listener, "local_networks", lambda: attached)
    with pytest.raises(ListenerError, match="networks"):
        open_listener("127.0.0.1", 0)


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "operator.example"])
def test_config_refuses_wildcard_and_names(host: str) -> None:
    with pytest.raises(ConfigError):
        parse_config({**MINIMAL_CONFIG, "operator": {"host": host}})
    assert parse_config(MINIMAL_CONFIG).operator.host == "egress"


def test_operator_process_refuses_to_serve_when_the_check_fails(tmp_path: Path, monkeypatch, caplog) -> None:
    state = tmp_path / "state"
    config = tmp_path / "cp.toml"
    config.write_text(f'state_dir = "{state}"\nshared_dir = "{state}"\nruns_dir = "{tmp_path}"\n'
                      '[operator]\nhost = "127.0.0.1"\nport = 0\n' + MINIMAL_TOML)  # fmt: skip
    monkeypatch.setenv("HISTARIUM_CP_CONFIG", str(config))
    monkeypatch.setattr(operator_main, "separate_filesystems", lambda a, b: True)
    monkeypatch.setattr(listener, "local_networks", lambda: [ipaddress.IPv4Interface(f"{EGRESS}/16"),
                                                             ipaddress.IPv4Interface(f"{SANDBOX_CP}/24")])
    assert operator_main.main() == 2
    assert "refusing to serve the operator API" in caplog.text


def test_operator_refuses_to_start_with_the_runs_on_the_states_filesystem(tmp_path: Path, monkeypatch,
                                                                         caplog) -> None:  # fmt: skip
    (tmp_path / "state").mkdir()
    (tmp_path / "runs").mkdir()  # the same filesystem as the state
    config = tmp_path / "cp.toml"
    config.write_text(f'state_dir = "{tmp_path / "state"}"\nruns_dir = "{tmp_path / "runs"}"\n' + MINIMAL_TOML)
    monkeypatch.setenv("HISTARIUM_CP_CONFIG", str(config))
    assert operator_main.main() == 2
    assert "must be a filesystem of its own" in caplog.text
    assert not (tmp_path / "state" / "state.db").exists()  # nothing was created


@pytest.mark.parametrize("shares", ["state", "runs"])
def test_operator_refuses_to_start_with_the_git_copies_on_another_filesystem(tmp_path: Path, monkeypatch, caplog,
                                                                            shares: str) -> None:  # fmt: skip
    """Review N3: the .git copies made for the commit log are a filesystem of their own, apart from both."""
    for name in ("state", "runs", "jobs"):
        (tmp_path / name).mkdir()
    config = tmp_path / "cp.toml"
    config.write_text(f'state_dir = "{tmp_path / "state"}"\nruns_dir = "{tmp_path / "runs"}"\n'
                      f'gitlog_jobs_dir = "{tmp_path / "jobs"}"\n' + MINIMAL_TOML)  # fmt: skip
    monkeypatch.setenv("HISTARIUM_CP_CONFIG", str(config))
    monkeypatch.setattr(operator_main, "separate_filesystems", lambda a, b: not (a.name == "jobs" and b.name == shares))
    assert operator_main.main() == 2
    assert f"{tmp_path / 'jobs'} must be a filesystem of its own, not on {tmp_path / shares}'s" in caplog.text
    assert not (tmp_path / "state" / "state.db").exists()


def test_operator_refuses_to_start_with_too_few_descriptors(tmp_path: Path, monkeypatch, caplog) -> None:
    """Review N5: running out of descriptors would fail every sandbox at once, so it is checked at start."""
    (tmp_path / "state").mkdir()
    config = tmp_path / "cp.toml"
    config.write_text(f'state_dir = "{tmp_path / "state"}"\n' + MINIMAL_TOML)
    monkeypatch.setenv("HISTARIUM_CP_CONFIG", str(config))
    monkeypatch.setattr(operator_main, "descriptor_limit", lambda: 1024)
    assert operator_main.main() == 2
    assert "the open-file limit is 1024, at least 16384 is needed" in caplog.text
    assert not (tmp_path / "state" / "state.db").exists()


class _Supervisor:
    """Just enough of a supervisor for the guard."""

    def __init__(self, store: object) -> None:
        self.store = store


async def test_requests_on_another_local_address_are_refused(tmp_path: Path) -> None:
    app = create_operator_app(make_config(tmp_path), supervisor=_Supervisor(None),  # type: ignore[arg-type]
                              bound_address="172.18.0.2")  # fmt: skip
    async with serve(app) as port:
        async with httpx.AsyncClient() as client:
            response = await client.get(f"http://127.0.0.1:{port}/health")
    assert response.status_code == 403 and response.json() == {"error": "wrong_listener"}


async def test_operator_port_closes_slow_request_heads(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(operator_http.HeadTimeoutH11Protocol, "head_timeout", 0.3)
    app = create_operator_app(make_config(tmp_path), supervisor=_Supervisor(None))  # type: ignore[arg-type]
    async with serve(app) as port:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET /health HTTP/1.1\r\nHost: localhost:8090\r\n")  # never finished
        await writer.drain()
        assert await asyncio.wait_for(reader.read(), 3.0) == b""
        writer.close()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)  # a complete request is answered
        writer.write(b"GET /health HTTP/1.1\r\nHost: localhost:8090\r\nConnection: close\r\n\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), 3.0)
        assert b"200" in data.split(b"\r\n", 1)[0] and json.loads(data.split(b"\r\n\r\n", 1)[1]) == {"status": "ok"}
        writer.close()


async def test_cross_site_api_reads_are_refused(tmp_path: Path) -> None:
    app = create_operator_app(make_config(tmp_path), supervisor=_Supervisor(None))  # type: ignore[arg-type]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=OPERATOR_ORIGIN, headers=OPERATOR_HEADERS) as client:
        for site in ("same-site", "cross-site"):
            response = await client.get("/api/sandboxes", headers={"Sec-Fetch-Site": site})
            assert response.status_code == 403 and response.json() == {"error": "cross_site"}
        assert (await client.get("/api/sandboxes", headers={"Sec-Fetch-Site": "same-origin"})).status_code == 401
        assert (await client.get("/api/sandboxes", headers={"Sec-Fetch-Site": "none"})).status_code == 401
        assert (await client.get("/", headers={"Sec-Fetch-Site": "cross-site"})).status_code == 200  # navigation


@pytest.mark.parametrize(
    "local,peer,ok",
    [
        (SANDBOX_CP, SANDBOX, True),
        ("127.0.0.1", "127.0.0.1", False),
        (EGRESS, "172.18.0.9", False),  # a redirect or DNS answer on the egress network
        (SANDBOX_CP, SANDBOX_CP, False),
        (SANDBOX_CP, "93.184.216.34", False),  # not on that network
        ("172.29.0.2", "172.29.0.3", False),  # not one of our interfaces
    ],
)
def test_sandbox_network_check_before_learning_a_binding(local: str, peer: str, ok: bool) -> None:
    networks = [ipaddress.IPv4Interface(f"{EGRESS}/16"), ipaddress.IPv4Interface(f"{SANDBOX_CP}/24")]
    problem = sandbox_peer_problem(local, peer, egress=EGRESS, networks=networks)
    assert (problem is None) is ok, problem
