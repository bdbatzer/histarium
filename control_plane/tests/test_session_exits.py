"""Exited harness sessions lose their tokens without an attached terminal (L2); the forward proxy knows the
control plane's own addresses and refuses site-local IPv6 (L5)."""

from __future__ import annotations

import asyncio
import ipaddress
import secrets
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from conftest import make_config, write_project
from fakes import FakeLauncher, FakeRunner
from shared_data.common import Harness
from shared_data.sessions import HookEventKind, HookEventReport

from src.clients.launcher import LauncherClient
from src.clients.runner import new_runner_http_session
from src.clock import utc_now
from src.events import SecurityEventPipeline
from src.netinfo import own_addresses
from src.sandbox_facing.server import SandboxFacingServer
from src.security.addresses import forbidden_reason
from src.store import AsyncStore, TokenStatus
from src.supervisor import SessionSupervisor
from src.tokens import hash_token


@pytest.fixture
async def setup(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher) -> AsyncIterator[tuple[SessionSupervisor,
                                                                                                FakeRunner]]:
    secret = secrets.token_urlsafe(32)
    (tmp_path / "runner-secrets").mkdir()
    (tmp_path / "runner-secrets" / "alpha").write_text(secret)
    runner = await FakeRunner(secret).start()
    write_project(tmp_path, "alpha")
    sup = SessionSupervisor(
        make_config(tmp_path), store=store, launcher=LauncherClient(launcher.socket_path),
        events=SecurityEventPipeline(store, tmp_path / "e.jsonl"), http=new_runner_http_session(),
        runner_url=lambda _n: runner.url, runner_ready_timeout=2.0,
    )  # fmt: skip
    sup.runs.ack_wait = 0.0  # no sandbox-facing process acknowledges here
    sup.runs.poll_interval = 0.05
    await sup.start()
    await sup.start_sandbox("alpha")
    yield sup, runner
    await sup.aclose(close_store=False)
    await runner.close()


async def _token_status(store: AsyncStore, runner: FakeRunner) -> TokenStatus:
    token = runner.received_tokens[-1]
    return (await store.run(lambda s: s.check_token(hash_token(token)))).status


async def test_a_session_the_runner_reports_exited_is_ended(setup, store) -> None:
    sup, runner = setup
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE)
    assert await sup.sweep_sessions() == 0
    runner.sessions[view.session_id].exited = True  # the harness exited; no terminal was ever attached
    assert await sup.sweep_sessions() == 1
    assert await _token_status(store, runner) is TokenStatus.REVOKED


async def test_a_session_the_runner_no_longer_has_is_ended(setup, store) -> None:
    sup, runner = setup
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE)
    del runner.sessions[view.session_id]
    assert await sup.sweep_sessions() == 1
    assert await _token_status(store, runner) is TokenStatus.REVOKED


async def test_a_session_still_starting_is_not_swept(setup, store) -> None:
    """The runner lists a session only once its launch is done; a sweep in between must not end it (agy's start
    fetches the userinfo CA with the session's token, which the sweep would have revoked)."""
    sup, runner = setup
    runner.start_gate = asyncio.Event()
    opening = asyncio.create_task(sup.open_session("alpha", Harness.CLAUDE_CODE))
    while not runner.received_tokens:
        await asyncio.sleep(0.01)
    assert await sup.sweep_sessions() == 0
    assert await _token_status(store, runner) is TokenStatus.VALID
    runner.start_gate.set()
    view = await opening
    assert await sup.sweep_sessions() == 0
    del runner.sessions[view.session_id]  # once started, a session the runner lost is ended as before
    assert await sup.sweep_sessions() == 1


async def test_hook_events_never_end_a_session(setup, store) -> None:
    """/resume and /clear restart the harness's conversation, not its process: the session and its token stay."""
    sup, runner = setup
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE)
    kinds = (HookEventKind.SESSION_STARTED, HookEventKind.TURN_FINISHED, HookEventKind.SESSION_STARTED)
    for seq, kind in enumerate(kinds):
        runner.push_event(HookEventReport(type="hook_event", session_id=view.session_id, seq=seq,
                                          kind=kind, reported_at=utc_now()))  # fmt: skip
    await asyncio.sleep(0.3)
    assert await _token_status(store, runner) is TokenStatus.VALID


def test_site_local_ipv6_is_forbidden() -> None:
    assert forbidden_reason(ipaddress.ip_address("fec0::1")) is not None


def test_own_addresses_are_passed_to_the_forward_proxy(tmp_path: Path) -> None:
    public = ipaddress.ip_address("93.184.216.34")
    assert forbidden_reason(public) is None
    assert forbidden_reason(public, own_addresses=(public,)) == "control-plane address"
    server = SandboxFacingServer(make_config(tmp_path), credentials={}, own=(public,))
    assert server._own_addresses() == (public,)  # noqa: SLF001
    assert isinstance(own_addresses(), tuple)
