"""Regression tests for the control plane's privilege split (roadmap step 4c): every authority boundary.

- the operator RPC admits only the proxy's uid and only the contract's requests; the proxy checks the
  operator's uid before it sends anything;
- what the proxy may ask is limited (no operator-only event kinds, no recording into another sandbox's session,
  holds only when the operator enabled them);
- the proxy holds no writable store and no launcher, and a stop it cannot deliver keeps the sandbox blocked;
- the runner relay admits only the operator's uid, only runner hosts, only over a sandbox network, and the
  operator talks to the runner end to end through it (HMAC and proof) and refuses a relay of the wrong uid.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import secrets
from pathlib import Path
from typing import Any

import pytest
from conftest import ProxyUnderTest, make_config, make_definition, seed_session, socket_dir, write_project
from fakes import FakeLauncher, FakeRunner
from shared_data.common import Harness
from shared_data.control_plane_rpc import (
    RPC_SMALL_FRAME_BYTES,
    BlobRef,
    CutOff,
    CutOffDone,
    Done,
    EmitEvent,
    Hold,
    HoldDone,
    ParsedItem,
    ParsedRequest,
    RecordExchange,
)
from shared_data.launcher import LauncherAction, SandboxState
from shared_data.operator_api import AccessState, EgressOperation, FreezeTrigger, SecurityEventKind

from src.clients.launcher import LauncherClient
from src.clients.runner import RunnerClient, RunnerUnavailable, new_runner_http_session
from src.clock import utc_now
from src.config import UidSettings
from src.rpc.client import RpcClient, RpcRefused, RpcUnavailable
from src.rpc.framing import encode_frame
from src.runs.rundb import create_run
from src.sandbox_facing.context import SandboxFacingContext
from src.sandbox_facing.relay import RunnerRelay, runner_host_parser
from src.store import AsyncStore


@pytest.fixture
async def proxy(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher):
    srv = ProxyUnderTest(make_config(tmp_path), credentials={}, store=store,
                         launcher=LauncherClient(launcher.socket_path))
    await srv.start()
    yield srv
    await srv.stop()


def _event(sandbox: str = "alpha", **fields: Any) -> EmitEvent:
    values: dict[str, Any] = {"event_id": secrets.token_hex(16), "occurred_at": utc_now(), "sandbox": sandbox,
                              "kind": SecurityEventKind.EGRESS_DENIED, "summary": "x"}
    return EmitEvent(**(values | fields))


def _client(config, *, server_uid: int | None = None) -> RpcClient:  # type: ignore[no-untyped-def]
    return RpcClient(config.rpc_socket, server_uid=os.getuid() if server_uid is None else server_uid)


# -- the operator RPC -----------------------------------------------------------------------------------------


async def test_the_rpc_admits_only_the_proxy_uid(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher) -> None:
    config = make_config(tmp_path)
    uid = os.getuid()
    config = dataclasses.replace(config, uids=UidSettings(operator=uid, proxy=uid + 1, gitlog=uid + 2))
    srv = ProxyUnderTest(config, credentials={}, store=store, launcher=LauncherClient(launcher.socket_path))
    await srv.start()  # the operator side now admits only uid + 1
    try:
        await seed_session(store, make_definition())
        with pytest.raises(RpcUnavailable):
            await _client(config).call(CutOff(sandbox="alpha", rules=("forged",)), CutOffDone)
        record = await store.run(lambda s: s.get_sandbox("alpha"))
        assert record is not None and record.access is AccessState.ENABLED
        assert srv._rpc_server is not None and srv._rpc_server.refused_peers == 1  # noqa: SLF001
    finally:
        await srv.stop()


async def test_the_proxy_refuses_an_rpc_socket_of_another_uid(proxy: ProxyUnderTest) -> None:
    with pytest.raises(RpcUnavailable, match="not the operator"):
        await _client(proxy.config, server_uid=os.getuid() + 1).call(_event(), Done)


async def test_invalid_and_oversized_requests_are_refused(proxy: ProxyUnderTest) -> None:
    path = str(proxy.config.rpc_socket)
    for frame in (b'{"method": "resume_access", "sandbox": "alpha"}',
                  b'{"method": "emit_event", "event_id": "' + b"e" * 32 + b'", "occurred_at": "2026-12-12T17:33:40Z", '
                  b'"sandbox": "alpha", "kind": "access_cut_off", "summary": "forged"}',
                  b'{"method": "emit_event", "event_id": "' + b"e" * 32 + b'", "occurred_at": "2026-12-12T17:33:40Z", '
                  b'"sandbox": "alpha", "kind": "egress_denied", "summary": "'
                  + b"x" * RPC_SMALL_FRAME_BYTES + b'"}'):  # fmt: skip
        reader, writer = await asyncio.open_unix_connection(path)
        writer.write(encode_frame(frame))
        await writer.drain()
        reply = await reader.read()
        writer.close()
        assert b'"error":"invalid_request"' in reply


async def test_exchanges_are_recorded_only_for_a_session_of_that_sandbox(proxy: ProxyUnderTest, store: AsyncStore):
    definition = make_definition()
    create_run(proxy.config.runs_dir, "alpha", "r" * 32)
    await store.run(lambda s: s.record_sandbox_started("alpha", definition, definition_sha256="0" * 64,
                                                       state=SandboxState.RUNNING, at=utc_now(), run_id="r" * 32))
    await seed_session(store, make_definition("beta"), session_id="session-beta")
    request = ParsedRequest(model="m", items=(), tool_names="", first_text_sha256="0" * 64)
    forged = RecordExchange(exchange_id="e" * 32, sandbox="alpha", session_id="session-beta",
                            harness=Harness.CLAUDE_CODE,
                            request_at=utc_now(), request=request)  # fmt: skip
    with pytest.raises(RpcRefused, match="not a live session of this sandbox"):
        await _client(proxy.config).record(forged.model_dump_json().encode(), [], timeout=5)


async def test_holds_are_the_operators(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    await seed_session(store, make_definition())
    operation = EgressOperation(kind="egress", host="example.com", port=443)
    client = _client(proxy.config)
    # Off unless the operator enabled them.
    done = await client.hold(Hold(sandbox="alpha", session_id="session-0001", operation=operation), asyncio.Event())
    assert done.outcome == "disabled"
    assert proxy.operator is not None
    await proxy.operator.set_approval_hold("egress", True)
    # Never for a session that is not a live session of that sandbox.
    done = await client.hold(Hold(sandbox="alpha", session_id="session-9999", operation=operation), asyncio.Event())
    assert done.outcome == "refused"
    # Closing the call cancels the held request.
    gone = asyncio.Event()
    task = asyncio.create_task(client.hold(Hold(sandbox="alpha", session_id="session-0001", operation=operation),
                                           gone))  # fmt: skip
    for _ in range(100):
        if await store.run(lambda s: s.list_approvals()):
            break
        await asyncio.sleep(0.02)
    gone.set()
    assert (await task) == HoldDone(outcome="canceled")
    for _ in range(100):
        if not await store.run(lambda s: s.list_approvals()):
            break
        await asyncio.sleep(0.02)
    assert await store.run(lambda s: s.list_approvals()) == []


# -- the proxy holds no operator authority --------------------------------------------------------------------


def test_the_proxy_context_has_no_store_and_no_launcher() -> None:
    names = {f.name for f in dataclasses.fields(SandboxFacingContext)}
    assert "store" not in names and "launcher" not in names
    assert {"access", "rpc"} <= names


async def test_a_stop_the_operator_cannot_receive_keeps_the_sandbox_blocked_across_restarts(
    tmp_path: Path, store: AsyncStore, launcher: FakeLauncher
) -> None:
    from src.tokens import hash_token

    config = make_config(tmp_path)
    srv = ProxyUnderTest(config, credentials={}, store=store, launcher=LauncherClient(launcher.socket_path))
    await srv.start()
    token = await seed_session(store, make_definition())
    assert srv._rpc_server is not None and srv.ctx is not None  # noqa: SLF001
    await srv._rpc_server.close()  # the operator is unreachable  # noqa: SLF001
    config.rpc_socket.unlink()
    await srv.ctx.stopper.cut_off("alpha", rules=("x",), session_id="session-0001")
    check = await srv.ctx.check_token(hash_token(token))
    assert check.status.value == "suspended"  # blocked here although the store does not know yet
    await srv.stop()  # the proxy restarts while the operator is still away (review M4)
    assert (config.proxy_state_dir / "pending-cutoffs.json").exists()
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.ENABLED

    again = ProxyUnderTest(config, credentials={}, store=store, launcher=LauncherClient(launcher.socket_path))
    await again.start()  # with the operator back: the pending cutoff is reloaded, blocked, and delivered
    try:
        assert again.ctx is not None
        for _ in range(200):
            record = await store.run(lambda s: s.get_sandbox("alpha"))
            done = record is not None and record.access is AccessState.SUSPENDED and not again.ctx.stopper.blocked
            if done and (LauncherAction.FREEZE, "alpha") in launcher.calls:
                break
            await asyncio.sleep(0.05)
        assert record is not None and record.access is AccessState.SUSPENDED
        assert (LauncherAction.FREEZE, "alpha") in launcher.calls
        assert "alpha" not in again.ctx.stopper.blocked
        assert json.loads((config.proxy_state_dir / "pending-cutoffs.json").read_text()) == []
    finally:
        await again.stop()


async def test_events_the_operator_cannot_take_are_kept_across_a_restart_and_recorded_when_they_happened(
    tmp_path: Path, store: AsyncStore, launcher: FakeLauncher
) -> None:
    """The VM run's finding: a secret-rule match while the operator was down was lost, and the record showed only
    the later cutoff. The match is kept on the proxy's disk, survives a proxy restart, and is recorded once, in
    order, with the time the proxy saw it."""
    from shared_data.definitions import SecretRuleAction

    config = make_config(tmp_path)
    outbox = config.proxy_state_dir / "pending-events.jsonl"
    srv = ProxyUnderTest(config, credentials={}, store=store, launcher=LauncherClient(launcher.socket_path))
    await srv.start()
    await seed_session(store, make_definition())
    assert srv._rpc_server is not None and srv.ctx is not None  # noqa: SLF001
    await srv._rpc_server.close()  # the operator is unreachable  # noqa: SLF001
    config.rpc_socket.unlink()
    before = utc_now()
    await srv.ctx.events.emit(sandbox="alpha", kind=SecurityEventKind.SECRET_RULE_MATCH, summary="canary matched",
                              session_id="session-0001", rule_name="canary",
                              rule_action=SecretRuleAction.STOP_SANDBOX)  # fmt: skip
    await srv.ctx.events.emit(sandbox="alpha", kind=SecurityEventKind.EGRESS_DENIED, summary="refused later")
    seen = utc_now()
    assert len(outbox.read_text().splitlines()) == 2
    await srv.stop()  # the proxy restarts while the operator is still away
    assert len(outbox.read_text().splitlines()) == 2
    assert await store.run(lambda s: s.security_events_after(0)) == []

    again = ProxyUnderTest(config, credentials={}, store=store, launcher=LauncherClient(launcher.socket_path))
    await again.start()  # with the operator back: the kept events are delivered first
    try:
        sent = {SecurityEventKind.SECRET_RULE_MATCH, SecurityEventKind.EGRESS_DENIED}  # not the restart's gap
        for _ in range(200):
            events = [e for _seq, e in await store.run(lambda s: s.security_events_after(0)) if e.kind in sent]
            if len(events) >= 2 and not outbox.exists():
                break
            await asyncio.sleep(0.05)
        kinds = [e.kind for e in events]
        assert kinds == [SecurityEventKind.SECRET_RULE_MATCH, SecurityEventKind.EGRESS_DENIED]
        match = events[0]
        assert match.rule_name == "canary" and match.session_id == "session-0001"
        assert before <= match.occurred_at <= seen  # when the proxy saw it, not when it was delivered
        assert not outbox.exists()
        assert again.ctx is not None and again.ctx.events.pending == 0
    finally:
        await again.stop()


async def test_the_operator_records_a_proxy_event_once_at_the_proxys_time(proxy: ProxyUnderTest,
                                                                           store: AsyncStore) -> None:  # fmt: skip
    from datetime import timedelta

    await seed_session(store, make_definition())
    client = _client(proxy.config)
    late = _event(occurred_at=utc_now() - timedelta(seconds=200))
    await client.call(late, Done)
    await client.call(late, Done)  # resent after a lost confirmation: recorded once
    future = _event(occurred_at=utc_now() + timedelta(hours=1))
    await client.call(future, Done)
    events = [e for _seq, e in await store.run(lambda s: s.security_events_after(0))]
    assert [e.event_id for e in events] == [late.event_id, future.event_id]
    assert events[0].occurred_at == late.occurred_at
    assert events[0].summary.startswith("Recorded 200 s after it happened: ")
    assert events[1].occurred_at <= utc_now()  # never later than the operator's clock
    assert events[1].summary == "x"


async def test_kept_events_are_reloaded_and_only_a_torn_last_line_is_dropped(tmp_path: Path) -> None:
    from src.sandbox_facing.operator_link import ProxyEvents

    outbox = tmp_path / "pending-events.jsonl"
    lines = [_event().model_dump_json(), _event().model_dump_json()]
    outbox.write_text("\n".join(lines) + "\n" + lines[0][:20])  # a crash during the third append
    events = ProxyEvents(None, outbox_file=outbox)  # type: ignore[arg-type]
    events.resume_pending()
    assert events.pending == 2
    outbox.write_text(lines[0][:20] + "\n" + lines[1] + "\n")  # anything else unreadable stops the proxy
    with pytest.raises(ValueError, match="malformed"):
        ProxyEvents(None, outbox_file=outbox).resume_pending()  # type: ignore[arg-type]


async def test_the_proxy_keeps_its_block_until_the_snapshot_shows_the_cutoff(tmp_path: Path) -> None:
    """Review L3: the operator recording the cutoff is not enough while the snapshot every token check reads does
    not show it yet (its publish failed and is pending)."""
    from src.connections import ConnectionRegistry
    from src.sandbox_facing.operator_link import ProxyStopper

    class Rpc:
        async def call(self, request: Any, reply: Any, **_kwargs: Any) -> Any:
            return CutOffDone(cutoff_id=7)

    class Access:
        published: set[int] = set()

        async def run(self, fn: Any) -> Any:
            access = self

            class Reader:
                def has_cutoff(self, cutoff_id: int) -> bool:
                    return cutoff_id in access.published

            return fn(Reader())

    access = Access()
    stopper = ProxyStopper(Rpc(), ConnectionRegistry(), pending_file=tmp_path / "pending.json",  # type: ignore[arg-type]
                           access=access)  # type: ignore[arg-type]  # fmt: skip
    await stopper.cut_off("alpha", rules=("x",), session_id=None)
    assert "alpha" in stopper.blocked  # recorded by the operator, not yet published
    access.published.add(7)
    for _ in range(100):
        if "alpha" not in stopper.blocked:
            break
        await asyncio.sleep(0.05)
    assert "alpha" not in stopper.blocked
    assert json.loads((tmp_path / "pending.json").read_text()) == []
    await stopper.aclose()


# -- the runner relay -----------------------------------------------------------------------------------------


def test_runner_hosts_are_parsed_exactly() -> None:
    parse = runner_host_parser("http://histarium-sbx-{sandbox}:7000")
    assert parse("histarium-sbx-alpha:7000") == "alpha"
    for host in ("histarium-sbx-alpha:8080", "histarium-sbx-alpha", "evil.example:7000", "histarium-sbx-../x:7000",
                 "histarium-sbx-:7000", "xhistarium-sbx-alpha:7000"):  # fmt: skip
        assert parse(host) is None


@pytest.fixture
async def runner(tmp_path: Path):
    secret = secrets.token_urlsafe(32)
    (tmp_path / "runner-secrets").mkdir()
    (tmp_path / "runner-secrets" / "alpha").write_text(secret)
    fake = await FakeRunner(secret).start()
    yield fake
    await fake.close()


async def _relay(tmp_path: Path, runner: FakeRunner, *, operator_uid: int | None = None,
                 problem: str | None = None) -> RunnerRelay:  # fmt: skip
    async def connect(_host: str, _port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.open_connection("127.0.0.1", runner.port)

    relay = RunnerRelay(socket_dir(tmp_path) / "relay.sock", operator_uid=operator_uid or os.getuid(),
                        runner_url_template="http://histarium-sbx-{sandbox}:7000", connect=connect,
                        problem=lambda _local, _peer: problem)  # fmt: skip
    await relay.start()
    return relay


@pytest.mark.parametrize("planted", ["file", "symlink", "directory"])
async def test_something_planted_at_the_relay_socket_is_cleared(tmp_path: Path, runner: FakeRunner,
                                                                planted: str) -> None:  # fmt: skip
    """Review L5: a non-socket at relay.sock (left by an earlier, compromised proxy) never crash-loops the proxy."""
    path = socket_dir(tmp_path) / "relay.sock"
    target = tmp_path / "elsewhere"
    target.write_text("keep me")
    if planted == "file":
        path.write_text("x")
    elif planted == "symlink":
        path.symlink_to(target)
    else:
        (path / "inner").mkdir(parents=True)
    relay = await _relay(tmp_path, runner)
    try:
        import stat as stat_mod

        assert stat_mod.S_ISSOCK(os.lstat(path).st_mode)
        assert target.read_text() == "keep me"  # a symlink is removed, never followed
    finally:
        await relay.close()


def _runner_client(tmp_path: Path, http) -> RunnerClient:  # type: ignore[no-untyped-def]
    return RunnerClient(sandbox="alpha", base_url="http://histarium-sbx-alpha:7000",
                        secret_path=tmp_path / "runner-secrets" / "alpha", http=http)  # fmt: skip


async def test_the_operator_reaches_the_runner_through_the_relay(tmp_path: Path, runner: FakeRunner) -> None:
    relay = await _relay(tmp_path, runner)
    config = make_config(tmp_path)
    http = new_runner_http_session(config)  # production: every connection goes through the relay
    try:
        listing = await _runner_client(tmp_path, http).verify()  # HMAC challenge and runner proof, end to end
        assert listing.sessions == ()
        ws = await _runner_client(tmp_path, http).open_events()  # the events WebSocket too
        await ws.close()
    finally:
        await http.close()
        await relay.close()


async def test_the_operator_refuses_a_relay_of_another_uid(tmp_path: Path, runner: FakeRunner) -> None:
    relay = await _relay(tmp_path, runner)
    config = make_config(tmp_path)
    uid = os.getuid()
    http = new_runner_http_session(dataclasses.replace(config, uids=UidSettings(operator=uid, proxy=uid + 1,
                                                                                 gitlog=uid + 2)))  # fmt: skip
    try:
        with pytest.raises(RunnerUnavailable):
            await _runner_client(tmp_path, http).verify()
        assert runner.nonces == set()  # nothing reached the runner
    finally:
        await http.close()
        await relay.close()


async def test_the_relay_refuses_other_uids_hosts_and_networks(tmp_path: Path, runner: FakeRunner) -> None:
    async def ask(relay: RunnerRelay, host: str) -> bytes:
        reader, writer = await asyncio.open_unix_connection(str(relay.path))
        writer.write(f"POST /auth/challenge HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n".encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        return data

    relay = await _relay(tmp_path, runner, operator_uid=os.getuid() + 1)
    assert await ask(relay, "histarium-sbx-alpha:7000") == b""  # not the operator: closed at once
    await relay.close()
    relay = await _relay(tmp_path, runner)
    assert b"502" in await ask(relay, "api.anthropic.com:443")  # not a runner host
    await relay.close()
    relay = await _relay(tmp_path, runner, problem="the connection runs over the control plane's egress network")
    assert b"502" in await ask(relay, "histarium-sbx-alpha:7000")  # never over the egress network
    await relay.close()
    assert runner.nonces == set()


async def test_the_supervisor_talks_to_runners_only_through_the_relay(tmp_path: Path, store: AsyncStore,
                                                                     launcher: FakeLauncher) -> None:  # fmt: skip
    """With the production HTTP session and no relay, the supervisor cannot reach any runner at all."""
    from src.events import SecurityEventPipeline
    from src.supervisor import SessionSupervisor, SupervisorError

    write_project(tmp_path, "alpha")
    config = make_config(tmp_path)
    secrets_dir = tmp_path / "runner-secrets"
    secrets_dir.mkdir(exist_ok=True)
    (secrets_dir / "alpha").write_text(secrets.token_urlsafe(32))
    supervisor = SessionSupervisor(
        config, store=store, launcher=LauncherClient(launcher.socket_path),
        events=SecurityEventPipeline(store, tmp_path / "e.jsonl"), http=new_runner_http_session(config),
        runner_ready_timeout=0.5,
    )  # fmt: skip
    try:
        with pytest.raises(SupervisorError) as info:
            await supervisor.start_sandbox("alpha")
        assert info.value.code == "runner_unavailable"
    finally:
        await supervisor.aclose(close_store=False)


# -- review findings on the RPC (H1, H2, M2, L2, L7) --------------------------------------------------------------


async def test_requests_for_unknown_sandboxes_are_refused_and_create_nothing(proxy: ProxyUnderTest,
                                                                             store: AsyncStore) -> None:  # fmt: skip
    client = _client(proxy.config)
    with pytest.raises(RpcRefused, match="not a sandbox the operator started"):
        await client.call(_event("made-up-1"), Done)
    with pytest.raises(RpcRefused, match="not a sandbox the operator started"):
        await client.call(CutOff(sandbox="made-up-2", rules=("x",)), CutOffDone)
    with pytest.raises(RpcRefused):
        await client.hold(Hold(sandbox="made-up-3", session_id="session-0001",
                               operation=EgressOperation(kind="egress", host="example.com", port=443)),
                          asyncio.Event())  # fmt: skip
    assert await store.run(lambda s: s.list_sandboxes()) == []  # no phantom rows
    assert await store.run(lambda s: s.security_events_after(0)) == []


async def test_proxy_events_are_marked_as_the_proxys(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    from shared_data.common import EventSource

    await seed_session(store, make_definition())
    await _client(proxy.config).call(_event(), Done)
    [(_seq, event)] = await store.run(lambda s: s.security_events_after(0))
    assert event.source is EventSource.PROXY


async def test_a_repeated_cut_off_adds_a_cutoff_while_frozen_and_nothing_once_cut_off(
    proxy: ProxyUnderTest, store: AsyncStore, launcher: FakeLauncher
) -> None:
    """While frozen, another match (or the proxy's retry) is never absorbed: its cause is added and a new cutoff
    makes a Resume confirmed for the earlier freeze fail (Fable review F1). Once cut off nothing runs: the latest
    cutoff comes back and nothing else happens."""
    await seed_session(store, make_definition())
    client = _client(proxy.config)
    first = await client.call(CutOff(sandbox="alpha", rules=("x",)), CutOffDone)
    for _ in range(50):
        if (LauncherAction.FREEZE, "alpha") in launcher.calls:
            break
        await asyncio.sleep(0.02)
    again = await client.call(CutOff(sandbox="alpha", rules=("x",)), CutOffDone)
    assert first.cutoff_id is not None and again.cutoff_id is not None and again.cutoff_id > first.cutoff_id
    await store.run(lambda s: s.revoke_sandbox_tokens("alpha", reason="stop", at=utc_now(), confirmed=True))
    latest = await store.run(lambda s: s.latest_cutoff("alpha"))
    calls = len(launcher.calls)
    cut = await client.call(CutOff(sandbox="alpha", rules=("x",)), CutOffDone)
    assert cut.cutoff_id == latest and len(launcher.calls) == calls


async def test_the_proxy_is_rate_limited_per_method(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    from src.security.rate_limit import SlidingWindowRateLimiter

    await seed_session(store, make_definition())
    assert proxy._rpc_server is not None  # noqa: SLF001
    handler = proxy._rpc_server._handler.__self__  # type: ignore[attr-defined]  # noqa: SLF001
    handler._rates[EmitEvent] = SlidingWindowRateLimiter(limit=3)  # noqa: SLF001
    client = _client(proxy.config)
    for _ in range(3):
        await client.call(_event(), Done)
    with pytest.raises(RpcRefused, match="rate limited"):
        await client.call(_event(), Done)
    # Per sandbox (review N5): alpha's flood leaves beta's events alone.
    await seed_session(store, make_definition("beta"), session_id="session-0002")
    await client.call(_event("beta"), Done)


def _envelope(exchange: RecordExchange) -> bytes:
    from shared_data.control_plane_rpc import encode_envelope

    return encode_envelope(exchange)


async def _live_run(proxy: ProxyUnderTest, store: AsyncStore, **definition_fields: Any) -> None:
    definition = make_definition(**definition_fields)
    await store.run(lambda s: s.record_sandbox_started("alpha", definition, definition_sha256="0" * 64,
                                                       state=SandboxState.RUNNING, at=utc_now(), run_id="r" * 32))
    create_run(proxy.config.runs_dir, "alpha", "r" * 32)
    await seed_session(store, definition, started=False)


def _exchange(*items: ParsedItem, blobs: tuple[BlobRef, ...] = (), harness: Harness = Harness.CLAUDE_CODE,
              request_at: Any = None) -> RecordExchange:  # fmt: skip
    request = ParsedRequest(model="m", items=items, tool_names="Bash", first_text_sha256="0" * 64)
    return RecordExchange(exchange_id=secrets.token_hex(16), sandbox="alpha", session_id="session-0001",
                          harness=harness,
                          request_at=request_at or utc_now(), request=request, blobs=blobs)  # fmt: skip


async def test_oversized_or_unbounded_exchanges_are_refused(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    from shared_data.control_plane_rpc import ENVELOPE_MAX_BYTES, ITEMS_MAX

    from src.rpc.framing import LENGTH

    await seed_session(store, make_definition())
    path = str(proxy.config.rpc_socket)
    item = {"kind": "text", "role": "user", "text": "x"}
    too_many = json.dumps({"method": "record_exchange", "exchange_id": "e" * 32, "sandbox": "alpha",
                           "session_id": "session-0001",
                           "harness": "claude-code", "request_at": "2026-12-02T10:00:00Z",
                           "request": {"model": "m", "items": [item] * (ITEMS_MAX + 1), "tool_names": [],
                                       "first_text_sha256": "0" * 64}}).encode()  # fmt: skip
    assert len(too_many) <= ENVELOPE_MAX_BYTES
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write(encode_frame(too_many))
    await writer.drain()
    assert b'"error":"invalid_request"' in await asyncio.wait_for(reader.read(), 15)
    writer.close()
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write(LENGTH.pack(ENVELOPE_MAX_BYTES + 1))  # announced over the cap: refused before reading it
    await writer.drain()
    assert b'"error":"invalid_request"' in await asyncio.wait_for(reader.read(), 15)
    writer.close()


async def test_blobs_must_be_exactly_what_the_envelope_says(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    import hashlib

    await _live_run(proxy, store)
    text = "y" * 1000
    good = BlobRef(sha256=hashlib.sha256(text.encode()).hexdigest(), size=len(text))
    exchange = _exchange(ParsedItem(kind="text", role="user", text=0), blobs=(good,))
    client = _client(proxy.config)
    with pytest.raises(RpcRefused, match="does not hash"):
        await client.record(_envelope(exchange), [b"z" * 1000], timeout=10)
    assert proxy._rpc_server is not None and proxy._rpc_server.invalid_frames == 1  # noqa: SLF001
    assert proxy.operator is not None
    handler = proxy._rpc_server._records  # noqa: SLF001
    assert handler.queued_bytes == 0  # type: ignore[union-attr]  # the reservation was released
    await client.record(_envelope(exchange), [text.encode()], timeout=10)
    await proxy.operator.recorder.flush()


async def test_repeated_invalid_frames_raise_one_alarm_and_bulk_is_refused_unread(proxy: ProxyUnderTest,
                                                                                store: AsyncStore) -> None:  # fmt: skip
    """Review N1: a healthy proxy never sends an invalid frame; many of them are a security event (once), and
    meanwhile bulk frames are refused before they are read (stops still go through)."""
    from src.rpc.server import INVALID_LIMIT

    await _live_run(proxy, store)
    path = str(proxy.config.rpc_socket)
    for _ in range(INVALID_LIMIT + 3):
        reader, writer = await asyncio.open_unix_connection(path)
        writer.write(encode_frame(b'{"method": "record_exchange", "nonsense": true}'))
        await writer.drain()
        await asyncio.wait_for(reader.read(), 5)
        writer.close()
    events = await store.run(lambda s: s.security_events_after(0))
    alarms = [e for _seq, e in events if e.kind is SecurityEventKind.PROXY_MISBEHAVED]
    assert len(alarms) == 1 and "malformed RPC traffic" in alarms[0].summary
    with pytest.raises(RpcRefused, match="too many invalid frames"):
        await _client(proxy.config).record(_envelope(_exchange(ParsedItem(kind="text", role="user", text="x" * 200),
                                                               ParsedItem(kind="text", role="user", text="y" * 200)))
                                           + b" " * 70_000, [], timeout=5)  # fmt: skip
    done = await _client(proxy.config).call(CutOff(sandbox="alpha", rules=("x",)), CutOffDone)
    assert done.cutoff_id is not None  # a stop is always served


async def test_the_recorder_queue_refuses_instead_of_waiting(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    """Review N1: a full queue (by real cost, overall) answers ``unavailable`` at once; nothing waits."""
    from src.rpc.service import RECORD_QUEUE_BYTES

    await _live_run(proxy, store)
    assert proxy._rpc_server is not None  # noqa: SLF001
    handler = proxy._rpc_server._records  # noqa: SLF001
    handler.queued_bytes = RECORD_QUEUE_BYTES  # type: ignore[union-attr]
    exchange = _envelope(_exchange())
    started = asyncio.get_running_loop().time()
    with pytest.raises(RpcRefused, match="unavailable: the recorder is busy"):
        await _client(proxy.config).record(exchange, [], timeout=5)
    assert asyncio.get_running_loop().time() - started < 2.0
    handler.queued_bytes = 0  # type: ignore[union-attr]
    await _client(proxy.config).record(exchange, [], timeout=5)  # room again: queued
    assert proxy.operator is not None
    await proxy.operator.recorder.flush()
    for _ in range(50):
        if handler.queued_bytes == 0:  # type: ignore[union-attr]
            break
        await asyncio.sleep(0.02)
    assert handler.queued_bytes == 0  # type: ignore[union-attr]  # released once written


async def test_a_second_exchange_is_refused_while_one_is_in_progress(proxy: ProxyUnderTest,
                                                                    store: AsyncStore) -> None:  # fmt: skip
    await _live_run(proxy, store)
    assert proxy._rpc_server is not None  # noqa: SLF001
    slot = proxy._rpc_server._record_slot  # noqa: SLF001
    await slot.acquire()  # an exchange in progress
    try:
        with pytest.raises(RpcRefused, match="another exchange is in progress"):
            await _client(proxy.config).record(_envelope(_exchange()), [], timeout=5)
    finally:
        slot.release()


def _big_exchange(count: int) -> Any:
    from src.sandbox_facing.recording import Exchange

    messages = [{"role": "user" if n % 2 == 0 else "assistant", "content": f"message number {n} " + "w" * 300}
                for n in range(count)]  # fmt: skip
    body = json.dumps({"model": "claude-test", "tools": [{"name": "Bash"}], "messages": messages}).encode()
    return Exchange(sandbox="alpha", session_id="session-0001", harness=Harness.CLAUDE_CODE, provider="anthropic",
                    request_body=body, request_at=utc_now())  # fmt: skip


async def _messages_recorded(proxy: ProxyUnderTest) -> int:
    from src.runs.rundb import RunDb, run_dir

    assert proxy.operator is not None
    await proxy.operator.recorder.flush()
    for _ in range(50):
        handler = proxy._rpc_server._records  # type: ignore[union-attr]  # noqa: SLF001
        if handler.queued_bytes == 0:  # type: ignore[union-attr]
            break
        await asyncio.sleep(0.02)
    db = RunDb.open(run_dir(proxy.config.runs_dir, "alpha", "r" * 32))
    try:
        return len(db.all("SELECT 1 FROM entries WHERE kind = 'message'"))
    finally:
        db.close()


async def test_an_exchange_of_5000_items_crosses_the_rpc_in_parts_and_is_recorded_whole(
    proxy: ProxyUnderTest, store: AsyncStore
) -> None:
    from src.sandbox_facing.recording import encode_exchange

    await _live_run(proxy, store)
    encoded = encode_exchange(_big_exchange(5000), lambda text: text)
    assert encoded is not None
    frames = encoded[1]
    assert len(frames) == 3
    client = _client(proxy.config)
    for envelope, blobs in frames:
        await client.record(envelope, blobs, timeout=30)
    assert await _messages_recorded(proxy) == 5000


async def test_parts_out_of_order_or_left_incomplete_are_never_recorded(proxy: ProxyUnderTest,
                                                                        store: AsyncStore) -> None:  # fmt: skip
    from src.rpc.service import SEQUENCE_TIMEOUT
    from src.sandbox_facing.recording import encode_exchange

    await _live_run(proxy, store)
    client = _client(proxy.config)
    encoded = encode_exchange(_big_exchange(5000), lambda text: text)
    assert encoded is not None
    frames = encoded[1]
    assert len(frames) == 3
    with pytest.raises(RpcRefused, match="out of order"):
        await client.record(*frames[1], timeout=30)  # a continuation with no beginning
    await client.record(*frames[0], timeout=30)
    with pytest.raises(RpcRefused, match="out of order"):
        await client.record(*frames[2], timeout=30)  # part 1 skipped: the whole exchange is dropped
    with pytest.raises(RpcRefused, match="out of order"):
        await client.record(*frames[1], timeout=30)
    other = encode_exchange(_big_exchange(5000), lambda text: text)
    assert other is not None
    await client.record(*other[1][0], timeout=30)
    with pytest.raises(RpcRefused, match="out of order"):
        await client.record(*frames[1], timeout=30)  # another exchange's part
    handler = proxy._rpc_server._records  # type: ignore[union-attr]  # noqa: SLF001
    fresh_encoded = encode_exchange(_big_exchange(5000), lambda text: text)
    assert fresh_encoded is not None
    fresh = fresh_encoded[1]
    await client.record(*fresh[0], timeout=30)
    later = handler._clock() + SEQUENCE_TIMEOUT + 1  # type: ignore[union-attr]  # noqa: SLF001
    handler._clock = lambda: later  # type: ignore[union-attr]  # noqa: SLF001
    with pytest.raises(RpcRefused, match="out of order"):
        await client.record(*fresh[1], timeout=30)  # its next part came too late: the exchange had expired
    assert await _messages_recorded(proxy) == 0  # nothing of an incomplete exchange
    assert handler.dropped_sequences == 3  # type: ignore[union-attr]
    assert handler.queued_bytes == 0  # type: ignore[union-attr]  # every held part was released


def _gaps(events: list[Any]) -> list[Any]:
    return [e for _seq, e in events if e.kind is SecurityEventKind.RECORDING_GAP]


async def test_many_references_to_one_blob_are_charged_per_reference_and_decoded_once(
    proxy: ProxyUnderTest, store: AsyncStore
) -> None:
    """Review B1: 2,000 items naming one 16 KiB blob are charged 2,000 x 16 KiB (refused for one sandbox's share
    here), and when recorded, every item shares one decoded string."""
    import hashlib

    from src.rpc.service import DECODE_FACTOR, RECORD_SHARE_BYTES, record_cost
    from src.runs.traffic import resolve

    await _live_run(proxy, store)
    text = "\U0001f600" + "a" * (16 * 1024)
    raw = text.encode()
    ref = BlobRef(sha256=hashlib.sha256(raw).hexdigest(), size=len(raw))
    items = tuple(ParsedItem(kind="text", role="user", text=0) for _ in range(2000))
    exchange = _exchange(*items, blobs=(ref,))
    assert exchange.content_bytes() == 2000 * len(raw)
    assert record_cost(2000, 0, exchange.content_bytes()) >= DECODE_FACTOR * 2000 * len(raw) > RECORD_SHARE_BYTES
    with pytest.raises(RpcRefused, match="too large to record"):
        await _client(proxy.config).record(_envelope(exchange), [raw], timeout=10)
    gaps = _gaps(await store.run(lambda s: s.security_events_after(0)))
    assert len(gaps) == 1 and "too large to record" in gaps[0].summary
    handler = proxy._rpc_server._records  # type: ignore[union-attr]  # noqa: SLF001
    assert handler.queued_bytes == 0  # type: ignore[union-attr]
    request, _response = resolve(exchange, [raw], lambda value: value)
    assert len({id(item.text) for item in request.items}) == 1  # one string for every reference


async def test_one_sandboxs_huge_request_neither_pins_the_budget_nor_hides(proxy: ProxyUnderTest,
                                                                          store: AsyncStore) -> None:  # fmt: skip
    """Review B2: 40,000 one-character text blocks (a 1.24 MiB body, through the honest proxy) are charged whole at
    part 0 and refused there; nothing stays reserved, other sandboxes are not refused, and the gap is reported."""
    from src.sandbox_facing.recording import Exchange

    await _live_run(proxy, store)
    blocks = [{"type": "text", "text": "x"} for _ in range(40_000)]
    body = json.dumps({"model": "claude-test", "tools": [{"name": "Bash"}],
                       "messages": [{"role": "user", "content": blocks}]}).encode()  # fmt: skip
    exchange = Exchange(sandbox="alpha", session_id="session-0001", harness=Harness.CLAUDE_CODE, provider="anthropic",
                        request_body=body, request_at=utc_now())  # fmt: skip
    assert proxy.ctx is not None
    proxy.ctx.recorder.submit(exchange, lambda text: text)
    await proxy.ctx.recorder.flush()
    handler = proxy._rpc_server._records  # type: ignore[union-attr]  # noqa: SLF001
    assert not handler._sequences  # type: ignore[union-attr]  # noqa: SLF001
    assert _gaps(await store.run(lambda s: s.security_events_after(0))) == []
    assert await _messages_recorded(proxy) == 40_000  # within one sandbox's share: recorded whole
    assert handler.queued_bytes == 0  # type: ignore[union-attr]
    # Twice as large: more than one sandbox may hold, so refused at part 0 (nothing reserved) and reported once.
    body = json.dumps({"model": "claude-test", "tools": [{"name": "Bash"}],
                       "messages": [{"role": "user", "content": blocks * 2}]}).encode()  # fmt: skip
    proxy.ctx.recorder.submit(dataclasses.replace(exchange, request_body=body), lambda text: text)
    await proxy.ctx.recorder.flush()
    gaps = _gaps(await store.run(lambda s: s.security_events_after(0)))
    assert len(gaps) == 1 and gaps[0].sandbox == "alpha" and "too large to record" in gaps[0].summary
    assert handler.queued_bytes == 0 and not handler._sequences  # type: ignore[union-attr]  # noqa: SLF001
    assert await _messages_recorded(proxy) == 40_000


async def test_one_sandbox_cannot_take_the_others_share(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    from src.rpc.service import RECORD_SHARE_BYTES

    await _live_run(proxy, store)
    handler = proxy._rpc_server._records  # type: ignore[union-attr]  # noqa: SLF001
    handler._sandbox_bytes["alpha"] = RECORD_SHARE_BYTES  # type: ignore[union-attr]  # noqa: SLF001
    with pytest.raises(RpcRefused, match="busy"):
        await _client(proxy.config).record(_envelope(_exchange()), [], timeout=5)
    handler._sandbox_bytes["alpha"] = 0  # type: ignore[union-attr]  # noqa: SLF001
    await _client(proxy.config).record(_envelope(_exchange()), [], timeout=5)


async def test_a_sandbox_cannot_hide_an_exchange_through_the_proxys_contract(proxy: ProxyUnderTest,
                                                                            store: AsyncStore) -> None:  # fmt: skip
    """Review M1: a final message of over 2,000 blocks, a very long edit path, 1,024 long tool names and lone
    surrogates are all recorded (sanitised, never left out)."""
    from src.sandbox_facing.recording import Exchange

    await _live_run(proxy, store)
    blocks = [{"type": "text", "text": f"block {n}"} for n in range(2500)]
    edit = {"type": "tool_use", "id": "toolu_e", "name": "Edit",
            "input": {"file_path": "/workspace/" + "d/" * 700 + "f.py", "old_string": "a", "new_string": "b"}}
    tools = [{"name": f"tool_{n:04d}_" + "t" * 240} for n in range(1024)]
    messages = [{"role": "user", "content": "lone \ud800 surrogate " + "s" * 300},
                {"role": "assistant", "content": [edit]},
                {"role": "user", "content": blocks}]  # fmt: skip
    body = json.dumps({"model": "claude-test", "tools": tools, "messages": messages}).encode()
    exchange = Exchange(sandbox="alpha", session_id="session-0001", harness=Harness.CLAUDE_CODE, provider="anthropic",
                        request_body=body, request_at=utc_now())  # fmt: skip
    assert proxy.ctx is not None
    proxy.ctx.recorder.submit(exchange, lambda text: text)
    await proxy.ctx.recorder.flush()
    assert _gaps(await store.run(lambda s: s.security_events_after(0))) == []
    assert await _messages_recorded(proxy) == 1 + 2500  # the first message, and every block of the last


async def test_a_failure_to_queue_an_admitted_exchange_releases_everything(proxy: ProxyUnderTest,
                                                                          store: AsyncStore) -> None:  # fmt: skip
    """Review M2: when queueing fails after the blobs were read, its bytes and job slot are released."""
    await _live_run(proxy, store)
    assert proxy.operator is not None
    real = proxy.operator.redactor

    async def broken(_sandbox: str) -> Any:
        raise RuntimeError("redactor unavailable")

    proxy.operator.redactor = broken  # type: ignore[method-assign]
    for _ in range(40):  # more than the 32 job slots a sandbox has
        with pytest.raises(RpcRefused, match="could not be queued"):
            await _client(proxy.config).record(_envelope(_exchange()), [], timeout=5)
    handler = proxy._rpc_server._records  # type: ignore[union-attr]  # noqa: SLF001
    assert handler.queued_bytes == 0 and handler._queued_jobs.get("alpha", 0) == 0  # type: ignore[union-attr]  # noqa: SLF001
    proxy.operator.redactor = real  # type: ignore[method-assign]
    await _client(proxy.config).record(_envelope(_exchange()), [], timeout=5)


async def test_a_blob_that_stalls_counts_as_invalid(proxy: ProxyUnderTest, store: AsyncStore,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    """Review L-c."""
    import hashlib

    from src.rpc import server as server_mod
    from src.rpc.framing import LENGTH, read_frame

    monkeypatch.setattr(server_mod, "BLOBS_TIMEOUT", 0.3)
    await _live_run(proxy, store)
    raw = b"q" * 1000
    exchange = _exchange(ParsedItem(kind="text", role="user", text=0),
                         blobs=(BlobRef(sha256=hashlib.sha256(raw).hexdigest(), size=len(raw)),))  # fmt: skip
    reader, writer = await asyncio.open_unix_connection(str(proxy.config.rpc_socket))
    writer.write(encode_frame(_envelope(exchange)))
    await writer.drain()
    assert b"proceed" in await read_frame(reader, 4096)
    writer.write(LENGTH.pack(len(raw)) + raw[:10])  # then nothing
    await writer.drain()
    assert b"invalid_request" in await asyncio.wait_for(read_frame(reader, 4096), 5)
    writer.close()
    assert proxy._rpc_server is not None and proxy._rpc_server.invalid_frames == 1  # noqa: SLF001
    handler = proxy._rpc_server._records  # noqa: SLF001
    assert handler.queued_bytes == 0  # type: ignore[union-attr]


async def test_the_proxys_recording_queues_are_per_sandbox_and_bounded() -> None:
    """Review B2, L-d: a sandbox whose exchanges are slow delays only itself; a full queue leaves exchanges out
    and reports them once as a gap."""
    from shared_data.control_plane_rpc import RecordGap

    from src.sandbox_facing import operator_link
    from src.sandbox_facing.recording import Exchange

    sent: list[str] = []
    gaps: list[RecordGap] = []
    gate = asyncio.Event()

    class Rpc:
        async def record(self, envelope: bytes, blobs: list[bytes], *, timeout: float) -> bool:
            sandbox = json.loads(envelope)["sandbox"]
            if sandbox == "alpha":
                await gate.wait()  # alpha's recorder is slow
            sent.append(sandbox)
            return True

        async def call(self, request: Any, reply: Any, **_kwargs: Any) -> Any:
            gaps.append(request)
            return Done()

    def exchange(sandbox: str, size: int) -> Exchange:
        body = json.dumps({"model": "m", "tools": [{"name": "Bash"}],
                           "messages": [{"role": "user", "content": "x" * size}]}).encode()  # fmt: skip
        return Exchange(sandbox=sandbox, session_id="session-0001", harness=Harness.CLAUDE_CODE,
                        provider="anthropic", request_body=body, request_at=utc_now())  # fmt: skip

    recorder = operator_link.ProxyRecorder(Rpc())  # type: ignore[arg-type]
    recorder.start()
    big = operator_link.QUEUE_BYTES_PER_SANDBOX // 4
    for _ in range(8):  # twice what alpha's queue holds
        recorder.submit(exchange("alpha", big), lambda text: text)
    recorder.submit(exchange("beta", 100), lambda text: text)
    for _ in range(100):
        if "beta" in sent:
            break
        await asyncio.sleep(0.02)
    assert sent == ["beta"]  # not behind alpha
    assert recorder.queued_bytes <= operator_link.QUEUE_BYTES_PER_SANDBOX + 1000
    gate.set()
    await recorder.flush()
    assert len(gaps) == 1 and gaps[0].sandbox == "alpha" and "queue for this sandbox was full" in gaps[0].reason
    assert sent.count("alpha") < 8
    await recorder.aclose()


async def test_recorded_exchanges_are_checked_clamped_and_redacted_again(tmp_path: Path, store: AsyncStore,
                                                                         launcher: FakeLauncher) -> None:  # fmt: skip
    import hashlib
    from datetime import timedelta

    from src.runs.rundb import RunDb, run_dir

    secret = "do-not-record-0123456789"
    config = make_config(tmp_path)
    srv = ProxyUnderTest(config, credentials={}, store=store, launcher=LauncherClient(launcher.socket_path))
    await srv.start()
    try:
        await _live_run(srv, store, secret_rules=[{"name": "canary", "action": "warn", "contains": secret}])
        client = _client(config)
        far_future = utc_now() + timedelta(days=365)
        long_text = f"leak in a blob {secret} " + "z" * 500
        ref = BlobRef(sha256=hashlib.sha256(long_text.encode()).hexdigest(), size=len(long_text.encode()))
        exchange = _exchange(ParsedItem(kind="text", role="user", text=f"leak {secret}"),
                             ParsedItem(kind="text", role="assistant", text=0),
                             blobs=(ref,), harness=Harness.CODEX, request_at=far_future)  # fmt: skip
        with pytest.raises(RpcRefused, match="harness"):
            await client.record(_envelope(exchange), [long_text.encode()], timeout=10)  # the session is Claude Code's
        exchange = exchange.model_copy(update={"harness": Harness.CLAUDE_CODE})
        await client.record(_envelope(exchange), [long_text.encode()], timeout=10)
        assert srv.operator is not None
        await srv.operator.recorder.flush()
        db = RunDb.open(run_dir(config.runs_dir, "alpha", "r" * 32))
        try:
            rows = db.all("SELECT at, payload_json FROM entries WHERE kind = 'message'")
        finally:
            db.close()
        assert len(rows) == 2 and all(secret not in r["payload_json"] for r in rows)  # inline and blob alike
        assert all("[REDACTED]" in r["payload_json"] for r in rows)
        assert rows[0]["at"] < far_future.isoformat()  # clamped to now
        await store.run(lambda s: s.end_session("session-0001", at=utc_now(), reason="test"))
        with pytest.raises(RpcRefused, match="live session"):
            await client.record(_envelope(exchange), [long_text.encode()], timeout=10)
    finally:
        await srv.stop()


async def test_a_security_stop_freezes_first_even_while_the_store_is_busy(tmp_path: Path, store: AsyncStore,
                                                                          launcher: FakeLauncher) -> None:  # fmt: skip
    """Review H2: the freeze never waits for the cutoff's store write (nor for anything queued before it)."""
    import time

    from shared_data.operator_api import StopReason

    from src.connections import ConnectionRegistry
    from src.events import SecurityEventPipeline
    from src.security_stop import SecurityStopper

    await seed_session(store, make_definition())
    order: list[str] = []

    async def on_action(action: LauncherAction, _sandbox: str) -> None:
        order.append(action.value)

    launcher.on_action = on_action
    stopper = SecurityStopper(store=store, launcher=LauncherClient(launcher.socket_path),
                              events=SecurityEventPipeline(store, tmp_path / "e.jsonl"),
                              registry=ConnectionRegistry(), ack_timeout=0.2)  # fmt: skip
    real = store._store.suspend_sandbox  # noqa: SLF001

    def slow_cutoff(*args: Any, **kwargs: Any) -> Any:
        time.sleep(0.5)  # a store busy behind other writes
        order.append("cutoff")
        return real(*args, **kwargs)

    store._store.suspend_sandbox = slow_cutoff  # type: ignore[method-assign]  # noqa: SLF001
    result = await stopper.security_stop("alpha", reason=StopReason.OPERATOR, trigger=FreezeTrigger.OPERATOR)
    assert order[:2] == ["freeze", "cutoff"]
    assert result.process_stop is not None and result.process_stop.confirmed


async def test_busy_sandboxes_take_turns_with_a_fair_share(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    """Fifth review, item 7: with four live sandboxes, one already holding may hold a quarter; an exchange waits a
    moment for the one in progress instead of being refused at once."""
    from src.rpc.service import RECORD_QUEUE_BYTES

    await _live_run(proxy, store)
    handler = proxy._rpc_server._records  # type: ignore[union-attr]  # noqa: SLF001
    handler._live_count = (handler._clock(), 4)  # type: ignore[union-attr]  # noqa: SLF001
    items = tuple(ParsedItem(kind="text", role="user", text=f"m {n}") for n in range(1000))
    exchange = _envelope(_exchange(*items))
    handler._sandbox_bytes["alpha"] = RECORD_QUEUE_BYTES // 4 - 1024  # type: ignore[union-attr]  # noqa: SLF001
    with pytest.raises(RpcRefused, match="busy"):
        await _client(proxy.config).record(exchange, [], timeout=5)
    handler._sandbox_bytes["alpha"] = 0  # type: ignore[union-attr]  # noqa: SLF001
    slot = proxy._rpc_server._record_slot  # type: ignore[union-attr]  # noqa: SLF001
    await slot.acquire()
    waiting = asyncio.create_task(_client(proxy.config).record(exchange, [], timeout=5))
    await asyncio.sleep(0.3)
    slot.release()
    assert await waiting is True  # waited for its turn


async def test_a_restart_of_the_proxy_and_an_ended_run_are_gaps(tmp_path: Path, store: AsyncStore,
                                                               launcher: FakeLauncher) -> None:  # fmt: skip
    """Fifth review, item 4: what the previous proxy process had not delivered, and what comes after a run ended,
    are said in the sandbox's feed."""
    definition = make_definition()
    await store.run(lambda s: s.record_sandbox_started("alpha", definition, definition_sha256="0" * 64,
                                                       state=SandboxState.RUNNING, at=utc_now(), run_id="r" * 32))
    frozen = make_definition("beta")  # a frozen sandbox's run is live too (final review, note 3)
    await store.run(lambda s: s.record_sandbox_started("beta", frozen, definition_sha256="1" * 64,
                                                       state=SandboxState.FROZEN, at=utc_now(), run_id="b" * 32))
    config = make_config(tmp_path)
    create_run(config.runs_dir, "alpha", "r" * 32)
    await seed_session(store, definition, started=False)
    srv = ProxyUnderTest(config, credentials={}, store=store, launcher=LauncherClient(launcher.socket_path))
    await srv.start()
    try:
        for _ in range(100):
            gaps = _gaps(await store.run(lambda s: s.security_events_after(0)))
            if len(gaps) >= 2:
                break
            await asyncio.sleep(0.02)
        assert sorted(g.sandbox for g in gaps) == ["alpha", "beta"]
        assert all("proxy (re)started" in g.summary for g in gaps)
    finally:
        await srv.stop()


async def test_the_restart_gap_waits_for_an_unreadable_access_snapshot(monkeypatch: pytest.MonkeyPatch) -> None:
    """Final review, note 3: an access snapshot that cannot be read yet delays the restart gap, never skips it."""
    from src.sandbox_facing import server as facing
    from src.store import AccessUnavailable

    monkeypatch.setattr(facing, "RESTART_RETRY_SECONDS", (0.0,))
    attempts: list[int] = []

    class Access:
        async def run(self, _fn: Any) -> list[str]:
            attempts.append(1)
            if len(attempts) < 3:
                raise AccessUnavailable("not published yet")
            return ["alpha"]

    class Recorder:
        def __init__(self) -> None:
            self.gaps: list[tuple[str, str]] = []

        async def report_gap(self, sandbox: str, _session: Any, _exchange: Any, _at: Any, reason: str) -> None:
            self.gaps.append((sandbox, reason))

    recorder = Recorder()
    await asyncio.wait_for(facing._report_restart(Access(), recorder), 5)  # type: ignore[arg-type]  # noqa: SLF001
    assert len(attempts) == 3 and [g[0] for g in recorder.gaps] == ["alpha"]


async def test_an_exchange_after_the_run_ended_is_a_gap(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    await seed_session(store, make_definition())  # a live session, no live run
    assert await _client(proxy.config).record(_envelope(_exchange()), [], timeout=5) is False
    gaps = _gaps(await store.run(lambda s: s.security_events_after(0)))
    assert len(gaps) == 1 and "no live run" in gaps[0].summary


async def _timeline_gaps(proxy: ProxyUnderTest) -> list[str]:
    from src.runs.rundb import RunDb, run_dir

    assert proxy.operator is not None
    await proxy.operator.recorder.flush()
    db = RunDb.open(run_dir(proxy.config.runs_dir, "alpha", "r" * 32))
    try:
        rows = db.all("SELECT json_extract(payload_json, '$.event.summary') AS s FROM entries "
                      "WHERE kind = 'security_event' AND json_extract(payload_json, '$.event.kind') = 'recording_gap'")
        return [row["s"] for row in rows]
    finally:
        db.close()


async def test_an_exchange_after_the_run_ended_lands_in_that_run_until_it_is_sealed(
    proxy: ProxyUnderTest, store: AsyncStore
) -> None:
    """Final review, note 2: the run that just ended, not yet sealed, still says what it missed."""
    from src.runs.rundb import RunDb, run_dir

    await _live_run(proxy, store)
    await store.run(lambda s: s.end_run("alpha", reason="stopped", at=utc_now()))
    client = _client(proxy.config)
    item = ParsedItem(kind="text", role="user", text="late")
    assert await client.record(_envelope(_exchange(item)), [], timeout=5) is False
    assert [g for g in await _timeline_gaps(proxy) if "no live run" in g]  # in the ended run's timeline
    db = RunDb.open(run_dir(proxy.config.runs_dir, "alpha", "r" * 32))
    try:
        digest = db.seal(at="2026-01-01T00:00:00.000000Z")
    finally:
        db.close()
    await store.run(lambda s: s.record_run_seal("r" * 32, digest))
    assert await client.record(_envelope(_exchange(item)), [], timeout=5) is False
    gaps = _gaps(await store.run(lambda s: s.security_events_after(0)))
    assert len(gaps) == 2  # both in the feed; the sealed run is never written again
    assert len(await _timeline_gaps(proxy)) == 1


async def test_an_exchange_that_reaches_a_sealed_run_is_a_gap(proxy: ProxyUnderTest, store: AsyncStore) -> None:
    """Final review, note 2: a write that outlasted the seal is reported, never only logged."""
    from src.runs.rundb import RunDb, run_dir

    await _live_run(proxy, store)
    db = RunDb.open(run_dir(proxy.config.runs_dir, "alpha", "r" * 32))
    try:
        db.seal(at="2026-01-01T00:00:00.000000Z")  # sealed while the store still names it live: a late write
    finally:
        db.close()
    await _client(proxy.config).record(_envelope(_exchange(ParsedItem(kind="text", role="user", text="x"))), [],
                                       timeout=5)  # fmt: skip
    assert proxy.operator is not None
    await proxy.operator.recorder.flush()
    for _ in range(100):
        gaps = _gaps(await store.run(lambda s: s.security_events_after(0)))
        if gaps:
            break
        await asyncio.sleep(0.02)
    assert len(gaps) == 1 and "sealed before it could be written" in gaps[0].summary
    assert proxy.operator.recorder.late >= 1
