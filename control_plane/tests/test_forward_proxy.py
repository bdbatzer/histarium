from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from conftest import ProxyUnderTest, make_config, make_definition, seed_session
from fakes import FakeLauncher
from shared_data.operator_api import (
    ApprovalDecision,
    ApprovalState,
    ApprovalVerdict,
    FreezeTrigger,
    SecurityEventKind,
    StopReason,
)
from tls_hello import CHANGE_CIPHER_SPEC, built_client_hello, real_client_hello, server_hello, sni

from src.approvals import record_decision, set_hold_enabled
from src.clients.launcher import LauncherClient
from src.config import ApprovalSettings
from src.events import SecurityEventPipeline
from src.sandbox_facing.forward_proxy import parse_connect_head
from src.sandbox_facing.server import SandboxFacingServer
from src.store import AsyncStore

PUBLIC_IP = "93.184.216.34"
RECEIVED: list[bytes] = []  # what the echo server (the destination) got, per test
SERVER = {"first": b"", "retry": False}  # what the destination answers to the first ClientHello


class Network:
    """A fake DNS and a connector that maps the public test address to a local echo server."""

    def __init__(self, echo_port: int) -> None:
        self.answers: dict[str, list[list[str]]] = {"pypi.org": [[PUBLIC_IP]]}
        self.resolutions: list[str] = []
        self.connected: list[tuple[str, int]] = []
        self.echo_port = echo_port

    async def resolve(self, host: str, port: int) -> list[str]:
        self.resolutions.append(host)
        sequence = self.answers.get(host, [[]])
        return sequence.pop(0) if len(sequence) > 1 else sequence[0]

    async def connect(self, ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        self.connected.append((ip, port))
        if ip != PUBLIC_IP:
            raise OSError("unreachable in tests")
        return await asyncio.open_connection("127.0.0.1", self.echo_port)


@pytest.fixture
async def echo() -> AsyncIterator[int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # A TLS-shaped destination: a ServerHello (or what SERVER says) to the first hello, then an echo.
        header = await reader.readexactly(5)
        RECEIVED.append(header + await reader.readexactly(int.from_bytes(header[3:5], "big")))
        if SERVER["retry"]:
            writer.write(server_hello(retry=True))
            await writer.drain()
            if second := await reader.read(65536):
                RECEIVED.append(second)
        writer.write(SERVER["first"] or server_hello(retry=False))
        await writer.drain()
        while data := await reader.read(65536):
            RECEIVED.append(data)
            writer.write(b"echo:" + data)
            await writer.drain()
        writer.close()

    RECEIVED.clear()
    SERVER.update(first=b"", retry=False)
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    yield server.sockets[0].getsockname()[1]
    server.close()


@pytest.fixture
async def net(echo: int) -> Network:
    return Network(echo)


@pytest.fixture
async def proxy(
    tmp_path: Path, store: AsyncStore, launcher: FakeLauncher, net: Network
) -> AsyncIterator[SandboxFacingServer]:
    config = make_config(tmp_path, approvals=ApprovalSettings(egress_ttl_seconds=2.0, poll_interval_seconds=0.05))
    srv = ProxyUnderTest(
        config,
        credentials={},
        resolver=net.resolve,
        connector=net.connect,
        launcher=LauncherClient(launcher.socket_path),
    )
    await srv.start()
    yield srv
    await srv.stop()


async def _connect(proxy: SandboxFacingServer, target: str, token: str | None, *, scheme: str = "basic"):
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
    head = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
    if token is not None:
        if scheme == "basic":
            head += "Proxy-Authorization: Basic " + base64.b64encode(f"histarium:{token}".encode()).decode() + "\r\n"
        else:
            head += f"Proxy-Authorization: Bearer {token}\r\n"
    writer.write((head + "\r\n").encode())
    await writer.drain()
    return reader, writer


async def _status(reader: asyncio.StreamReader) -> int:
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5.0)
    return int(head.split(b" ")[1])


async def _kinds(store: AsyncStore) -> list[SecurityEventKind]:
    return [event.kind for _, event in await store.run(lambda s: s.security_events_after(0))]


@pytest.mark.parametrize("scheme", ["basic", "bearer"])
async def test_allowed_domain_tunnels_to_the_checked_address(proxy, store, net, scheme):
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "pypi.org:443", token, scheme=scheme)
    assert await _status(reader) == 200
    hello = real_client_hello("pypi.org")
    writer.write(hello)
    await writer.drain()
    answer = server_hello(retry=False)
    assert await asyncio.wait_for(reader.readexactly(len(answer)), 5.0) == answer
    assert RECEIVED == [hello]
    writer.write(b"hello")
    await writer.drain()
    assert await asyncio.wait_for(reader.read(100), 5.0) == b"echo:hello"
    assert net.connected == [(PUBLIC_IP, 443)]
    writer.close()


@pytest.mark.parametrize(
    ("first", "reason"),
    [
        (real_client_hello("evil.example"), "names 'evil.example', not the approved host"),
        (real_client_hello(None), "no SNI"),
        (built_client_hello([sni("pypi.org"), (0xFE0D, b"\x00" * 8)]), "Encrypted Client Hello"),
        (b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n", "did not start with a TLS handshake"),
        (built_client_hello([sni("pypi.org")], record_length_delta=-3), "fragmented"),
        (real_client_hello("pypi.org")[:40], "closed in the middle"),
        (real_client_hello("pypi.org")[:5], "closed in the middle"),  # a whole record header, then EOF
    ],
)
async def test_a_tunnel_whose_tls_does_not_name_the_approved_host_is_closed(proxy, store, net, first, reason):
    # On a shared CDN address the client could ask for another site in TLS than in its CONNECT.
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "pypi.org:443", token)
    assert await _status(reader) == 200
    writer.write(first)
    await writer.drain()
    if reason == "closed in the middle":
        writer.write_eof()
    assert await asyncio.wait_for(reader.read(100), 5.0) == b""  # closed, nothing relayed
    assert RECEIVED == []
    events = [event for _, event in await store.run(lambda s: s.security_events_after(0))]
    assert [e.kind for e in events] == [SecurityEventKind.EGRESS_DENIED]
    assert reason in events[0].summary and "pypi.org:443" in events[0].summary
    writer.close()


@pytest.mark.parametrize(
    "target,reason_kind",
    [
        ("example.com:443", "not in extra_domains"),
        ("pypi.org:80", "port"),
        ("93.184.216.34:443", "ip literal"),
        ("[2606:2800::1]:443", "ipv6 literal"),
        ("0x5db8d822:443", "hex ip"),
        ("localhost:443", "local name"),
    ],
)
async def test_denied_destinations(proxy, store, net, target, reason_kind):
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, target, token)
    assert await _status(reader) == 403
    assert net.connected == []
    if reason_kind != "ipv6 literal":
        assert SecurityEventKind.EGRESS_DENIED in await _kinds(store)
    writer.close()


@pytest.mark.parametrize(
    "answers",
    [["127.0.0.1"], ["10.1.2.3"], ["169.254.169.254"], ["100.100.100.100"], ["fd7a:115c:a1e0::1"],
     ["::ffff:192.168.1.1"], [PUBLIC_IP, "192.168.0.1"]],
)  # fmt: skip
async def test_private_resolution_is_refused(proxy, store, net, answers):
    net.answers["pypi.org"] = [answers]
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "pypi.org:443", token)
    assert await _status(reader) == 403
    assert net.connected == []
    writer.close()


async def test_dns_is_resolved_once_and_the_checked_address_is_used(proxy, store, net):
    # A rebinding resolver: public first, loopback afterwards. Only one resolution may happen.
    net.answers["pypi.org"] = [[PUBLIC_IP], ["127.0.0.1"]]
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "pypi.org:443", token)
    assert await _status(reader) == 200
    assert net.resolutions == ["pypi.org"]
    assert net.connected == [(PUBLIC_IP, 443)]
    writer.close()


@pytest.mark.parametrize("token", [None, "gst_" + "B" * 43])
async def test_missing_or_bad_token_gets_407(proxy, store, net, token):
    await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "pypi.org:443", token)
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5.0)
    assert head.startswith(b"HTTP/1.1 407") and b"Proxy-Authenticate: Basic" in head
    writer.close()


async def test_a_frozen_sandboxs_token_gets_a_retryable_503_and_a_revoked_one_its_407(proxy, store, net):
    from src.clock import utc_now

    token = await seed_session(store, make_definition())
    await store.run(lambda s: s.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="test", at=utc_now()))
    reader, writer = await _connect(proxy, "pypi.org:443", token)
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5.0)
    assert head.startswith(b"HTTP/1.1 503") and b"Retry-After: 2" in head and b"Proxy-Authenticate" not in head
    writer.close()
    await store.run(lambda s: s.revoke_sandbox_tokens("alpha", reason="sandbox stopped", at=utc_now(), confirmed=True))
    reader, writer = await _connect(proxy, "pypi.org:443", token)
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5.0)
    assert head.startswith(b"HTTP/1.1 407") and b"Retry-After" not in head
    writer.close()


async def test_tunnels_close_on_security_stop(proxy, store, net, launcher, tmp_path):
    from src.connections import ConnectionRegistry
    from src.security_stop import SecurityStopper

    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "pypi.org:443", token)
    assert await _status(reader) == 200
    # The operator process (another store connection, another registry) runs the stop.
    events = SecurityEventPipeline(store, tmp_path / "ops-events.jsonl")
    stopper = SecurityStopper(
        store=store, launcher=LauncherClient(launcher.socket_path), events=events,
        registry=ConnectionRegistry(),
    )  # fmt: skip
    result = await stopper.security_stop("alpha", reason=StopReason.OPERATOR, trigger=FreezeTrigger.OPERATOR)
    assert result.access_cutoff.completed
    assert result.access_cutoff.streams_closed == 1
    assert result.process_stop is not None and result.process_stop.confirmed
    data = await asyncio.wait_for(reader.read(100), 2.0)
    assert data == b""  # tunnel aborted
    writer.close()


# ---------------------------------------------------------------------------
# Approval holds
# ---------------------------------------------------------------------------


async def _pending(store: AsyncStore) -> list:
    for _ in range(100):
        pending = await store.run(lambda s: s.list_approvals())
        if pending:
            return pending
        await asyncio.sleep(0.02)
    raise AssertionError("no approval request appeared")


async def test_hold_then_approve_allows_one_connection(proxy, store, net, tmp_path):
    net.answers["example.com"] = [[PUBLIC_IP]]
    await set_hold_enabled(store, "egress", True)
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "example.com:443", token)
    [request] = await _pending(store)
    assert request.operation.host == "example.com"
    events = SecurityEventPipeline(store, tmp_path / "ops.jsonl")
    decision = ApprovalDecision(
        request_id=request.request_id, sandbox="alpha", session_id=request.session_id,
        operation_digest=request.operation_digest, verdict=ApprovalVerdict.APPROVE,
    )  # fmt: skip
    result = await record_decision(store, events, decision)
    assert result.outcome.value == "applied"
    assert await _status(reader) == 200
    assert await store.run(lambda s: s.approval_consumed(request.request_id))
    # The decision cannot be applied again.
    again = await record_decision(store, events, decision)
    assert again.outcome.value == "already_decided"
    writer.close()


async def test_hold_then_deny(proxy, store, net, tmp_path):
    await set_hold_enabled(store, "egress", True)
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "example.com:443", token)
    [request] = await _pending(store)
    decision = ApprovalDecision(
        request_id=request.request_id, sandbox="alpha", session_id=request.session_id,
        operation_digest=request.operation_digest, verdict=ApprovalVerdict.DENY,
    )  # fmt: skip
    await record_decision(store, SecurityEventPipeline(store, tmp_path / "ops.jsonl"), decision)
    assert await _status(reader) == 403
    writer.close()


async def test_hold_expires(proxy, store, net):
    await set_hold_enabled(store, "egress", True)
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "example.com:443", token)
    assert await _status(reader) == 403
    [request] = await store.run(lambda s: s.list_approvals(state=None))
    assert request.state is ApprovalState.EXPIRED
    assert SecurityEventKind.APPROVAL_EXPIRED in await _kinds(store)
    writer.close()


async def test_hold_is_canceled_when_the_requester_leaves(proxy, store, net):
    await set_hold_enabled(store, "egress", True)
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "example.com:443", token)
    [request] = await _pending(store)
    writer.close()
    for _ in range(100):
        current = await store.run(lambda s: s.get_approval(request.request_id))
        if current is not None and current.state is ApprovalState.CANCELED:
            break
        await asyncio.sleep(0.02)
    assert current is not None and current.state is ApprovalState.CANCELED


async def test_hold_is_canceled_by_cutoff(proxy, store, net):
    from src.clock import utc_now

    await set_hold_enabled(store, "egress", True)
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "example.com:443", token)
    [request] = await _pending(store)
    now = utc_now()
    await store.run(lambda s: s.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="test", at=now))
    assert await _status(reader) == 403
    current = await store.run(lambda s: s.get_approval(request.request_id))
    assert current is not None and current.state is ApprovalState.CANCELED
    writer.close()


def test_parse_connect_head_rejects_other_methods():
    from src.sandbox_facing.forward_proxy import ProxyRefusal

    with pytest.raises(ProxyRefusal):
        parse_connect_head(b"GET http://x/ HTTP/1.1\r\n\r\n")
    request = parse_connect_head(b"CONNECT pypi.org:443 HTTP/1.1\r\nProxy-Authorization: Bearer x\r\n\r\n")
    assert (request.host, request.port, request.headers["proxy-authorization"]) == ("pypi.org", 443, "Bearer x")


async def _tunnel(proxy, store) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:  # type: ignore[no-untyped-def]
    token = await seed_session(store, make_definition())
    reader, writer = await _connect(proxy, "pypi.org:443", token)
    assert await _status(reader) == 200
    writer.write(real_client_hello("pypi.org"))
    await writer.drain()
    return reader, writer


async def _denials(store: AsyncStore) -> list[str]:
    return [e.summary for _, e in await store.run(lambda s: s.security_events_after(0))
            if e.kind is SecurityEventKind.EGRESS_DENIED]  # fmt: skip


async def test_after_a_hello_retry_request_the_second_hello_must_name_the_approved_host_too(proxy, store, net):
    SERVER["retry"] = True
    reader, writer = await _tunnel(proxy, store)
    retry = server_hello(retry=True)
    assert await asyncio.wait_for(reader.readexactly(len(retry)), 5.0) == retry
    writer.write(CHANGE_CIPHER_SPEC + built_client_hello([sni("evil.example")]))  # the same CDN, another site
    await writer.drain()
    assert await asyncio.wait_for(reader.read(100), 5.0) == b""  # closed
    assert len(RECEIVED) == 1  # only the first hello reached the destination
    [denied] = await _denials(store)
    assert "after a HelloRetryRequest" in denied and "'evil.example'" in denied
    writer.close()


async def test_a_second_hello_for_the_approved_host_continues_the_tunnel(proxy, store, net):
    SERVER["retry"] = True
    reader, writer = await _tunnel(proxy, store)
    retry = server_hello(retry=True)
    assert await asyncio.wait_for(reader.readexactly(len(retry)), 5.0) == retry
    second = CHANGE_CIPHER_SPEC + built_client_hello([sni("pypi.org")])
    writer.write(second)
    await writer.drain()
    answer = server_hello(retry=False)
    assert await asyncio.wait_for(reader.readexactly(len(answer)), 5.0) == answer
    assert RECEIVED[1] == second and await _denials(store) == []
    writer.close()


async def test_a_destination_that_does_not_answer_with_tls_is_closed(proxy, store, net):
    SERVER["first"] = b"HTTP/1.1 200 OK\r\n\r\nnot TLS"
    reader, writer = await _tunnel(proxy, store)
    assert await asyncio.wait_for(reader.read(100), 5.0) == b""
    [denied] = await _denials(store)
    assert "the server did not answer with a TLS handshake" in denied
    writer.close()
