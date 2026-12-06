"""A freeze holds in-flight model replies (every provider): nothing reaches the frozen sandbox, the reply is read on
into memory, and Resume delivers it whole; Shut down, a revocation or a cut-off discards it. Recorded either way."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from agy_1523 import agent_request, prompt
from conftest import HELD_BYTES, ProxyUnderTest, make_config, make_definition, resume, seed_session
from fakes import FakeLauncher, FakeUpstream
from shared_data.common import Harness, ModelProvider
from shared_data.launcher import SandboxState
from shared_data.operator_api import SecurityEventKind
from test_google_login import FakeGoogleToken

from src.clients.launcher import LauncherClient
from src.clock import utc_now
from src.config import DEFAULT_UPSTREAMS, GoogleLoginSettings
from src.google_login import GoogleTokens, write_login_file
from src.providers import UpstreamCredential
from src.sandbox_facing.recording import Exchange
from src.sandbox_facing.server import SandboxFacingServer
from src.store import AsyncStore

CHUNKS = 30
PROVIDERS = {
    "anthropic": ("claude-code", "/proxy/anthropic/v1/messages", {"messages": []}),
    "openai": ("codex", "/proxy/openai/v1/responses", {"model": "gpt-test", "input": []}),
    "google": ("antigravity", "/proxy/google/v1internal:streamGenerateContent?alt=sse", agent_request(prompt("hi"))),
}


@pytest.fixture
async def token_endpoint() -> AsyncIterator[FakeGoogleToken]:
    fake = await FakeGoogleToken().start()
    yield fake
    await fake.close()


async def _start(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher, upstream: FakeUpstream,
                 token_endpoint: FakeGoogleToken, *, held_limit: int = HELD_BYTES) -> SandboxFacingServer:  # fmt: skip
    write_login_file(tmp_path / "state" / "credentials" / "google-oauth.json",
                     GoogleTokens("ya29.google-access-0001", "1//google-refresh-0001", utc_now() + timedelta(hours=1)),
                     access_path=tmp_path / "shared" / "credentials" / "google-access.json")  # fmt: skip
    upstreams = {**DEFAULT_UPSTREAMS, **{p: upstream.url for p in ModelProvider}}
    base = make_config(tmp_path, upstreams=upstreams)
    config = replace(base, google_login=GoogleLoginSettings(token_url=token_endpoint.url),
                     sandbox_facing=replace(base.sandbox_facing, max_held_bytes_per_sandbox=held_limit))  # fmt: skip
    credentials = {ModelProvider.ANTHROPIC: UpstreamCredential(ModelProvider.ANTHROPIC, "api_key", "sk-ant-x" * 2),
                   ModelProvider.OPENAI: UpstreamCredential(ModelProvider.OPENAI, "api_key", "sk-proj-x" * 2)}
    server = ProxyUnderTest(config, credentials=credentials, store=store, launcher=LauncherClient(launcher.socket_path))
    await server.start()
    upstream.stream_chunks = CHUNKS
    upstream.chunk_interval = 0.05
    return server


@pytest.fixture
async def proxy(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher, upstream: FakeUpstream,
                token_endpoint: FakeGoogleToken) -> AsyncIterator[SandboxFacingServer]:  # fmt: skip
    server = await _start(tmp_path, store, launcher, upstream, token_endpoint)
    yield server
    await server.stop()


class Stream:
    """One model request read chunk by chunk, as a harness would."""

    def __init__(self, server: SandboxFacingServer, token: str, provider: str) -> None:
        _harness, path, body = PROVIDERS[provider]
        self.url, self.body, self.token = f"http://127.0.0.1:{server.port}{path}", body, token
        self.received = bytearray()
        self.status: int | None = None
        self.task = asyncio.create_task(self._run())

    async def _run(self) -> None:
        async with aiohttp.ClientSession() as http:
            async with http.post(self.url, json=self.body, headers={"authorization": f"Bearer {self.token}"}) as resp:
                self.status = resp.status
                async for chunk in resp.content.iter_any():
                    self.received.extend(chunk)

    def chunks(self) -> int:
        return self.received.count(b"data: chunk")

    async def until(self, count: int) -> None:
        for _ in range(200):
            if self.chunks() >= count:
                return
            await asyncio.sleep(0.02)
        raise AssertionError(f"only {self.chunks()} chunks")


async def _session(store: AsyncStore, provider: str) -> str:
    harness = PROVIDERS[provider][0]
    return await seed_session(store, make_definition(harnesses=[harness]), harness=Harness(harness),
                              provider=ModelProvider(provider))  # fmt: skip


def _exchanges(server: SandboxFacingServer) -> list[Exchange]:
    """Capture what the proxy hands its recorder."""
    seen: list[Exchange] = []
    assert server.ctx is not None
    real = server.ctx.recorder.submit

    def submit(exchange: Exchange, redact: Any, **kwargs: Any) -> None:
        seen.append(exchange)
        real(exchange, redact, **kwargs)

    server.ctx.recorder.submit = submit  # type: ignore[method-assign]
    return seen


async def _frozen_and_quiet(stream: Stream, server: SandboxFacingServer) -> int:
    operator = server.operator  # type: ignore[attr-defined]
    await operator.security_stop("alpha")
    await asyncio.sleep(0.3)  # the access watcher holds the stream within one interval
    held_at = stream.chunks()
    await asyncio.sleep(0.8)  # the upstream goes on streaming; nothing reaches the frozen sandbox
    assert stream.chunks() == held_at and held_at < CHUNKS
    assert stream.task.done() is False  # the harness's connection stays open: no "connection lost"
    return held_at


@pytest.mark.parametrize("provider", list(PROVIDERS))
async def test_resume_delivers_the_held_reply_whole(proxy, store, provider) -> None:
    exchanges = _exchanges(proxy)
    token = await _session(store, provider)
    stream = Stream(proxy, token, provider)
    await stream.until(2)
    await _frozen_and_quiet(stream, proxy)
    started = await _session_new_request(proxy, token, provider)
    assert started == 503  # no new request starts while suspended
    await resume(proxy.operator)  # type: ignore[attr-defined]
    await asyncio.wait_for(stream.task, 10)
    assert stream.status == 200 and stream.chunks() == CHUNKS
    order = [line for line in stream.received.decode().splitlines() if line.startswith("data: chunk")]
    assert order == [f"data: chunk {n}" for n in range(CHUNKS)]  # in order, nothing lost or repeated
    for _ in range(50):
        if exchanges:
            break
        await asyncio.sleep(0.02)
    [held] = [e for e in exchanges if e.held is not None]
    assert held.held == "delivered" and held.response_body is not None and held.response_body.count(b"chunk") == CHUNKS


async def _session_new_request(server: SandboxFacingServer, token: str, provider: str) -> int:
    _harness, path, body = PROVIDERS[provider]
    async with aiohttp.ClientSession() as http:
        async with http.post(f"http://127.0.0.1:{server.port}{path}", json=body,
                             headers={"authorization": f"Bearer {token}"}) as resp:  # fmt: skip
            return resp.status


@pytest.mark.parametrize("provider", list(PROVIDERS))
async def test_shut_down_while_frozen_discards_the_held_part(proxy, store, upstream, provider) -> None:
    exchanges = _exchanges(proxy)
    token = await _session(store, provider)
    stream = Stream(proxy, token, provider)
    await stream.until(2)
    held_at = await _frozen_and_quiet(stream, proxy)
    await proxy.operator.stop_sandbox("alpha", confirmed_cut_off=True)  # type: ignore[attr-defined]
    with pytest.raises(aiohttp.ClientError):
        await asyncio.wait_for(stream.task, 5)
    assert stream.chunks() == held_at  # the held part never reached the sandbox
    for _ in range(50):
        if exchanges:
            break
        await asyncio.sleep(0.02)
    [held] = [e for e in exchanges if e.held is not None]
    assert held.held == "discarded" and held.response_body is not None
    assert held.response_body.count(b"chunk") > held_at  # recorded with what was read, marked never delivered


@pytest.mark.parametrize("cause", ["revoked", "cut_off"])
async def test_a_revocation_or_cut_off_while_frozen_discards_it(proxy, store, cause) -> None:
    from src.store import Store

    token = await _session(store, "anthropic")
    stream = Stream(proxy, token, "anthropic")
    await stream.until(2)
    held_at = await _frozen_and_quiet(stream, proxy)
    other = Store(proxy.config.state_db, publish_to=proxy.config.access_db)
    try:
        if cause == "revoked":  # what the freeze timeout's shut down does to the tokens
            other.revoke_sandbox_tokens("alpha", reason="freeze timed out", at=utc_now(), confirmed=True)
        else:  # the frozen container gone: cut off
            other.record_sandbox_state("alpha", SandboxState.ABSENT, utc_now())
    finally:
        other.close()
    with pytest.raises(aiohttp.ClientError):
        await asyncio.wait_for(stream.task, 5)
    assert stream.chunks() == held_at


async def test_a_reply_that_ended_while_held_is_delivered_on_resume(proxy, store, upstream) -> None:
    upstream.stream_chunks = 6
    upstream.chunk_interval = 0.1
    token = await _session(store, "openai")
    stream = Stream(proxy, token, "openai")
    await stream.until(1)
    operator = proxy.operator  # type: ignore[attr-defined]
    await operator.security_stop("alpha")
    await asyncio.sleep(1.2)  # the upstream reply ends while held
    assert not stream.task.done()
    await resume(operator)
    await asyncio.wait_for(stream.task, 5)
    assert stream.chunks() == 6 and stream.status == 200


# -- review: the edges of a hold ------------------------------------------------------------------------------------


async def _until(condition: Any, seconds: float = 5.0) -> None:
    for _ in range(int(seconds / 0.02)):
        if condition():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("condition not reached")


async def test_a_freeze_before_the_upstream_answers_closes_the_request(proxy, store, upstream) -> None:
    """Item 4: nothing to hold yet (no upstream reply): the freeze closes it, as before holding existed."""
    exchanges = _exchanges(proxy)
    upstream.head_delay = 2.0
    token = await _session(store, "anthropic")
    stream = Stream(proxy, token, "anthropic")
    await _until(lambda: len(upstream.requests) == 1)  # sent, its reply not begun
    await proxy.operator.security_stop("alpha")  # type: ignore[attr-defined]
    with pytest.raises(aiohttp.ClientError):
        await asyncio.wait_for(stream.task, 1.5)  # closed within the watch interval, not held until Resume
    assert stream.status is None and stream.received == b""
    assert proxy.ctx is not None and proxy.ctx.registry.count(sandbox="alpha") == 0
    await asyncio.sleep(0.1)
    assert [e for e in exchanges if e.held is not None] == []


async def test_a_refresh_refused_while_held_waits_for_the_resume_then_is_retryable(proxy, store, upstream,
                                                                                  token_endpoint) -> None:  # fmt: skip
    """Item 3: an answer composed after a hold (here Google's refused refresh) is never written into the frozen
    sandbox; on Resume it is the retryable 503, not the 403."""
    upstream.status_queue = [401]
    token_endpoint.delay = 1.0
    token_endpoint.status = 400
    token = await _session(store, "google")
    stream = Stream(proxy, token, "google")
    await _until(lambda: len(token_endpoint.forms) == 1)  # the upstream answered 401; the refresh is under way
    await proxy.operator.security_stop("alpha")  # type: ignore[attr-defined]
    await asyncio.sleep(1.5)  # the refresh was refused meanwhile
    assert stream.status is None and not stream.task.done()  # nothing reached the frozen sandbox, not even a status
    await resume(proxy.operator)  # type: ignore[attr-defined]
    await asyncio.wait_for(stream.task, 5)
    assert stream.status == 503 and b"the sandbox is frozen: retry later" in stream.received


async def test_the_drain_after_a_hold_writes_64_kib_at_a_time_and_stops_on_a_new_hold() -> None:
    """Item 5: a held reply is delivered in steps of at most DRAIN_CHUNK, and a hold between steps stops it."""
    from src.sandbox_facing.model_proxy import DRAIN_CHUNK, _Relay

    charged: list[int] = []
    relay = _Relay(lambda size: charged.append(size) is None, lambda size: charged.append(-size))
    cut = asyncio.Event()
    relay.hold()
    relay.buffer.extend(b"x" * (3 * DRAIN_CHUNK + 10))
    relay.charged = len(relay.buffer)
    relay.done = True
    relay.release()
    first = await relay.next(cut)
    assert first is not None and len(first) == DRAIN_CHUNK
    relay.hold()  # a new freeze in the middle of the drain
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(relay.next(cut), 0.2)
    relay.release()
    sizes = []
    while (data := await relay.next(cut)) not in (None, b""):
        assert data is not None
        sizes.append(len(data))
    assert sizes == [DRAIN_CHUNK, DRAIN_CHUNK, 10] and relay.charged == 0
    assert -sum(charged) == 3 * DRAIN_CHUNK + 10  # every charged byte given back as it was written


async def test_a_held_reply_past_the_limit_is_closed_recorded_whole_and_reported(tmp_path, store, launcher, upstream,
                                                                                token_endpoint) -> None:  # fmt: skip
    """Item 6: the held bytes are bounded per sandbox; beyond, the stream is closed, recorded with everything read,
    marked discarded, and a human sees an event."""
    server = await _start(tmp_path, store, launcher, upstream, token_endpoint, held_limit=4096)
    try:
        upstream.chunk_padding = 1000
        exchanges = _exchanges(server)
        token = await _session(store, "openai")
        stream = Stream(server, token, "openai")
        await stream.until(2)
        delivered = stream.chunks()
        await server.operator.security_stop("alpha")  # type: ignore[attr-defined]
        with pytest.raises(aiohttp.ClientError):
            await asyncio.wait_for(stream.task, 5)  # closed once about four chunks were held
        assert stream.chunks() <= delivered + 1
        await _until(lambda: any(e.held is not None for e in exchanges))
        [held] = [e for e in exchanges if e.held is not None]
        assert held.held == "discarded" and held.response_body is not None
        assert held.response_body.count(b"data: chunk") >= stream.chunks() + 4  # everything read is recorded
        assert server.ctx is not None and server.ctx.budget.held_bytes("alpha") == 0  # given back
        events = [e for _seq, e in await store.run(lambda s: s.security_events_after(0))]
        [event] = [e for e in events if e.kind is SecurityEventKind.HELD_REPLY_DISCARDED]
        assert "4096 bytes" in event.summary and "recorded with what was read" in event.summary
    finally:
        await server.stop()


async def test_a_discarded_reply_is_in_the_run_before_the_shut_down_is_acknowledged(
        tmp_path, store, launcher, upstream, token_endpoint, monkeypatch) -> None:  # fmt: skip
    """Item 10: the stream's closer reserves its record, so the acknowledgement waits for it (flush_for)."""
    from src.sandbox_facing import operator_link

    at_ack: list[tuple[int, int, int]] = []
    real_ack = operator_link.ProxyAccess.ack

    async def ack(self: Any, cutoff_id: int, streams_closed: int, at: Any) -> None:
        assert server.ctx is not None
        slot = server.ctx.recorder._queues.get("alpha")  # noqa: SLF001
        at_ack.append((cutoff_id, slot.submitted if slot else 0, slot.finished if slot else 0))
        await real_ack(self, cutoff_id, streams_closed, at)

    monkeypatch.setattr(operator_link.ProxyAccess, "ack", ack)
    server = await _start(tmp_path, store, launcher, upstream, token_endpoint)
    try:
        exchanges = _exchanges(server)
        token = await _session(store, "anthropic")
        stream = Stream(server, token, "anthropic")
        await stream.until(2)
        await _frozen_and_quiet(stream, server)
        before = len(at_ack)
        await server.operator.stop_sandbox("alpha", confirmed_cut_off=True)  # type: ignore[attr-defined]
        await _until(lambda: len(at_ack) > before)
        _cutoff, submitted, finished = at_ack[-1]
        assert [e.held for e in exchanges if e.held is not None] == ["discarded"]
        assert submitted >= 1 and finished == submitted  # recorded (sent to the operator) before the ack
    finally:
        await server.stop()
