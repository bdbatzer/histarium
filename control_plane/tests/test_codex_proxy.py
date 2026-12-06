"""The model proxy for Codex: the OpenAI allowlist and the credential swap, with an API key or a ChatGPT login."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import aiohttp
import pytest
from conftest import ProxyUnderTest, make_config, make_definition, resume_in_store, seed_session
from fakes import FakeLauncher, FakeUpstream
from shared_data.common import Harness, ModelProvider
from shared_data.operator_api import AccessState, FreezeTrigger, SecurityEventKind
from test_chatgpt_login import ACCESS, ACCOUNT, REFRESH, FakeTokenEndpoint, access_file, login_file

from src.chatgpt_login import read_login_file
from src.clients.launcher import LauncherClient
from src.clock import utc_now
from src.config import DEFAULT_UPSTREAMS, ChatGptSettings
from src.credential_notices import list_notices
from src.providers import CredentialError, UpstreamCredential
from src.sandbox_facing.server import SandboxFacingServer
from src.store import AsyncStore

API_KEY = "sk-proj-REAL-OPENAI-KEY-0123456789abcdef"
SANDBOX_ACCOUNT = "histarium-sandbox"  # what a Codex stand-in might send; never forwarded
# What Codex CLI 0.169.0 sends on a Responses call (docs/harness-notes.md, section 2), minus the credential.
CODEX_HEADERS = {
    "originator": "codex-tui",
    "version": "0.169.0",
    "session-id": "01a1e5e9-7b24-7ba3-90fc-97e30ee7e7a2",
    "thread-id": "01a1e5e9-7b24-7ba3-90fc-97e30ee7e7a2",
    "x-client-request-id": "01a1e5e9-7b24-7ba3-90fc-97e30ee7e7a2",
    "x-codex-window-id": "01a1e5e9-7b24-7ba3-90fc-97e30ee7e7a2:0",
    "x-openai-internal-codex-responses-lite": "true",
    "accept": "text/event-stream",
    "chatgpt-account-id": SANDBOX_ACCOUNT,
    "cookie": "a=b",
}
CODEX = make_definition(harnesses=["codex"])


@pytest.fixture
async def endpoint() -> AsyncIterator[FakeTokenEndpoint]:
    fake = await FakeTokenEndpoint().start()
    yield fake
    await fake.close()


async def _server(tmp_path: Path, launcher: FakeLauncher, upstream: FakeUpstream, endpoint: FakeTokenEndpoint,
                  *, credentials: dict[ModelProvider, UpstreamCredential]) -> SandboxFacingServer:  # fmt: skip
    config = make_config(tmp_path, upstreams={**DEFAULT_UPSTREAMS, ModelProvider.OPENAI: upstream.url})
    config = replace(config, chatgpt=ChatGptSettings(upstream=upstream.url + "/backend-api/codex",
                                                     token_url=endpoint.url))  # fmt: skip
    server = ProxyUnderTest(config, credentials=credentials, launcher=LauncherClient(launcher.socket_path))
    await server.start()
    return server


@pytest.fixture
async def api_key_server(tmp_path, launcher, upstream, endpoint) -> AsyncIterator[SandboxFacingServer]:
    key = {ModelProvider.OPENAI: UpstreamCredential(ModelProvider.OPENAI, "api_key", API_KEY)}
    server = await _server(tmp_path, launcher, upstream, endpoint, credentials=key)
    yield server
    await server.stop()


@pytest.fixture
async def chatgpt_server(tmp_path, launcher, upstream, endpoint) -> AsyncIterator[SandboxFacingServer]:
    expires = (utc_now() + timedelta(hours=2)).isoformat()
    login_file(tmp_path / "state", expires_at=expires)  # the operator's
    access_file(tmp_path / "shared", expires_at=expires)  # what it publishes for the proxy
    server = await _server(tmp_path, launcher, upstream, endpoint, credentials={})
    yield server
    await server.stop()


async def _codex_token(store: AsyncStore) -> str:
    return await seed_session(store, CODEX, harness=Harness.CODEX, provider=ModelProvider.OPENAI)


async def _post(server: SandboxFacingServer, token: str, path: str = "/proxy/openai/v1/responses",
                body: object = None, method: str = "POST") -> tuple[int, bytes]:  # fmt: skip
    headers = {**CODEX_HEADERS, "authorization": f"Bearer {token}"}
    payload = body if body is not None else {"model": "gpt-6.1-sol", "input": []}
    async with aiohttp.ClientSession() as http:
        url = f"http://127.0.0.1:{server.port}{path}"
        async with http.request(method, url, headers=headers, json=payload) as resp:
            return resp.status, await resp.read()


def _sent_headers(upstream: FakeUpstream, index: int = 0) -> dict[str, str]:
    return {k.lower(): v for k, v in upstream.requests[index]["headers"].items()}  # type: ignore[union-attr]


async def _events(store: AsyncStore) -> list[SecurityEventKind]:
    return [event.kind for _seq, event in await store.run(lambda s: s.security_events_after(0))]


async def test_api_key_mode_swaps_the_session_token_for_the_key(api_key_server, store, upstream):
    token = await _codex_token(store)
    status, _ = await _post(api_key_server, token)
    assert status == 200
    sent = upstream.requests[0]
    assert sent["path_qs"] == "/v1/responses"
    headers = _sent_headers(upstream)
    assert headers["authorization"] == f"Bearer {API_KEY}"
    assert "chatgpt-account-id" not in headers and "cookie" not in headers
    assert headers["originator"] == "codex-tui" and headers["x-codex-window-id"].endswith(":0")
    assert token not in json.dumps(headers)


async def test_chatgpt_mode_sends_the_login_and_the_real_account_id(chatgpt_server, store, upstream, endpoint):
    token = await _codex_token(store)
    status, _ = await _post(chatgpt_server, token)
    assert status == 200
    assert upstream.requests[0]["path_qs"] == "/backend-api/codex/responses"
    headers = _sent_headers(upstream)
    assert headers["authorization"] == f"Bearer {ACCESS}"
    assert headers["chatgpt-account-id"] == ACCOUNT  # the stand-in's account id never reaches upstream
    assert headers["session-id"] == CODEX_HEADERS["session-id"] and headers["version"] == "0.169.0"
    assert token not in json.dumps(headers) and endpoint.requests == []


async def test_chatgpt_401_refreshes_rotates_and_retries_once(chatgpt_server, store, upstream, endpoint, tmp_path):
    token = await _codex_token(store)
    upstream.status_queue = [401]
    status, _ = await _post(chatgpt_server, token)
    assert status == 200
    assert len(upstream.requests) == 2 and len(endpoint.requests) == 1
    assert endpoint.requests[0]["refresh_token"] == REFRESH
    assert _sent_headers(upstream, 1)["authorization"] == "Bearer chatgpt-access-token-ROTATED-0001"
    on_disk = read_login_file(tmp_path / "state" / "credentials" / "openai-chatgpt.json")
    assert on_disk.refresh_token == "chatgpt-refresh-token-ROTATED-0001"
    # A second 401 in a row is passed back to Codex (one retry only); the operator, which does every refresh,
    # forces one at most every 30 s (a compromised proxy cannot make it burn refresh tokens).
    upstream.status_queue = [401, 401]
    status, _ = await _post(chatgpt_server, token)
    assert status == 401 and len(endpoint.requests) == 1


async def test_chatgpt_refresh_failure_is_a_503_without_secrets(chatgpt_server, store, upstream, endpoint):
    token = await _codex_token(store)
    upstream.status_queue = [401]
    endpoint.status = 400
    status, body = await _post(chatgpt_server, token)
    assert status == 503 and b"ChatGPT login" in body
    assert REFRESH.encode() not in body and ACCESS.encode() not in body
    # The operator is asked to sign in again (a credential notice); it is not a security event.
    for _ in range(50):
        notices = await store.run(list_notices)
        if notices:
            break
        await asyncio.sleep(0.02)
    assert [(n.provider, n.credential.value) for n in notices] == [(ModelProvider.OPENAI, "chatgpt_login")]
    assert await _events(store) == []


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/proxy/openai/v1/models?client_version=0.169.0"),
        ("GET", "/proxy/openai/v1/responses"),  # the Responses WebSocket handshake
        ("POST", "/proxy/openai/v1/responses/compact"),
        ("POST", "/proxy/openai/v1/chat/completions"),
        ("POST", "/proxy/openai/v1/files"),
        ("GET", "/proxy/openai/backend-api/wham/accounts/check"),
        ("POST", "/proxy/openai/backend-api/codex/analytics-events/events"),
        ("POST", "/proxy/openai/v1/responses?stream=true"),
    ],
)
async def test_openai_endpoint_allowlist(chatgpt_server, store, upstream, endpoint, method, path):
    token = await _codex_token(store)
    status, _ = await _post(chatgpt_server, token, path=path, method=method)
    assert status == 403
    assert upstream.requests == [] and endpoint.requests == []
    assert SecurityEventKind.PROVIDER_DENIED in await _events(store)


async def test_a_refresh_from_the_sandbox_is_refused_and_never_forwarded(chatgpt_server, store, upstream, endpoint):
    """The adapter points CODEX_REFRESH_TOKEN_URL_OVERRIDE here; nothing about it reaches the token endpoint."""
    token = await _codex_token(store)
    body = {"client_id": "app_EMoamEEZ73f0CkXaXp7hrann", "grant_type": "refresh_token",
            "refresh_reason": "unauthorized", "refresh_token": "histarium-placeholder"}  # fmt: skip
    status, _ = await _post(chatgpt_server, token, path="/proxy/openai/oauth/token", body=body)
    assert status == 403
    async with aiohttp.ClientSession() as http:  # without any token: 401
        async with http.post(f"http://127.0.0.1:{chatgpt_server.port}/proxy/openai/oauth/token", json=body) as resp:
            assert resp.status == 401
    assert endpoint.requests == [] and upstream.requests == []


async def test_a_claude_code_token_cannot_use_openai(api_key_server, store, upstream):
    token = await seed_session(store, make_definition(harnesses=["claude-code", "codex"]))
    status, _ = await _post(api_key_server, token)
    assert status == 403 and upstream.requests == []


async def test_the_chatgpt_tokens_trip_the_wire_even_after_rotation(chatgpt_server, store, upstream, endpoint):
    token = await _codex_token(store)
    upstream.status_queue = [401]
    assert (await _post(chatgpt_server, token))[0] == 200  # rotates the login
    # The current and the rotated-away access token (the proxy never holds a refresh token: review M1).
    for n, leaked in enumerate(("chatgpt-access-token-ROTATED-0001", ACCESS), 2):
        for _ in range(200):  # resume is refused until the stop's freeze is confirmed (the owner's decision, C6)
            record = await store.run(lambda s: s.get_sandbox("alpha"))
            if record is None or record.outcome_request is None:
                break
            await asyncio.sleep(0.02)
        await resume_in_store(store)
        fresh = await seed_session(store, CODEX, session_id=f"session-{n:04d}", harness=Harness.CODEX,
                                   provider=ModelProvider.OPENAI, started=False)  # fmt: skip
        sent = len(upstream.requests)
        status, _ = await _post(chatgpt_server, fresh, body={"input": [{"content": f"key {leaked}"}]})
        assert status == 403 and len(upstream.requests) == sent
        record = await store.run(lambda s: s.get_sandbox("alpha"))
        assert record is not None and record.access is AccessState.SUSPENDED
        assert record.suspension is not None and record.suspension.causes[0].trigger is FreezeTrigger.CREDENTIAL
    assert token


async def test_both_an_api_key_and_a_chatgpt_login_are_refused(tmp_path, launcher, upstream, endpoint):
    access_file(tmp_path / "shared")
    key = {ModelProvider.OPENAI: UpstreamCredential(ModelProvider.OPENAI, "api_key", API_KEY)}
    with pytest.raises(CredentialError, match="both"):
        await _server(tmp_path, launcher, upstream, endpoint, credentials=key)


async def test_an_unsafe_login_file_stops_start_up(tmp_path, launcher, upstream, endpoint):
    path = access_file(tmp_path / "shared")
    os.chmod(path, 0o644)
    from src.chatgpt_login import ChatGptLoginError

    with pytest.raises(ChatGptLoginError, match="0640"):
        await _server(tmp_path, launcher, upstream, endpoint, credentials={})


async def test_zstd_bodies_are_refused_not_forwarded_unscanned(api_key_server, store, upstream):
    token = await _codex_token(store)
    headers = {"authorization": f"Bearer {token}", "content-type": "application/json", "content-encoding": "zstd"}
    async with aiohttp.ClientSession() as http:
        async with http.post(f"http://127.0.0.1:{api_key_server.port}/proxy/openai/v1/responses",
                             data=b"\x28\xb5\x2f\xfd\x00\x00", headers=headers) as resp:  # fmt: skip
            assert resp.status in (400, 415)
    assert upstream.requests == []


async def test_a_request_waiting_for_a_refresh_is_never_sent_after_a_cutoff(chatgpt_server, store, upstream):
    token = await _codex_token(store)
    reader = chatgpt_server.ctx.credentials.chatgpt_for(ModelProvider.OPENAI)
    waiting, release = asyncio.Event(), asyncio.Event()
    real_tokens = reader.tokens

    async def slow_tokens():  # a refresh that takes a while (the operator is asked over the RPC)
        waiting.set()
        await release.wait()
        return await real_tokens()

    reader.tokens = slow_tokens
    request = asyncio.create_task(_post(chatgpt_server, token))
    await asyncio.wait_for(waiting.wait(), 5.0)
    await store.run(lambda s: s.suspend_sandbox(CODEX.name, trigger=FreezeTrigger.OPERATOR, reason="test",
                                                     at=utc_now()))  # an Emergency freeze
    await asyncio.sleep(0.6)  # the proxy's access watcher closes the stream and cancels its pending dispatch
    release.set()
    with contextlib.suppress(aiohttp.ClientError):
        await asyncio.wait_for(request, 5.0)  # the client saw its connection close at the cutoff
    await asyncio.sleep(0.5)  # time for a dispatch that should not happen
    assert upstream.requests == []


async def test_a_request_is_checked_again_right_before_it_is_sent(chatgpt_server, store, upstream):
    token = await _codex_token(store)
    reader = chatgpt_server.ctx.credentials.chatgpt_for(ModelProvider.OPENAI)
    real_tokens = reader.tokens

    async def revoking_tokens():  # access ends while the request waits, before any watcher notices
        await store.run(lambda s: s.suspend_sandbox(CODEX.name, trigger=FreezeTrigger.OPERATOR, reason="test",
                                                     at=utc_now()))
        return await real_tokens()

    reader.tokens = revoking_tokens
    status, _ = await _post(chatgpt_server, token)
    assert status == 503 and upstream.requests == []  # frozen meanwhile: refused, retryably
