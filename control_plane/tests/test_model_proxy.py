from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from conftest import HELD_BYTES, ProxyUnderTest, make_config, make_definition, resume, seed_session
from fakes import FakeLauncher, FakeUpstream
from shared_data.common import ModelProvider
from shared_data.launcher import LauncherAction
from shared_data.operator_api import AccessState, FreezeTrigger, SecurityEventKind

from src.clients.launcher import LauncherClient
from src.config import DEFAULT_UPSTREAMS
from src.providers import UpstreamCredential
from src.sandbox_facing.server import SandboxFacingServer
from src.store import AsyncStore

OAUTH = "sk-ant-oat01-REAL-UPSTREAM-TOKEN-0123456789"


@pytest.fixture
async def server(
    tmp_path: Path, store: AsyncStore, launcher: FakeLauncher, upstream: FakeUpstream
) -> AsyncIterator[SandboxFacingServer]:
    config = make_config(
        tmp_path,
        upstreams={**DEFAULT_UPSTREAMS, ModelProvider.ANTHROPIC: upstream.url},
    )
    srv = ProxyUnderTest(
        config,
        credentials={ModelProvider.ANTHROPIC: UpstreamCredential(ModelProvider.ANTHROPIC, "oauth", OAUTH)},
        launcher=LauncherClient(launcher.socket_path),
    )
    await srv.start()
    yield srv
    await srv.stop()


def _url(server: SandboxFacingServer, path: str = "/proxy/anthropic/v1/messages?beta=true") -> str:
    return f"http://127.0.0.1:{server.port}{path}"


async def _post(server: SandboxFacingServer, token: str | None, *, body: object = None, path: str | None = None,
                header: str = "authorization") -> tuple[int, bytes]:  # fmt: skip
    headers = {"anthropic-beta": "interleaved-thinking-2025-05-14"}
    if token is not None:
        headers[header] = f"Bearer {token}" if header == "authorization" else token
    async with aiohttp.ClientSession() as http:
        async with http.post(
            _url(server, path or "/proxy/anthropic/v1/messages?beta=true"),
            json=body if body is not None else {"messages": [{"role": "user", "content": "hi"}]},
            headers=headers,
        ) as resp:
            return resp.status, await resp.read()


async def _events(store: AsyncStore) -> list[SecurityEventKind]:
    return [event.kind for _seq, event in await store.run(lambda s: s.security_events_after(0))]


async def test_valid_token_is_swapped_for_the_upstream_credential(server, store, upstream):
    token = await seed_session(store, make_definition())
    status, body = await _post(server, token)
    assert status == 200
    assert json.loads(body)["type"] == "message"
    sent = upstream.requests[0]
    headers = {k.lower(): v for k, v in sent["headers"].items()}  # type: ignore[union-attr]
    assert headers["authorization"] == f"Bearer {OAUTH}"
    assert headers["anthropic-beta"] == "interleaved-thinking-2025-05-14,oauth-2025-04-20"
    assert token not in json.dumps(headers)
    assert sent["path_qs"] == "/v1/messages?beta=true"


async def test_token_is_accepted_as_api_key_header(server, store, upstream):
    token = await seed_session(store, make_definition())
    status, _ = await _post(server, token, header="x-api-key")
    assert status == 200
    headers = {k.lower(): v for k, v in upstream.requests[0]["headers"].items()}  # type: ignore[union-attr]
    assert "x-api-key" not in headers


@pytest.mark.parametrize("token", [None, "gst_" + "A" * 43, "not-a-token"])
async def test_missing_or_unknown_token_is_rejected(server, store, upstream, token):
    await seed_session(store, make_definition())
    status, _ = await _post(server, token)
    assert status == 401
    assert upstream.requests == []


async def test_revoked_token_is_rejected_with_an_event(server, store, upstream):
    token = await seed_session(store, make_definition())
    from src.clock import utc_now

    await store.run(lambda s: s.end_session("session-0001", at=utc_now(), reason="test"))
    status, _ = await _post(server, token)
    assert status == 401
    assert SecurityEventKind.CREDENTIAL_REJECTED in await _events(store)


async def test_provider_must_match_the_token(server, store, upstream):
    token = await seed_session(store, make_definition())
    status, _ = await _post(server, token, path="/proxy/openai/v1/responses")
    assert status == 403
    assert SecurityEventKind.PROVIDER_DENIED in await _events(store)
    assert upstream.requests == []


@pytest.mark.parametrize(
    "path",
    [
        "/proxy/anthropic/v1/models",
        "/proxy/anthropic/v1/messages/batches",
        "/proxy/anthropic/v1/files",
        "/proxy/anthropic/v1/messages?beta=true&evil=1",
        "/proxy/anthropic/v1/messages/",
    ],
)
async def test_endpoint_allowlist(server, store, upstream, path):
    token = await seed_session(store, make_definition())
    status, _ = await _post(server, token, path=path)
    assert status in (403, 404)
    assert upstream.requests == []


async def test_count_tokens_is_allowed(server, store, upstream):
    token = await seed_session(store, make_definition())
    status, _ = await _post(server, token, path="/proxy/anthropic/v1/messages/count_tokens")
    assert status == 200


async def test_get_on_messages_is_refused(server, store, upstream):
    token = await seed_session(store, make_definition())
    async with aiohttp.ClientSession() as http:
        async with http.get(_url(server), headers={"authorization": f"Bearer {token}"}) as resp:
            assert resp.status == 403


async def test_body_limit(tmp_path, store, launcher, upstream):
    from src.config import SandboxFacingSettings

    config = make_config(
        tmp_path,
        upstreams={**DEFAULT_UPSTREAMS, ModelProvider.ANTHROPIC: upstream.url},
        sandbox_facing=SandboxFacingSettings(host="127.0.0.1", port=0, max_body_bytes=1024,
                                             max_held_bytes_per_sandbox=HELD_BYTES),
    )
    srv = ProxyUnderTest(
        config,
        credentials={ModelProvider.ANTHROPIC: UpstreamCredential(ModelProvider.ANTHROPIC, "oauth", OAUTH)},
        launcher=LauncherClient(launcher.socket_path),
    )
    await srv.start()
    try:
        token = await seed_session(store, make_definition())
        status, _ = await _post(srv, token, body={"x": "y" * 4096})
        assert status == 413
    finally:
        await srv.stop()


# ---------------------------------------------------------------------------
# Secret rules
# ---------------------------------------------------------------------------


def _rules_definition() -> object:
    return make_definition(
        secret_rules=[
            {"name": "warn-rule", "action": "warn", "contains": "warn-me-1234"},
            {"name": "block-rule", "action": "block", "regex": "AKIA[0-9A-Z]{16}"},
            {"name": "stop-rule", "action": "stop_sandbox", "shell_sets": "PROD_DB_PASSWORD"},
        ]
    )


async def test_warn_rule_forwards_and_redacts(server, store, upstream):
    token = await seed_session(store, _rules_definition())
    status, _ = await _post(server, token, body={"messages": [{"role": "user", "content": "warn-me-1234"}]})
    assert status == 200
    assert len(upstream.requests) == 1
    events = await store.run(lambda s: s.security_events_after(0))
    match = [e for _, e in events if e.kind is SecurityEventKind.SECRET_RULE_MATCH]
    assert match and match[0].rule_name == "warn-rule" and match[0].rule_action.value == "warn"
    assert "warn-me-1234" not in match[0].summary


async def test_block_rule_refuses_without_revoking(server, store, upstream):
    token = await seed_session(store, _rules_definition())
    status, _ = await _post(server, token, body={"content": "key AKIAABCDEFGHIJKLMNOP"})
    assert status == 403
    assert upstream.requests == []
    status, _ = await _post(server, token)
    assert status == 200  # the token still works


async def test_stop_sandbox_rule_cuts_off_and_freezes(server, store, upstream, launcher, operator_watcher):
    token = await seed_session(store, _rules_definition())
    body = {"messages": [{"content": [{"type": "tool_use", "input": {"command": "export PROD_DB_PASSWORD=x"}}]}]}
    status, _ = await _post(server, token, body=body)
    assert status == 403
    assert upstream.requests == []
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.SUSPENDED  # frozen: the tokens are kept, refused
    assert record.suspension is not None
    [cause] = record.suspension.causes
    assert cause.trigger is FreezeTrigger.SECRET_RULE
    assert cause.rules == ("stop-rule",)  # the definition's rule name, checked by the operator
    status, _ = await _post(server, token)
    assert status == 503  # refused, retryably: the token is valid again after Resume
    for _ in range(50):
        if (LauncherAction.FREEZE, "alpha") in launcher.calls:
            break
        await asyncio.sleep(0.05)
    assert (LauncherAction.FREEZE, "alpha") in launcher.calls
    for _ in range(50):
        if await store.run(lambda s: s.stops_for("alpha")):
            break
        await asyncio.sleep(0.05)
    [stop] = await store.run(lambda s: s.stops_for("alpha"))
    assert stop.access_cutoff.completed and stop.access_cutoff.sessions_suspended == 1
    assert stop.access_cutoff.sessions_revoked == 0
    assert stop.process_stop is not None and stop.process_stop.confirmed
    kinds = await _events(store)
    assert SecurityEventKind.ACCESS_CUT_OFF in kinds and SecurityEventKind.SANDBOX_STATE_CHANGED in kinds


async def test_a_suspended_token_is_refused_until_the_resume_completes(server, store, upstream, launcher,
                                                                      operator_watcher):  # fmt: skip
    """Hard requirement: a frozen sandbox's tokens are refused by the proxy until the operator's Resume completed:
    the launcher confirmed the thaw and the suspension was lifted. Not while the thaw is under way, not when the
    launcher does not confirm it, and nothing the sandbox sends changes that."""
    from shared_data.launcher import LauncherReason

    from src.supervisor import SupervisorError

    token = await seed_session(store, _rules_definition())
    body = {"messages": [{"content": [{"type": "tool_use", "input": {"command": "export PROD_DB_PASSWORD=x"}}]}]}
    assert (await _post(server, token, body=body))[0] == 403
    for _ in range(100):  # the freeze is confirmed by the launcher
        record = await store.run(lambda s: s.get_sandbox("alpha"))
        if record is not None and record.outcome_request is None and record.state.value == "frozen":
            break
        await asyncio.sleep(0.05)
    sent = len(upstream.requests)
    assert (await _post(server, token))[0] == 503  # suspended: refused, retryably
    supervisor = server.operator  # type: ignore[attr-defined]
    assert supervisor is not None
    launcher.fail[LauncherAction.THAW] = LauncherReason.STATE_NOT_REACHED
    with pytest.raises(SupervisorError) as refused:
        await resume(supervisor)
    assert refused.value.code == "launcher_refused"
    assert (await _post(server, token))[0] == 503  # the launcher did not confirm it running: still suspended
    del launcher.fail[LauncherAction.THAW]
    during: list[int] = []

    async def on_action(action: LauncherAction, _sandbox: str) -> None:
        if action is LauncherAction.THAW:  # the thaw is under way: the token is still refused
            during.append((await _post(server, token))[0])

    launcher.on_action = on_action
    summary = await resume(supervisor)
    assert during == [503]
    assert summary.access is AccessState.ENABLED
    assert (await _post(server, token))[0] == 200  # the same session's token works again
    assert len(upstream.requests) == sent + 1


async def _post_headers(server: SandboxFacingServer, token: str) -> tuple[int, dict[str, str], dict[str, Any]]:
    async with aiohttp.ClientSession() as http:
        async with http.post(_url(server), json={"messages": [{"role": "user", "content": "hi"}]},
                             headers={"authorization": f"Bearer {token}"}) as resp:  # fmt: skip
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, await resp.json()


async def test_the_post_thaw_window_is_answered_retryably_and_a_revoked_token_keeps_its_401(server, store, upstream):
    """After the launcher confirmed the thaw and before the suspension is lifted, the container runs and its harness
    may send: it must hear "retry" (503, Retry-After, x-should-retry for the Anthropic SDK), never a 401, which makes
    Claude Code with its OAuth token give up ("Failed to authenticate"). A revoked token's answer is unchanged."""
    from shared_data.launcher import SandboxState

    from src.clock import utc_now

    token = await seed_session(store, make_definition())
    await store.run(lambda s: s.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="test", at=utc_now()))
    await store.run(lambda s: s.record_sandbox_state("alpha", SandboxState.FROZEN, utc_now()))
    await store.run(lambda s: s.record_sandbox_state("alpha", SandboxState.RUNNING, utc_now()))  # thawed, not lifted
    status, headers, body = await _post_headers(server, token)
    assert status == 503 and headers["retry-after"] == "2" and headers["x-should-retry"] == "true"
    assert body["error"]["type"] == "api_error" and "frozen" in body["error"]["message"]
    assert upstream.requests == []
    audit = (server.config.proxy_state_dir / "activity" / "security-audit.jsonl").read_text()
    assert "access_suspended" in audit
    kinds = await _events(store)
    assert SecurityEventKind.CREDENTIAL_REJECTED not in kinds  # not a refused credential
    # Shut down: the tokens are revoked for good, and the answer is the 401 it always was.
    await store.run(lambda s: s.revoke_sandbox_tokens("alpha", reason="sandbox stopped", at=utc_now(), confirmed=True))
    status, headers, body = await _post_headers(server, token)
    assert status == 401 and "retry-after" not in headers and "x-should-retry" not in headers
    assert body["error"]["type"] == "authentication_error"


async def test_upstream_credential_is_a_stop_sandbox_literal(server, store, upstream, launcher):
    token = await seed_session(store, make_definition())
    status, _ = await _post(server, token, body={"content": f"leaked {OAUTH}"})
    assert status == 403
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.SUSPENDED
    assert record.suspension is not None and record.suspension.causes[0].trigger is FreezeTrigger.CREDENTIAL
    events = await store.run(lambda s: s.security_events_after(0))
    assert all(OAUTH not in e.summary for _, e in events)
    log = (server.config.activity_dir / "security-events.jsonl").read_text()
    assert OAUTH not in log


async def test_activity_log_is_redacted(server, store, upstream):
    token = await seed_session(store, _rules_definition())
    upstream.response_json = {
        "type": "message",
        "model": "claude-test",
        "content": [{"type": "text", "text": "the value is warn-me-1234"}],
    }
    status, _ = await _post(server, token)
    assert status == 200
    await asyncio.sleep(0.1)
    log = (server.config.proxy_activity_dir / "activity.jsonl").read_text()
    assert "warn-me-1234" not in log and "[REDACTED]" in log


# ---------------------------------------------------------------------------
# Revocation mid-stream
# ---------------------------------------------------------------------------


async def test_revocation_cuts_an_open_stream(server, store, upstream, tmp_path):
    from src.clock import utc_now
    from src.store import Store

    upstream.stream_chunks = 100
    token = await seed_session(store, make_definition())
    received: list[bytes] = []

    async def consume() -> None:
        async with aiohttp.ClientSession() as http:
            async with http.post(_url(server), json={"messages": []},
                                 headers={"authorization": f"Bearer {token}"}) as resp:
                assert resp.status == 200
                async for chunk in resp.content.iter_any():
                    received.append(chunk)

    task = asyncio.create_task(consume())
    for _ in range(50):
        if received:
            break
        await asyncio.sleep(0.05)
    assert received
    # Revoke from a separate connection, as the operator process would.
    other = Store(tmp_path / "state" / "state.db", publish_to=tmp_path / "shared" / "access.db")
    other.end_session("session-0001", at=utc_now(), reason="operator stop")
    other.close()
    started = asyncio.get_running_loop().time()
    with pytest.raises(aiohttp.ClientError):
        await asyncio.wait_for(task, 3.0)
    assert asyncio.get_running_loop().time() - started < 2.0
    assert len(received) < 50


async def test_network_binding_rejects_a_token_from_another_network(tmp_path, store, launcher, upstream, monkeypatch):
    from src.sandbox_facing import binding

    # Docker's DNS knows alpha's container (here: on loopback); beta's is not resolvable yet.
    async def resolve(host: str) -> list[str]:
        if host != "histarium-sbx-alpha":
            raise OSError("not resolvable")
        return ["127.0.0.1"]

    monkeypatch.setattr(binding, "resolve_ipv4", resolve)
    monkeypatch.setattr(binding, "route_source", lambda _peer: "127.0.0.1")
    monkeypatch.setattr(binding, "sandbox_network_problem", lambda _local, _peer: None)
    config = make_config(
        tmp_path, upstreams={**DEFAULT_UPSTREAMS, ModelProvider.ANTHROPIC: upstream.url}, network_binding=True
    )
    srv = ProxyUnderTest(
        config,
        credentials={ModelProvider.ANTHROPIC: UpstreamCredential(ModelProvider.ANTHROPIC, "oauth", OAUTH)},
        launcher=LauncherClient(launcher.socket_path),
    )
    await srv.start()
    try:
        token = await seed_session(store, make_definition())
        status, _ = await _post(srv, token)
        assert status == 200  # alpha's network, learned from Docker's DNS and the route to alpha
        other = make_definition("beta")
        token_beta = await seed_session(store, other, session_id="session-0002")
        status, _ = await _post(srv, token_beta)
        assert status == 401  # beta's token arriving on alpha's network
    finally:
        await srv.stop()


async def test_health(server):
    async with aiohttp.ClientSession() as http:
        async with http.get(_url(server, "/health")) as resp:
            assert resp.status == 200


async def test_suspended_refusals_are_rate_limited_and_audited_once_per_freeze(tmp_path, store, launcher, upstream):
    """F3: the 503 for a suspended token comes after the session's rate limit, and only the first refusal of a
    session per freeze is audited (retries never flood the audit log)."""
    from src.clock import utc_now
    from src.config import SandboxFacingSettings

    settings = SandboxFacingSettings(host="127.0.0.1", port=0, watch_interval_seconds=0.05, requests_per_minute=5,
                                     max_held_bytes_per_sandbox=HELD_BYTES)
    config = make_config(tmp_path, upstreams={**DEFAULT_UPSTREAMS, ModelProvider.ANTHROPIC: upstream.url},
                         sandbox_facing=settings)  # fmt: skip
    srv = ProxyUnderTest(config, credentials={ModelProvider.ANTHROPIC: UpstreamCredential(
        ModelProvider.ANTHROPIC, "oauth", OAUTH)}, launcher=LauncherClient(launcher.socket_path))  # fmt: skip
    await srv.start()
    try:
        token = await seed_session(store, make_definition())
        await store.run(lambda s: s.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="t", at=utc_now()))
        statuses = [(await _post(srv, token))[0] for _ in range(7)]
        assert statuses == [503] * 5 + [429] * 2  # the session's limit applies to the retries too
        audit = (config.proxy_state_dir / "activity" / "security-audit.jsonl").read_text()
        assert audit.count("access_suspended") == 1
        await store.run(lambda s: s.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="t", at=utc_now()))
        srv.ctx.session_limiter = type(srv.ctx.session_limiter)(limit=100)  # type: ignore[union-attr]
        assert (await _post(srv, token))[0] == 503
        audit = (config.proxy_state_dir / "activity" / "security-audit.jsonl").read_text()
        assert audit.count("access_suspended") == 2  # a new freeze (a newer cutoff): audited once more
    finally:
        await srv.stop()
