"""Run budgets: the providers' reported usage, the operator's count per run, the proxy holding inference while a run
is over budget, and the operator's Continue (passkey)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from conftest import (
    PROJECT_YAML,
    OperatorEnv,
    ProxyUnderTest,
    make_config,
    make_definition,
    make_operator_env,
    seed_session,
    write_project,
)
from fakes import FakeLauncher, FakeUpstream
from pydantic import ValidationError
from shared_data.common import ModelProvider
from shared_data.control_plane_rpc import TokenUsage
from shared_data.definitions import RunBudget
from shared_data.launcher import SandboxState
from shared_data.operator_api import NotificationKind, SecurityEventKind
from test_notifications import _notifier, _subscription

from src.clients.launcher import LauncherClient
from src.clock import utc_now
from src.config import DEFAULT_UPSTREAMS, WebPushSettings
from src.observability.proxy_activity import Usage, parse_response
from src.providers import UpstreamCredential
from src.runs.rundb import create_run
from src.sandbox_facing import model_proxy
from src.store import AsyncStore, StoreError
from src.tokens import hash_token

RUN = "run-budget-0001"


def _sse(events: list[dict[str, Any]]) -> bytes:
    return b"".join(f"event: {e.get('type', 'x')}\ndata: {json.dumps(e)}\n\n".encode() for e in events)


# -- what the providers report ---------------------------------------------------------------------------


def test_anthropic_usage_counts_cache_writes_and_takes_the_final_output_count() -> None:
    body = _sse([
        {"type": "message_start", "message": {"model": "claude-x", "usage": {
            "input_tokens": 12, "cache_creation_input_tokens": 300, "cache_read_input_tokens": 9000,
            "output_tokens": 1}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "hi"}},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 250}},
    ])  # fmt: skip
    usage = parse_response("anthropic", "text/event-stream", body).usage
    assert usage == Usage(input_tokens=9312, cached_input_tokens=9000, output_tokens=250)
    plain = json.dumps({"model": "claude-x", "content": [], "usage": {"input_tokens": 5, "output_tokens": 7}})
    assert parse_response("anthropic", "application/json", plain.encode()).usage == Usage(5, 0, 7)


def test_openai_usage_comes_from_the_completed_response() -> None:
    body = _sse([
        {"type": "response.created", "response": {"model": "gpt-x"}},
        {"type": "response.output_item.done", "item": {"type": "message", "role": "assistant",
                                                       "content": [{"type": "output_text", "text": "ok"}]}},
        {"type": "response.completed", "response": {"model": "gpt-x", "output": [], "usage": {
            "input_tokens": 4000, "input_tokens_details": {"cached_tokens": 3500}, "output_tokens": 120,
            "output_tokens_details": {"reasoning_tokens": 80}}}},
    ])  # fmt: skip
    assert parse_response("openai", "text/event-stream", body).usage == Usage(4000, 3500, 120)


def test_google_usage_is_the_last_chunks_and_includes_thoughts() -> None:
    chunk = {"response": {"modelVersion": "gemini-x", "candidates": [{"content": {"parts": [{"text": "a"}]}}],
                          "usageMetadata": {"promptTokenCount": 100}}}  # fmt: skip
    last = {"response": {"candidates": [{"content": {"parts": [{"text": "b"}]}}], "usageMetadata": {
        "promptTokenCount": 1000, "cachedContentTokenCount": 600, "candidatesTokenCount": 40,
        "thoughtsTokenCount": 60}}}  # fmt: skip
    body = b"".join(f"data: {json.dumps(e)}\n\n".encode() for e in (chunk, last))
    assert parse_response("google", "text/event-stream", body).usage == Usage(1000, 600, 100)


def test_a_reply_without_usage_reports_none_and_odd_counts_are_zero() -> None:
    assert parse_response("anthropic", "application/json", b'{"model": "m", "content": []}').usage is None
    odd = json.dumps({"model": "m", "content": [], "usage": {"input_tokens": -5, "output_tokens": True,
                                                             "cache_read_input_tokens": "9"}})  # fmt: skip
    assert parse_response("anthropic", "application/json", odd.encode()).usage == Usage(0, 0, 0)


def test_what_a_budget_counts() -> None:
    assert TokenUsage(input_tokens=9312, cached_input_tokens=9000, output_tokens=250).counted == 562
    with pytest.raises(ValidationError):
        TokenUsage(input_tokens=1, cached_input_tokens=2, output_tokens=0)
    with pytest.raises(ValidationError, match="tokens, tool_calls or both"):
        RunBudget()
    with pytest.raises(ValidationError):
        RunBudget(tokens=10)  # below the floor: a typo, not a budget


# -- the operator's count -----------------------------------------------------------------------------------


async def _started(store: AsyncStore, budget: dict[str, int] | None, run_id: str = RUN, *, session: bool = True) -> str:
    definition = make_definition(budget=budget) if budget else make_definition()
    await store.run(lambda s: s.record_sandbox_started("alpha", definition, definition_sha256="0" * 64,
                                                       state=SandboxState.RUNNING, at=utc_now(), run_id=run_id))
    return await seed_session(store, definition, started=False) if session else ""


async def test_a_run_is_counted_until_its_budget_and_continued_by_one_more(store: AsyncStore) -> None:
    token = await _started(store, {"tokens": 1000, "tool_calls": 5})
    at = utc_now()
    first = await store.run(lambda s: s.add_usage("alpha", RUN, tokens=600, tool_calls=2, at=at))
    assert first is not None and first[1] is False
    assert not (await store.run(lambda s: s.check_token(hash_token(token)))).budget_reached
    assert await store.run(lambda s: s.add_usage("alpha", "another-run-01", tokens=10**6, tool_calls=0, at=at)) is None

    second = await store.run(lambda s: s.add_usage("alpha", RUN, tokens=500, tool_calls=0, at=at))
    assert second is not None
    usage, reached = second
    assert reached and usage.tokens == 1100 and usage.reached_at == at
    assert (await store.run(lambda s: s.check_token(hash_token(token)))).budget_reached
    again = await store.run(lambda s: s.add_usage("alpha", RUN, tokens=50, tool_calls=4, at=at))
    assert again is not None and again[1] is False  # reached once, not again while it waits

    budget = RunBudget(tokens=1000, tool_calls=5)
    continued = await store.run(lambda s: s.continue_budget("alpha", budget))
    assert (continued.tokens_allowed, continued.tool_calls_allowed) == (2150, 11)  # one more budget from the used
    assert continued.reached_at is None and continued.continued == 1
    assert not (await store.run(lambda s: s.check_token(hash_token(token)))).budget_reached
    with pytest.raises(StoreError, match="not waiting"):
        await store.run(lambda s: s.continue_budget("alpha", budget))


async def test_a_new_run_starts_from_nothing_and_without_a_budget_it_only_counts(store: AsyncStore) -> None:
    await _started(store, {"tool_calls": 1})
    await store.run(lambda s: s.add_usage("alpha", RUN, tokens=0, tool_calls=3, at=utc_now()))
    await _started(store, None, run_id="run-budget-0002", session=False)
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.usage is not None
    assert (record.usage.run_id, record.usage.tool_calls, record.usage.tokens_allowed) == ("run-budget-0002", 0, None)
    result = await store.run(lambda s: s.add_usage("alpha", "run-budget-0002", tokens=10**9, tool_calls=10**6,
                                                   at=utc_now()))  # fmt: skip
    assert result is not None and result[1] is False


# -- through the proxy and the operator ------------------------------------------------------------------


@pytest.fixture
async def server(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher,
                 upstream: FakeUpstream) -> AsyncIterator[ProxyUnderTest]:  # fmt: skip
    config = make_config(tmp_path, upstreams={**DEFAULT_UPSTREAMS, ModelProvider.ANTHROPIC: upstream.url})
    srv = ProxyUnderTest(
        config, credentials={ModelProvider.ANTHROPIC: UpstreamCredential(ModelProvider.ANTHROPIC, "oauth", "sk-x")},
        launcher=LauncherClient(launcher.socket_path),
    )  # fmt: skip
    await srv.start()
    yield srv
    await srv.stop()


async def _post(server: ProxyUnderTest, token: str) -> tuple[int, dict[str, Any]]:
    async with aiohttp.ClientSession() as http:
        async with http.post(f"http://127.0.0.1:{server.port}/proxy/anthropic/v1/messages",
                             json={"messages": [{"role": "user", "content": "go"}]},
                             headers={"authorization": f"Bearer {token}"}) as resp:  # fmt: skip
            return resp.status, {"body": await resp.read(), "retry_after": resp.headers.get("Retry-After")}


async def _until(check: Any, what: str) -> None:
    for _ in range(300):
        if await check():
            return
        await asyncio.sleep(0.02)
    raise AssertionError(what)


async def test_the_proxy_holds_inference_over_budget_until_the_operator_continues(
    server: ProxyUnderTest, store: AsyncStore, upstream: FakeUpstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(model_proxy, "BUDGET_POLL_SECONDS", 0.05)
    create_run(server.config.runs_dir, "alpha", RUN)
    token = await _started(store, {"tokens": 1000, "tool_calls": 50})
    upstream.response_json = {
        "type": "message", "model": "claude-x", "usage": {"input_tokens": 700, "output_tokens": 400},
        "content": [{"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "ls"}}],
    }  # fmt: skip
    assert (await _post(server, token))[0] == 200

    async def reached() -> bool:
        record = await store.run(lambda s: s.get_sandbox("alpha"))
        return record is not None and record.usage is not None and record.usage.reached_at is not None

    await _until(reached, "the budget was never reached")
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.usage is not None
    assert (record.usage.tokens, record.usage.tool_calls) == (1100, 1)
    kinds = [e.kind for _, e in await store.run(lambda s: s.security_events_after(0))]
    assert SecurityEventKind.BUDGET_REACHED in kinds

    sent = len(upstream.requests)
    held = asyncio.create_task(_post(server, token))
    await asyncio.sleep(0.3)
    assert not held.done() and len(upstream.requests) == sent  # waiting, nothing sent upstream
    assert server.operator is not None
    summary = await server.operator.continue_budget("alpha")
    assert summary.usage is not None and summary.usage.continued == 1
    status, _ = await asyncio.wait_for(held, 5)
    assert status == 200 and len(upstream.requests) == sent + 1


async def test_a_request_still_over_budget_gets_a_retryable_429(
    server: ProxyUnderTest, store: AsyncStore, upstream: FakeUpstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(model_proxy, "BUDGET_POLL_SECONDS", 0.05)
    monkeypatch.setattr(model_proxy, "BUDGET_WAIT_SECONDS", 0.3)
    token = await _started(store, {"tool_calls": 1})
    await store.run(lambda s: s.add_usage("alpha", RUN, tokens=0, tool_calls=1, at=utc_now()))
    status, answer = await _post(server, token)
    assert status == 429 and answer["retry_after"] == "30"
    assert b"budget" in answer["body"] and upstream.requests == []


# -- the operator's Continue ------------------------------------------------------------------------------


async def _with_budget(env: OperatorEnv) -> OperatorEnv:
    yaml = PROJECT_YAML.format(name="alpha") + "budget:\n  tokens: 1000\n"
    write_project(env.config.definitions_root.parent, "alpha", yaml)
    await env.start_alpha()
    return env


async def test_continue_needs_a_wait_and_a_passkey_and_is_recorded(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    env = await _with_budget(operator_env)
    summary = (await env.client.get("/api/sandboxes/alpha")).json()
    assert summary["policy"]["budget"] == {"tokens": 1000, "tool_calls": None}
    usage = summary["usage"]
    assert (usage["tokens"], usage["tokens_allowed"], usage["reached_at"]) == (0, 1000, None)
    early = await env.client.post("/api/sandboxes/alpha/budget/continue")
    assert early.status_code == 409 and early.json()["error"] == "not_over_budget"

    record = await env.store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.run_id is not None
    run_id = record.run_id
    await env.supervisor.count_usage("alpha", run_id, tokens=1500, tool_calls=3)
    unconfirmed = await env.client.post("/api/sandboxes/alpha/budget/continue")
    assert unconfirmed.status_code == 403 and unconfirmed.json()["error"] == "step_up_required"
    assert unconfirmed.json()["step_up"]["action"] == (
        "Continue alpha past its budget: it has used 1500 of 1000 tokens, 3 tool calls")
    done = await env.confirmed("POST", "/api/sandboxes/alpha/budget/continue")
    assert done.status_code == 200, done.text
    assert done.json()["usage"]["tokens_allowed"] == 2500 and done.json()["usage"]["reached_at"] is None
    events = [(e.kind, e.summary) for _, e in await env.store.run(lambda s: s.security_events_after(0))]
    assert (SecurityEventKind.BUDGET_CONTINUED,
            "The operator continued the run past its budget (1500 of 2500 tokens, 3 tool calls)") in events
    audit = (env.config.activity_dir / "operator-audit.jsonl").read_text()
    assert '"action":"budget_continue"' in audit


@pytest.fixture
async def push_env(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher) -> AsyncIterator[OperatorEnv]:
    config = replace(make_config(tmp_path), web_push=WebPushSettings(contact="mailto:ops@example.com"))
    async with make_operator_env(tmp_path, store, launcher, config=config) as env:
        await env.enroll()
        yield env


async def test_reaching_a_budget_is_a_notification(push_env: OperatorEnv) -> None:
    env = await _with_budget(push_env)
    notifier, sender = _notifier(env)
    await env.client.put("/api/notifications/subscription", json=_subscription())
    await notifier.poll()
    record = await env.store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.run_id is not None
    run_id = record.run_id
    await env.supervisor.count_usage("alpha", run_id, tokens=1000, tool_calls=0)
    await notifier.poll()
    assert [(n.kind, n.sandbox) for _, n, _, _ in sender.sent] == [(NotificationKind.BUDGET_REACHED, "alpha")]
