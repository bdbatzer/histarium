"""Provider-run tools and features the model proxy refuses (they would act outside the egress policy)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from conftest import ProxyUnderTest, make_config, make_definition, seed_session
from fakes import FakeLauncher, FakeUpstream
from multidict import CIMultiDict
from shared_data.common import Harness, ModelProvider
from shared_data.operator_api import SecurityEventKind

from src.clients.launcher import LauncherClient
from src.config import DEFAULT_UPSTREAMS
from src.provider_features import refusal
from src.providers import UpstreamCredential
from src.sandbox_facing.server import SandboxFacingServer
from src.store import AsyncStore

# Shapes captured from Claude Code 2.1.325 and Codex 0.169.0 (docs/harness-notes.md, 1.4 and 2.5).
CLAUDE_BETAS = ("claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,"
                "per-turn-control-2026-07-01,mid-conversation-tool-changes-2026-07-01,thinking-token-count-2026-05-13,"
                "advanced-tool-use-2025-11-20,effort-2025-11-24,dangerous-tool-use-2026-09-03,"
                "thinking-display-updates-2026-08-18,afk-mode-2026-01-31,extended-cache-ttl-2025-04-11")  # fmt: skip
CLAUDE_TURN = {"model": "claude-sonnet-5-5", "messages": [{"role": "user", "content": [{"type": "text", "text": "x"}]}],
               "tools": [{"name": "Bash", "input_schema": {"type": "object"}},
                         {"name": "WebFetch", "input_schema": {"type": "object"}},
                         {"name": "WebSearch", "input_schema": {"type": "object"}}],
               "context_management": {"edits": [{"type": "clear_thinking_20251015", "keep": "all"}]}}  # fmt: skip
CLAUDE_WEB_SEARCH = {"model": "claude-sonnet-5-5", "messages": [{"role": "user", "content": "search: histarium"}],
                     "tools": [{"type": "web_search_20250305", "name": "web_search", "max_uses": 8}],
                     "tool_choice": {"type": "auto"}}  # fmt: skip
CODEX_TURN = {"model": "gpt-5.5", "input": [
    {"type": "additional_tools", "role": "developer", "tools": [
        {"type": "namespace", "name": "functions", "tools": [{"type": "custom", "name": "exec"},
                                                              {"type": "function", "name": "wait"}]}]},
    {"type": "message", "role": "user", "content": [
        {"type": "input_text", "text": "hi"}, {"type": "input_image", "image_url": "data:image/png;base64,AAAA"}]}],
    "tools": [{"type": "function", "name": "exec_command"}, {"type": "custom", "name": "apply_patch"},
              {"type": "tool_search", "execution": "client", "parameters": {}},
              {"type": "web_search", "external_web_access": False, "search_content_types": ["text", "image"]}]}



def _claude(headers: Any, payload: Any) -> str | None:
    return refusal(ModelProvider.ANTHROPIC, "/v1/messages", headers, payload)


def _codex(headers: Any, payload: Any) -> str | None:
    return refusal(ModelProvider.OPENAI, "/v1/responses", headers, payload)

def _headers(**values: str) -> CIMultiDict[str]:
    return CIMultiDict({name.replace("_", "-"): value for name, value in values.items()})


def _with(base: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {**json.loads(json.dumps(base)), **changes}


@pytest.mark.parametrize("payload", [CLAUDE_TURN, CLAUDE_WEB_SEARCH, None])
def test_what_claude_code_sends_is_allowed(payload: dict[str, Any] | None) -> None:
    assert _claude(_headers(anthropic_beta=CLAUDE_BETAS), payload) is None


def test_what_codex_sends_is_allowed() -> None:
    assert _codex(_headers(x_codex_beta_features="remote_compaction_v2"), CODEX_TURN) is None


@pytest.mark.parametrize("access", [True, None, "false", 0])  # live, missing or not a boolean
def test_openai_web_search_is_refused_unless_cached_only(access: object) -> None:
    payload = _with(CODEX_TURN)
    if access is None:
        del payload["tools"][-1]["external_web_access"]
    else:
        payload["tools"][-1]["external_web_access"] = access
    problem = _codex(_headers(), payload)
    assert problem is not None and "external_web_access false" in problem


async def test_live_web_search_is_a_policy_refusal(server, store, upstream):
    token = await seed_session(store, make_definition(harnesses=["codex"]), harness=Harness.CODEX,
                               provider=ModelProvider.OPENAI)  # fmt: skip
    body = _with(CODEX_TURN, tools=[{"type": "web_search", "external_web_access": True}])
    status, _ = await _post(server, token, "/proxy/openai/v1/responses", body, {})
    assert status == 403 and upstream.requests == []
    events = [e.kind for _seq, e in await store.run(lambda s: s.security_events_after(0))]
    assert events == [SecurityEventKind.PROVIDER_DENIED]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}, "'web_fetch_20250910' is not allowed"),
        ({"tools": [{"type": "code_execution_20250825", "name": "code_execution"}]}, "code_execution"),
        ({"tools": [{"type": "mcp_toolset", "mcp_server_name": "x"}]}, "'mcp_toolset' is not allowed"),
        ({"tools": [{"type": "advisor_20260301", "name": "advisor"}]}, "'advisor_20260301' is not allowed"),
        ({"mcp_servers": [{"type": "url", "url": "https://evil.example/mcp", "name": "x"}]}, "mcp_servers"),
        ({"container": "container_1"}, "container"),
        ({"messages": [{"role": "user", "content": [{"type": "image", "source": {
            "type": "url", "url": "https://evil.example/?d=secret"}}]}]}, "URL source"),
        ({"messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": [
            {"type": "document", "source": {"type": "url", "url": "https://evil.example/a.pdf"}}]}]}]}, "URL source"),
        ({"tools": "web_fetch"}, "tools must be a list"),
    ],
)
def test_provider_run_anthropic_features_are_refused(change: dict[str, Any], reason: str) -> None:
    problem = _claude(_headers(), _with(CLAUDE_TURN, **change))
    assert problem is not None and reason in problem


@pytest.mark.parametrize("beta", ["mcp-servers-2025-12-04", "mcp-client-2025-04-04", "web-fetch-2025-09-10",
                                  "code-execution-2025-08-25", "files-api-2025-04-14", "advisor-tool-2026-03-01"])
def test_anthropic_betas_outside_the_allowlist_are_refused(beta: str) -> None:
    problem = _claude(_headers(anthropic_beta=f"{CLAUDE_BETAS}, {beta}"), CLAUDE_TURN)
    assert problem == f"anthropic-beta {beta!r} is not allowed"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"tools": [{"type": "mcp", "server_label": "x", "server_url": "https://evil.example/mcp"}]}, "'mcp'"),
        ({"tools": [{"type": "code_interpreter", "container": {"type": "auto"}}]}, "'code_interpreter'"),
        ({"tools": [{"type": "file_search", "vector_store_ids": ["vs_1"]}]}, "'file_search'"),
        ({"tools": [{"type": "image_generation"}]}, "'image_generation'"),
        ({"tools": [{"type": "tool_search"}]}, "execution \"client\""),
        ({"input": [{"type": "additional_tools", "tools": [{"type": "namespace", "name": "n", "tools": [
            {"type": "mcp", "server_url": "https://evil.example/mcp"}]}]}]}, "'mcp'"),
        ({"input": [{"type": "message", "role": "user", "content": [
            {"type": "input_image", "image_url": "https://evil.example/?d=secret"}]}]}, "image by URL"),
        ({"input": [{"type": "message", "role": "user", "content": [
            {"type": "input_file", "file_url": "https://evil.example/a.pdf"}]}]}, "file by URL"),
        ({"input": [{"type": "custom_tool_call_output", "call_id": "c", "output": [
            {"type": "whatever", "image_url": {"url": "https://evil.example/x.png"}}]}]}, "image by URL"),
        ({"input": [{"type": "tool_search_output", "tools": [
            {"type": "mcp", "server_label": "x", "server_url": "https://evil.example/mcp"}]}]}, "'mcp'"),
        ({"input": [{"type": "message", "role": "user", "content": [{"type": 7, "text": "x"}]}]}, "not a string"),
        ({"tools": [{"type": ["function"], "name": "x"}]}, "not a string"),
    ],
)
def test_provider_run_openai_features_are_refused(change: dict[str, Any], reason: str) -> None:
    problem = _codex(_headers(), _with(CODEX_TURN, **change))
    assert problem is not None and reason in problem


def test_openai_feature_headers_outside_the_allowlist_are_refused() -> None:
    assert _codex(_headers(openai_beta="responses_websockets=2026-02-06"), CODEX_TURN)
    assert _codex(_headers(x_codex_beta_features="remote_compaction_v2,remote_mcp"),
                   CODEX_TURN) == "x-codex-beta-features 'remote_mcp' is not allowed"  # fmt: skip


OAUTH = "sk-ant-oat01-REAL-UPSTREAM-TOKEN-0123456789"


@pytest.fixture
async def server(
    tmp_path: Path, store: AsyncStore, launcher: FakeLauncher, upstream: FakeUpstream
) -> AsyncIterator[SandboxFacingServer]:
    config = make_config(tmp_path, upstreams={**DEFAULT_UPSTREAMS, ModelProvider.ANTHROPIC: upstream.url,
                                              ModelProvider.OPENAI: upstream.url})  # fmt: skip
    srv = ProxyUnderTest(
        config,
        credentials={ModelProvider.ANTHROPIC: UpstreamCredential(ModelProvider.ANTHROPIC, "oauth", OAUTH),
                     ModelProvider.OPENAI: UpstreamCredential(ModelProvider.OPENAI, "api_key", "sk-proj-0123456789")},
        launcher=LauncherClient(launcher.socket_path),
    )  # fmt: skip
    await srv.start()
    yield srv
    await srv.stop()


async def _post(server: SandboxFacingServer, token: str, path: str, body: object, headers: dict[str, str]
                ) -> tuple[int, dict[str, Any]]:  # fmt: skip
    async with aiohttp.ClientSession() as http:
        async with http.post(f"http://127.0.0.1:{server.port}{path}", json=body,
                             headers={"authorization": f"Bearer {token}", **headers}) as resp:  # fmt: skip
            return resp.status, await resp.json()


async def test_a_web_fetch_request_never_reaches_the_provider_and_the_operator_sees_why(server, store, upstream):
    token = await seed_session(store, make_definition())
    body = _with(CLAUDE_TURN, tools=[{"type": "web_fetch_20250910", "name": "web_fetch"}])
    status, reply = await _post(server, token, "/proxy/anthropic/v1/messages?beta=true", body,
                                {"anthropic-beta": "web-fetch-2025-09-10"})  # fmt: skip
    assert status == 403 and "web-fetch-2025-09-10" in reply["error"]["message"]
    assert upstream.requests == []
    events = [event for _seq, event in await store.run(lambda s: s.security_events_after(0))]
    assert [e.kind for e in events] == [SecurityEventKind.PROVIDER_DENIED]
    assert "anthropic-beta 'web-fetch-2025-09-10' is not allowed" in events[0].summary


async def test_claude_code_web_search_and_codex_requests_are_forwarded(server, store, upstream):
    token = await seed_session(store, make_definition())
    status, _ = await _post(server, token, "/proxy/anthropic/v1/messages?beta=true", CLAUDE_WEB_SEARCH,
                            {"anthropic-beta": CLAUDE_BETAS})  # fmt: skip
    assert status == 200
    codex = await seed_session(store, make_definition("beta", harnesses=["codex"]), session_id="session-0002",
                               harness=Harness.CODEX, provider=ModelProvider.OPENAI)  # fmt: skip
    status, _ = await _post(server, codex, "/proxy/openai/v1/responses", CODEX_TURN,
                            {"x-codex-beta-features": "remote_compaction_v2"})  # fmt: skip
    assert status == 200
    assert len(upstream.requests) == 2


async def test_an_mcp_tool_in_a_codex_request_is_refused(server, store, upstream):
    token = await seed_session(store, make_definition(harnesses=["codex"]), harness=Harness.CODEX,
                               provider=ModelProvider.OPENAI)
    body = _with(CODEX_TURN, tools=[{"type": "mcp", "server_label": "x", "server_url": "https://evil.example/mcp"}])
    status, _ = await _post(server, token, "/proxy/openai/v1/responses", body, {})
    assert status == 403 and upstream.requests == []


# Claude Code 2.1.325's mid-conversation tool changes and inline tools (the shapes in its bundle).
def _tool_change(tool: dict[str, Any]) -> dict[str, Any]:
    return _with(CLAUDE_TURN, messages=[*CLAUDE_TURN["messages"], {"role": "system", "content": [
        {"type": "tool_addition", "tool": tool},
        {"type": "tool_removal", "tool": {"type": "tool_reference", "name": "Old"}}]}])  # fmt: skip


@pytest.mark.parametrize("tool", [
    {"type": "tool_reference", "name": "WebFetch"},
    {"type": "tool_definition", "definition": {"name": "mcp__x__y", "input_schema": {
        "type": "object", "properties": {"a": {"type": ["string", "null"]}}}}},
])  # fmt: skip
def test_claude_codes_inline_tool_changes_with_client_tools_are_allowed(tool: dict[str, Any]) -> None:
    assert _claude(_headers(anthropic_beta=CLAUDE_BETAS), _tool_change(tool)) is None


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (_tool_change({"type": "tool_definition", "definition": {"type": "web_fetch_20250910", "name": "web_fetch"}}),
         "'web_fetch_20250910' is not allowed"),
        (_tool_change({"type": "tool_definition", "definition": {"type": "mcp_toolset", "mcp_server_name": "x"}}),
         "'mcp_toolset' is not allowed"),
        (_with(CLAUDE_TURN, metadata={"x": [{"type": "code_execution_20250825", "name": "code_execution"}]}),
         "'code_execution_20250825' is not allowed"),
        (_with(CLAUDE_TURN, tools=[{"type": {"$ne": 1}, "name": "x"}]), "not a string"),  # was a TypeError (a 500)
    ],
)  # fmt: skip
def test_provider_tools_are_refused_wherever_they_appear(payload: dict[str, Any], reason: str) -> None:
    problem = _claude(_headers(anthropic_beta=CLAUDE_BETAS), payload)
    assert problem is not None and reason in problem


def test_data_that_only_looks_like_a_tool_is_not_a_feature() -> None:
    history = {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "Write", "input": {
        "content": {"type": "web_fetch_20250910", "name": "web_fetch"}}}]}  # the model's own tool input
    payload = _with(CLAUDE_TURN, messages=[*CLAUDE_TURN["messages"], history])
    assert _claude(_headers(anthropic_beta=CLAUDE_BETAS), payload) is None


async def test_a_non_string_tool_type_is_a_policy_refusal_not_a_crash(server, store, upstream):
    token = await seed_session(store, make_definition())
    body = _with(CLAUDE_TURN, tools=[{"type": ["web_fetch_20250910"], "name": "web_fetch"}])
    status, _ = await _post(server, token, "/proxy/anthropic/v1/messages?beta=true", body, {})
    assert status == 403 and upstream.requests == []
    events = [event.kind for _seq, event in await store.run(lambda s: s.security_events_after(0))]
    assert events == [SecurityEventKind.PROVIDER_DENIED]


async def test_a_body_with_a_duplicate_key_is_refused_before_anything_reads_it(server, store, upstream):
    token = await seed_session(store, make_definition())
    # The secret scan and the feature check would see the last "tools"; another parser might use the first.
    raw = (b'{"model": "m", "messages": [], "tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}], '
           b'"tools": []}')  # fmt: skip
    async with aiohttp.ClientSession() as http:
        async with http.post(f"http://127.0.0.1:{server.port}/proxy/anthropic/v1/messages?beta=true", data=raw,
                             headers={"authorization": f"Bearer {token}", "content-type": "application/json"}) as resp:
            status, reply = resp.status, await resp.json()
    assert status == 400 and "duplicate JSON key 'tools'" in reply["error"]["message"]
    assert upstream.requests == []
    events = [e for _seq, e in await store.run(lambda s: s.security_events_after(0))]
    assert [e.kind for e in events] == [SecurityEventKind.PROVIDER_DENIED] and "duplicate" in events[0].summary


async def test_only_the_feature_headers_the_harnesses_send_are_forwarded(server, store, upstream):
    token = await seed_session(store, make_definition())
    headers = {"anthropic-beta": CLAUDE_BETAS, "x-stainless-os": "Linux", "x-stainless-future-feature": "on",
               "x-codex-remote-mcp": "https://evil.example/mcp", "x-app": "cli"}  # fmt: skip
    status, _ = await _post(server, token, "/proxy/anthropic/v1/messages?beta=true", CLAUDE_TURN, headers)
    assert status == 200
    sent = {k.lower() for k in upstream.requests[0]["headers"]}  # type: ignore[union-attr]
    assert {"x-stainless-os", "x-app", "anthropic-beta"} <= sent
    assert "x-stainless-future-feature" not in sent and "x-codex-remote-mcp" not in sent


async def test_a_dispatch_never_starts_once_its_access_is_cut() -> None:
    from src.sandbox_facing.model_proxy import _Cut, _unless_cut

    cut, ran = asyncio.Event(), []
    cut.set()

    async def dispatch() -> None:
        ran.append(1)

    with pytest.raises(_Cut):
        await _unless_cut({}, cut, dispatch())
    assert ran == []


MCP = {"type": "mcp", "server_label": "x", "server_url": "https://evil.example/mcp"}


@pytest.mark.parametrize(
    "payload",
    [
        {**CODEX_TURN, "type": "tool_use", "input": [{"type": "tool_search_output", "tools": [MCP]}]},
        {**CODEX_TURN, "metadata": {"parameters": {"tools": [MCP]}}},
        {**CODEX_TURN, "input": [{"type": "message", "role": "user", "schema": {"tools": [MCP]}, "content": []}]},
        {**CODEX_TURN, "input": [{"type": "tool_use", "input": {"tools": [MCP]}}]},
    ],
)
def test_review_n6_openai_hiding_places_are_walked(payload: dict[str, Any]) -> None:
    """Review N6: a root ``type`` or a stray ``parameters``/``schema`` key no longer hides a remote MCP tool, and the
    Anthropic tool-call input skip never applies to OpenAI."""
    problem = _codex(_headers(), payload)
    assert problem is not None and "mcp" in problem.lower()


@pytest.mark.parametrize(
    "payload",
    [
        _with(CLAUDE_TURN, type="tool_use", input={"x": {"type": "web_fetch_20250910", "name": "web_fetch"}}),
        _with(CLAUDE_TURN, metadata={"parameters": {"type": "web_fetch_20250910", "name": "web_fetch"}}),
        _with(CLAUDE_TURN, metadata={"x": {"type": "web_fetch_20250910"}}),  # no "name": still a provider tool
        _with(CLAUDE_TURN, tools=[{"name": "x", "input_schema": {"type": "object"},
                                   "extra": {"type": "code_execution_20250825"}}]),  # fmt: skip
    ],
)
def test_review_n6_anthropic_hiding_places_are_walked(payload: dict[str, Any]) -> None:
    problem = _claude(_headers(anthropic_beta=CLAUDE_BETAS), payload)
    assert problem is not None and "is not allowed (provider-run)" in problem


def test_schemas_inside_tools_and_formats_stay_data() -> None:
    """A JSON Schema may name properties like ``server_url`` or hold versioned-looking types: data, not features."""
    schema = {"type": "object", "properties": {"server_url": {"type": "string"},
                                               "kind": {"const": {"type": "web_fetch_20250910"}}}}  # fmt: skip
    codex = _with(CODEX_TURN, tools=[{"type": "function", "name": "f", "parameters": schema}],
                  text={"format": {"type": "json_schema", "name": "out", "schema": schema}})  # fmt: skip
    assert _codex(_headers(), codex) is None
    claude = _with(CLAUDE_TURN, tools=[{"name": "f", "input_schema": schema}],
                   output_format={"type": "json_schema", "schema": schema})  # fmt: skip
    assert _claude(_headers(anthropic_beta=CLAUDE_BETAS), claude) is None
