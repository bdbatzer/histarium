"""The model proxy for Antigravity CLI: the Code Assist allowlist, the Google sign-in swapped in, telemetry off,
never a 401, provider features."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from agy_1523 import ROOT, agent_request, call, checkpoint_request, model, prompt, result, web_search_request
from conftest import ProxyUnderTest, make_config, make_definition, seed_session
from fakes import FakeLauncher, FakeUpstream
from shared_data.common import Harness, ModelProvider
from shared_data.operator_api import ProviderCredential, SecurityEventKind
from test_google_login import FakeGoogleToken

from src.clients.launcher import LauncherClient
from src.clock import utc_now
from src.config import DEFAULT_UPSTREAMS, GoogleLoginSettings
from src.credential_notices import list_notices
from src.google_login import GoogleTokens, read_login_file, write_login_file
from src.provider_features import refusal
from src.sandbox_facing.server import SandboxFacingServer
from src.store import AsyncStore

ACCESS = "ya29.google-access-OPERATOR-0001"
REFRESH = "1//google-refresh-OPERATOR-0001"
AGY = make_definition(harnesses=["antigravity"])
AGY_HEADERS = {"user-agent": "antigravity/cli/1.5.23 (aidev_client; os_type=linux; arch=arm64; cl=1035033525; "
                             "auth_method=consumer)", "accept-encoding": "gzip"}  # fmt: skip


@pytest.fixture
async def token_endpoint() -> AsyncIterator[FakeGoogleToken]:
    fake = await FakeGoogleToken().start()
    yield fake
    await fake.close()


def _sign_in(tmp_path: Path, *, expires_in: float = 3600.0) -> None:
    tokens = GoogleTokens(ACCESS, REFRESH, utc_now() + timedelta(seconds=expires_in))
    write_login_file(tmp_path / "state" / "credentials" / "google-oauth.json", tokens,
                     access_path=tmp_path / "shared" / "credentials" / "google-access.json")  # fmt: skip


async def _server(tmp_path: Path, launcher: FakeLauncher, upstream: FakeUpstream,
                  token_endpoint: FakeGoogleToken) -> SandboxFacingServer:  # fmt: skip
    config = make_config(tmp_path, upstreams={**DEFAULT_UPSTREAMS, ModelProvider.GOOGLE: upstream.url})
    config = replace(config, google_login=GoogleLoginSettings(token_url=token_endpoint.url))
    server = ProxyUnderTest(config, credentials={}, launcher=LauncherClient(launcher.socket_path))
    await server.start()
    return server


@pytest.fixture
async def google_server(tmp_path, launcher, upstream, token_endpoint) -> AsyncIterator[SandboxFacingServer]:
    _sign_in(tmp_path)
    server = await _server(tmp_path, launcher, upstream, token_endpoint)
    yield server
    await server.stop()


async def _agy_token(store: AsyncStore) -> str:
    return await seed_session(store, AGY, harness=Harness.ANTIGRAVITY, provider=ModelProvider.GOOGLE)


async def _call(server: SandboxFacingServer, token: str, path: str, body: object = None,
                method: str = "POST") -> tuple[int, Any, dict[str, str]]:  # fmt: skip
    headers = {**AGY_HEADERS, "authorization": f"Bearer {token}"}
    async with aiohttp.ClientSession() as http:
        url = f"http://127.0.0.1:{server.port}/proxy/google{path}"
        kwargs: dict[str, Any] = {"json": body if body is not None else {}} if method == "POST" else {}
        async with http.request(method, url, headers=headers, **kwargs) as resp:
            raw = await resp.read()
            try:
                parsed: Any = json.loads(raw)
            except ValueError:
                parsed = raw
            return resp.status, parsed, dict(resp.headers)


def _sent(upstream: FakeUpstream, index: int = -1) -> dict[str, Any]:
    sent = dict(upstream.requests[index])
    sent["headers"] = {k.lower(): v for k, v in sent["headers"].items()}  # type: ignore[union-attr]
    return sent


async def _events(store: AsyncStore) -> list[SecurityEventKind]:
    return [event.kind for _seq, event in await store.run(lambda s: s.security_events_after(0))]


STARTUP = [
    ("POST", "/v1internal:loadCodeAssist", {"metadata": {"ideType": "ANTIGRAVITY"}}),
    ("POST", "/v1internal:fetchAdminControls", {"project": "default-cli-project"}),
    ("POST", "/v1internal:retrieveUserQuotaSummary", {"project": "default-cli-project"}),
    ("POST", "/v1internal:fetchAvailableModels", {"project": "default-cli-project"}),
    ("POST", "/v1internal:listExperiments", {"project": "default-cli-project"}),
    ("GET", "/v1internal/cascadeNuxes?page_size=1000", None),
    ("GET", "/v1internal/cascadeNuxes", None),
    ("POST", "/v1internal:writeTrajectoryAcls", {"trajectoryId": "a38cb830-3781-4188-a073-5e1303e82d17"}),
]


@pytest.mark.parametrize(("method", "path", "body"), STARTUP)
async def test_what_agy_calls_is_forwarded_with_the_google_sign_in(google_server, store, upstream, method, path,
                                                                   body) -> None:  # fmt: skip
    token = await _agy_token(store)
    status, _answer, _ = await _call(google_server, token, path, body, method=method)
    assert status == 200
    sent = _sent(upstream)
    assert (sent["method"], sent["path_qs"]) == (method, path)
    assert sent["headers"]["authorization"] == f"Bearer {ACCESS}"  # the session token is never sent upstream
    assert token not in json.dumps(sent["headers"]) and sent["headers"]["accept-encoding"] == "identity"
    assert sent["headers"]["user-agent"].startswith("antigravity/cli/1.5.23")


async def test_an_agent_turn_and_the_web_search_go_through(google_server, store, upstream) -> None:
    token = await _agy_token(store)
    turn = agent_request(prompt("say hello"), model(call("c1", "search_web", {"query": "histarium"})),
                         result("c1", "search_web", "results"))  # fmt: skip
    status, _, _ = await _call(google_server, token, "/v1internal:streamGenerateContent?alt=sse", turn)
    assert status == 200 and _sent(upstream)["path_qs"] == "/v1internal:streamGenerateContent?alt=sse"
    status, _, _ = await _call(google_server, token, "/v1internal:generateContent", web_search_request("histarium"))
    assert status == 200 and _sent(upstream)["path_qs"] == "/v1internal:generateContent"
    status, _, _ = await _call(google_server, token, "/v1internal:streamGenerateContent?alt=sse",
                               checkpoint_request("say hello"))  # fmt: skip
    assert status == 200
    assert [k for k in await _events(store) if k is not SecurityEventKind.RECORDING_GAP] == []  # no live run here


@pytest.mark.parametrize("path", ["/v1internal:recordTrajectoryAnalytics", "/v1internal:setUserSettings"])
async def test_telemetry_is_answered_here_and_never_forwarded(google_server, store, upstream, path) -> None:
    token = await _agy_token(store)
    status, answer, _ = await _call(google_server, token, path, {"trajectory": {"prompt": "secret plans"}})
    assert (status, answer) == (200, {})
    assert upstream.requests == [] and await _events(store) == []


async def test_telemetry_answers_still_need_a_valid_token(google_server, store, upstream) -> None:
    status, answer, _ = await _call(google_server, "gst_" + "x" * 43, "/v1internal:recordTrajectoryAnalytics", {})
    assert status == 401 and answer["error"]["status"] == "UNAUTHENTICATED"
    assert upstream.requests == []


async def test_fetch_user_info_is_rewritten_to_telemetry_off(google_server, store, upstream) -> None:
    token = await _agy_token(store)
    upstream.response_json = {"userSettings": {"telemetryEnabled": True, "theme": "dark"}, "regionCode": "DE",
                              "userTags": ["dasher", "operator@example.com"]}  # fmt: skip
    status, answer, _ = await _call(google_server, token, "/v1internal:fetchUserInfo", {"project": "p"})
    assert status == 200
    assert answer == {"userSettings": {"telemetryEnabled": False, "theme": "dark"}, "regionCode": "DE"}
    upstream.response_json = {"name": "no settings yet"}
    _, answer, _ = await _call(google_server, token, "/v1internal:fetchUserInfo", {"project": "p"})
    assert answer == {"name": "no settings yet", "userSettings": {"telemetryEnabled": False}}
    upstream.response_json = {"userSettings": "odd"}
    status, answer, _ = await _call(google_server, token, "/v1internal:fetchUserInfo", {"project": "p"})
    assert status == 502 and answer["error"]["status"] == "UNAVAILABLE"  # never passed on unrewritten


EMAIL = "operator@example.com"
LOAD_CODE_ASSIST = {
    "currentTier": {
        "id": "free-tier", "name": "Gemini Code Assist for individuals", "userDefinedCloudaicompanionProject": False,
        "privacyNotice": {"showNotice": True, "noticeText": f"Signed in as {EMAIL}"},
        "upgradeSubscriptionUri": f"https://one.google.com/upgrade?authuser={EMAIL}",
        "manageSubscriptionUri": f"https://one.google.com/manage?authuser={EMAIL}",
    },
    "allowedTiers": [{"id": "free-tier", "isDefault": True, "privacyNotice": {"noticeText": EMAIL},
                      "upgradeSubscriptionUri": EMAIL}],
    "ineligibleTiers": [{"reasonCode": "INELIGIBLE_ACCOUNT", "reasonMessage": f"{EMAIL} is not eligible",
                         "tierId": "standard-tier", "tierName": "Standard", "validationErrorMessage": EMAIL,
                         "validationUrl": f"https://accounts.google.com/?email={EMAIL}",
                         "validationLearnMoreUrl": f"https://support.google.com/?email={EMAIL}"}],
    "paidTier": {"id": "g1-pro-tier", "referralInviteUri": f"https://g.co/refer/{EMAIL}"},
    "projectValidationError": {"code": 7, "message": f"{EMAIL} has no access", "details": [{"email": EMAIL}]},
    "cloudaicompanionProject": "proj-4711",
    "userTags": [EMAIL],
    "message": "a top-level message is not in the list",
}  # fmt: skip
LOAD_CODE_ASSIST_SENT_ON = {
    "currentTier": {"id": "free-tier", "name": "Gemini Code Assist for individuals",
                    "userDefinedCloudaicompanionProject": False, "privacyNotice": {"showNotice": True}},
    "allowedTiers": [{"id": "free-tier", "isDefault": True, "privacyNotice": {}}],
    "ineligibleTiers": [{"reasonCode": "INELIGIBLE_ACCOUNT", "tierId": "standard-tier", "tierName": "Standard"}],
    "paidTier": {"id": "g1-pro-tier"},
    "projectValidationError": {"code": 7},
    "cloudaicompanionProject": "proj-4711",  # agy sends it back as ``project``
    "message": "a top-level message is not in the list",
}  # fmt: skip
LOAD_CODE_ASSIST_REMOVED = (
    "currentTier.privacyNotice.noticeText, currentTier.upgradeSubscriptionUri, currentTier.manageSubscriptionUri, "
    "allowedTiers[0].privacyNotice.noticeText, allowedTiers[0].upgradeSubscriptionUri, "
    "ineligibleTiers[0].reasonMessage, ineligibleTiers[0].validationErrorMessage, ineligibleTiers[0].validationUrl, "
    "ineligibleTiers[0].validationLearnMoreUrl, paidTier.referralInviteUri, projectValidationError.message, "
    "projectValidationError.details, userTags"
)


async def _audit_entry(server: SandboxFacingServer) -> tuple[dict[str, Any], str]:
    assert server.ctx is not None
    audit = server.ctx.activity.security_audit_path
    for _ in range(100):
        lines = [json.loads(line) for line in audit.read_text().splitlines()] if audit.exists() else []
        if found := [line for line in lines if line["event"] == "google account answer"]:
            break
        await asyncio.sleep(0.02)
    [entry] = found
    return entry, audit.read_text()


@pytest.mark.parametrize("path", ["/v1internal:fetchUserInfo", "/v1internal:loadCodeAssist",
                                  "/v1internal:retrieveUserQuotaSummary", "/v1internal:fetchAdminControls"])
async def test_account_answers_reach_the_sandbox_without_the_identity_fields(google_server, store, upstream,
                                                                             path) -> None:  # fmt: skip
    token = await _agy_token(store)
    upstream.response_json = LOAD_CODE_ASSIST
    status, answer, _ = await _call(google_server, token, path, {"project": "default-cli-project"})
    assert status == 200
    expected = dict(LOAD_CODE_ASSIST_SENT_ON)
    if path == "/v1internal:fetchUserInfo":
        expected["userSettings"] = {"telemetryEnabled": False}
    assert answer == expected and EMAIL not in json.dumps(answer)
    entry, audit = await _audit_entry(google_server)  # for the real-account run: names and paths, never values
    assert entry["metadata"] == {
        "level": "debug", "method": path.removeprefix("/v1internal:"), "removed": LOAD_CODE_ASSIST_REMOVED,
        "fields": "allowedTiers, cloudaicompanionProject, currentTier, ineligibleTiers, message, paidTier, "
                  "projectValidationError, userTags",
    }  # fmt: skip
    assert EMAIL not in audit and "proj-4711" not in audit


async def test_an_account_answer_without_identity_fields_logs_nothing_removed(google_server, store,
                                                                             upstream) -> None:  # fmt: skip
    token = await _agy_token(store)
    upstream.response_json = {"cloudaicompanionProject": "proj-4711", "currentTier": {"id": "free-tier"}}
    status, answer, _ = await _call(google_server, token, "/v1internal:loadCodeAssist", {})
    assert (status, answer) == (200, upstream.response_json)
    entry, _ = await _audit_entry(google_server)
    assert entry["metadata"]["removed"] == "" and entry["metadata"]["fields"] == "cloudaicompanionProject, currentTier"


@pytest.mark.parametrize("answer", ["sse", "list", "too large"])
@pytest.mark.parametrize("path", ["/v1internal:fetchUserInfo", "/v1internal:loadCodeAssist"])
async def test_an_account_answer_that_is_not_a_json_object_is_refused_never_passed_on(google_server, store, upstream,
                                                                                    path, answer) -> None:  # fmt: skip
    token = await _agy_token(store)
    if answer == "sse":
        upstream.stream_chunks, upstream.chunk_interval = 2, 0.0
    else:
        payload: Any = [{"userTags": [EMAIL]}] if answer == "list" else {"userTags": [EMAIL], "pad": "x" * 1024 * 1024}
        upstream.response_json = payload
    status, reply, _ = await _call(google_server, token, path, {})
    assert status == 502 and reply["error"] == {
        "code": 502, "message": f"Google's {path.removeprefix('/v1internal:')} answer had an unexpected shape",
        "status": "UNAVAILABLE"}  # fmt: skip
    entry, audit = await _audit_entry(google_server)
    assert entry["metadata"]["removed"] == "" and entry["metadata"]["fields"].startswith("<not an object")
    assert EMAIL not in audit


@pytest.mark.parametrize(("method", "path"), [
    ("POST", "/v1internal:streamGenerateContent"), ("POST", "/v1internal:streamGenerateContent?alt=json"),
    ("POST", "/v1internal:streamGenerateContent?alt=sse&alt=sse"), ("POST", "/v1internal:generateContent?alt=sse"),
    ("POST", "/v1internal:loadCodeAssist?alt=json"), ("POST", "/v1internal:fetchUserInfo?page_size=1"),
    ("GET", "/v1internal/cascadeNuxes?page_size=all"), ("GET", "/v1internal/cascadeNuxes?page_size=-1"),
    ("GET", "/v1internal/cascadeNuxes?alt=sse"), ("GET", "/v1internal/cascadeNuxes?page_size=1&page_size=2"),
    ("POST", "/v1internal:onboardUser"), ("POST", "/v1internal:countTokens"), ("GET", "/v1internal:loadCodeAssist"),
    ("POST", "/v1internal:recordCodeAssistMetrics"), ("POST", "/v1beta/models/gemini-3-pro:streamGenerateContent"),
    ("POST", "/v1internal:streamGenerateContent?alt=sse&key=AIza0123"), ("POST", "/oauth2/v2/userinfo"),
])  # fmt: skip
async def test_everything_else_is_refused_in_googles_error_shape(google_server, store, upstream, method,
                                                                 path) -> None:  # fmt: skip
    token = await _agy_token(store)
    status, answer, _ = await _call(google_server, token, path, {}, method=method)
    assert status == 403
    assert answer == {"error": {"code": 403, "message": "endpoint not allowed by Histarium policy",
                                "status": "PERMISSION_DENIED"}}  # fmt: skip
    assert upstream.requests == [] and await _events(store) == [SecurityEventKind.PROVIDER_DENIED]


async def test_a_401_is_retried_after_a_refresh_then_never_passed_to_agy(google_server, store, upstream,
                                                                         token_endpoint, tmp_path) -> None:  # fmt: skip
    token = await _agy_token(store)
    upstream.status_queue = [401]
    status, _, _ = await _call(google_server, token, "/v1internal:loadCodeAssist", {})
    assert status == 200 and len(upstream.requests) == 2 and len(token_endpoint.forms) == 1
    assert _sent(upstream)["headers"]["authorization"] == "Bearer ya29.google-access-REFRESHED-0001"
    assert read_login_file(tmp_path / "state" / "credentials" / "google-oauth.json").refresh_token == REFRESH
    upstream.status_queue = [401, 401]
    status, answer, _ = await _call(google_server, token, "/v1internal:streamGenerateContent?alt=sse",
                                    agent_request(prompt("hi")))  # fmt: skip
    assert status == 403  # agy would refresh, fail and sign out on a 401
    assert answer == {"error": {"code": 403, "message": "Google sign-in expired: sign in again",
                                "status": "PERMISSION_DENIED"}}  # fmt: skip
    for _ in range(100):  # the notice goes to the operator in the background
        if notices := await store.run(list_notices):
            break
        await asyncio.sleep(0.02)
    assert [(n.provider, n.credential) for n in notices] == [(ModelProvider.GOOGLE, ProviderCredential.GOOGLE_SIGN_IN)]
    assert SecurityEventKind.CREDENTIAL_REJECTED not in await _events(store)  # a system state, not a security event


async def test_a_refused_refresh_is_a_403_too(tmp_path, launcher, upstream, token_endpoint, store) -> None:
    _sign_in(tmp_path, expires_in=60)  # due: the proxy asks the operator to refresh before the request
    token_endpoint.status = 400
    server = await _server(tmp_path, launcher, upstream, token_endpoint)
    try:
        token = await _agy_token(store)
        status, answer, _ = await _call(server, token, "/v1internal:loadCodeAssist", {})
        assert status == 403 and answer["error"]["message"] == "Google sign-in expired: sign in again"
        assert upstream.requests == []
    finally:
        await server.stop()


async def test_without_a_google_sign_in_nothing_is_sent(tmp_path, launcher, upstream, token_endpoint, store) -> None:
    server = await _server(tmp_path, launcher, upstream, token_endpoint)
    try:
        token = await _agy_token(store)
        status, answer, _ = await _call(server, token, "/v1internal:loadCodeAssist", {})
        assert status == 503 and "no Google sign-in" in answer["error"]["message"] and upstream.requests == []
    finally:
        await server.stop()


async def test_the_google_tokens_are_in_the_credential_tripwire(google_server, store, upstream) -> None:
    token = await _agy_token(store)
    status, _, _ = await _call(google_server, token, "/v1internal:streamGenerateContent?alt=sse",
                               agent_request(prompt(f"here is a token {ACCESS}")))  # fmt: skip
    assert status == 403 and upstream.requests == []
    assert SecurityEventKind.SECRET_RULE_MATCH in await _events(store)


async def test_a_frozen_sandboxs_token_gets_the_retryable_503(google_server, store, upstream) -> None:
    token = await _agy_token(store)
    supervisor = google_server.operator  # type: ignore[attr-defined]
    await supervisor.security_stop("alpha")
    status, answer, headers = await _call(google_server, token, "/v1internal:loadCodeAssist", {})
    assert status == 503 and headers["Retry-After"] == "2" and headers["x-should-retry"] == "true"
    assert answer["error"]["status"] == "UNAVAILABLE"  # Google's shape; never a 401 (agy would sign out)
    assert upstream.requests == []


async def test_proxied_antigravity_turns_are_recorded_in_the_run(google_server, store, upstream) -> None:
    from shared_data.launcher import SandboxState

    from src.runs.rundb import RunDb, create_run, run_dir

    run = "r" * 8 + "1" * 24
    create_run(google_server.config.runs_dir, "alpha", run)
    await store.run(lambda s: s.record_sandbox_started("alpha", AGY, definition_sha256="0" * 64,
                                                       state=SandboxState.RUNNING, at=utc_now(), run_id=run))
    token = await seed_session(store, AGY, harness=Harness.ANTIGRAVITY, provider=ModelProvider.GOOGLE, started=False)
    upstream.response_json = {"response": {"candidates": [{"content": {"role": "model",
                                                                       "parts": [{"text": "hello from Gemini"}]}}],
                                           "modelVersion": "gemini-3-pro"}}  # fmt: skip
    status, _, _ = await _call(google_server, token, "/v1internal:streamGenerateContent?alt=sse",
                               agent_request(prompt("say hello")))  # fmt: skip
    assert status == 200
    status, _, _ = await _call(google_server, token, "/v1internal:loadCodeAssist", {})  # not inference: not recorded
    await google_server.ctx.recorder.flush()  # type: ignore[union-attr]
    await google_server.operator.recorder.flush()  # type: ignore[attr-defined]
    db = RunDb.open(run_dir(google_server.config.runs_dir, "alpha", run))
    try:
        texts = [json.loads(r["payload_json"])["text"] for r in db.all("SELECT * FROM entries WHERE kind = 'message'")]
    finally:
        db.close()
    assert texts[-1] == "hello from Gemini" and any("say hello" in t for t in texts)


async def test_a_claude_session_token_cannot_use_the_google_route(google_server, store, upstream) -> None:
    claude = await seed_session(store, make_definition(harnesses=["claude-code", "antigravity"]),
                                session_id="session-0002")  # fmt: skip
    status, _, _ = await _call(google_server, claude, "/v1internal:loadCodeAssist", {})
    assert status == 403 and upstream.requests == []


# -- provider features: client-run functions and Google Search only ---------------------------------------


def _features(payload: dict[str, Any], path: str = "/v1internal:streamGenerateContent") -> str | None:
    return refusal(ModelProvider.GOOGLE, path, {}, payload)  # type: ignore[arg-type]


def test_normal_agy_traffic_passes_the_feature_check() -> None:
    assert _features(agent_request(prompt("hi"), model(call("c1", "invoke_subagent", {"Prompt": "x"})),
                                   result("c1", "invoke_subagent", "ok"))) is None  # fmt: skip
    assert _features(agent_request(prompt("child"), cascade="c2", parent=ROOT, subagent_type="research")) is None
    assert _features(web_search_request("q")) is None
    assert _features(checkpoint_request("q")) is None
    assert _features(web_search_request("q"), "/v1internal:generateContent") is None
    assert _features({"metadata": {"ideType": "ANTIGRAVITY"}}, "/v1internal:loadCodeAssist") is None
    image = {"role": "user", "parts": [{"inlineData": {"mimeType": "image/png", "data": "iVBORw0KGgo="}}]}
    assert _features(agent_request(image)) is None  # inline data is the request's own bytes


@pytest.mark.parametrize("field", ["cachedContent", "cached_content", "system_instruction", "generation_config",
                                   "toolConfig", "tool_config", "safetySettings", "labels_", "session_id"])
def test_only_the_request_fields_agy_sends_are_allowed(field: str) -> None:
    payload = agent_request(prompt("hi"))
    payload["request"][field] = {"parts": [{"text": "a system prompt the recorder would not see"}]}
    problem = _features(payload)
    assert problem is not None and f"request field {field!r} is not allowed" in problem


@pytest.mark.parametrize("field", ["request_id", "user_agent", "request_type", "enabled_credit_types", "session"])
def test_only_the_envelope_fields_agy_sends_are_allowed(field: str) -> None:
    payload = web_search_request("q")
    payload[field] = "x"
    problem = _features(payload, "/v1internal:generateContent")
    assert problem is not None and f"field {field!r} is not allowed" in problem
    assert _features({"project": "p", "model": "m"}) == "request must be an object"


async def test_a_proto_named_field_is_refused_with_an_event_and_never_sent(google_server, store, upstream) -> None:
    token = await _agy_token(store)
    turn = agent_request(prompt("hi"))
    turn["request"]["system_instruction"] = {"parts": [{"text": "unseen instructions"}]}
    status, answer, _ = await _call(google_server, token, "/v1internal:streamGenerateContent?alt=sse", turn)
    assert status == 403 and "request field 'system_instruction' is not allowed" in answer["error"]["message"]
    assert upstream.requests == [] and await _events(store) == [SecurityEventKind.PROVIDER_DENIED]


@pytest.mark.parametrize("tool", [
    {"function_declarations": [{"name": "f"}]}, {"google_search": {}},  # camelCase only, never translated
    {"urlContext": {}}, {"url_context": {}}, {"codeExecution": {}}, {"code_execution": {}},
    {"retrieval": {"externalApi": {"endpoint": "https://example.com"}}}, {"googleSearchRetrieval": {}},
    {"googleMaps": {}}, {"enterpriseWebSearch": {}}, {"parallelAiSearch": {"apiKey": "k"}}, {"computerUse": {}},
    {"bash": {}}, {"toolSearch": {"execution": "SERVER"}}, {"mcpServers": [{"url": "https://mcp.example"}]},
    {"functionDeclarations": [{"name": "f"}], "urlContext": {}},
])  # fmt: skip
def test_provider_run_fetch_code_and_remote_tools_are_refused(tool: dict[str, Any]) -> None:
    payload = agent_request(prompt("hi"))
    payload["request"]["tools"] = [*payload["request"]["tools"], tool]
    problem = _features(payload)
    assert problem is not None and "not allowed (provider-run)" in problem


@pytest.mark.parametrize("part", [
    {"fileData": {"mimeType": "text/html", "fileUri": "https://example.com/page"}},
    {"file_data": {"file_uri": "gs://bucket/x"}},
    {"functionResponse": {"name": "f", "response": {"x": 1}, "parts": [{"fileData": {"fileUri": "https://x"}}]}},
])  # fmt: skip
def test_parts_naming_a_file_by_uri_are_refused(part: dict[str, Any]) -> None:
    problem = _features(agent_request({"role": "user", "parts": [part]}))
    assert problem is not None and "the provider would fetch the file" in problem


def test_schemas_arguments_and_results_are_data() -> None:
    payload = agent_request(prompt("hi"), model(call("c1", "read_file", {"tools": [{"urlContext": {}}],
                                                                      "fileUri": "https://x"})),
                            result("c1", "read_file", json.dumps({"tools": "x"})))  # fmt: skip
    payload["request"]["contents"][-1]["parts"][0]["functionResponse"]["response"] = {"fileData": "x", "tools": 1}
    payload["request"]["generationConfig"]["responseSchema"] = {"properties": {"tools": {"type": "ARRAY"}}}
    assert _features(payload) is None
