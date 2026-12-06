"""Provider status and sign-in from "New session": the checks, the flows, the files, the tripwire, the notices.

A fake provider stands in for auth.openai.com (device code, code exchange, refresh), chatgpt.com (the usage
endpoint), api.openai.com (``/v1/models``), api.anthropic.com (``count_tokens``) and platform.claude.com (the
Claude code exchange). Credentials must never reach the browser, the logs or a sandbox, and a refused
credential is never a security event.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import aiohttp
import pytest
from aiohttp import web
from conftest import (
    MINIMAL_CONFIG,
    OperatorEnv,
    ProxyUnderTest,
    make_config,
    make_definition,
    make_operator_env,
    seed_session,
)
from fakes import FakeLauncher
from shared_data.common import Harness, ModelProvider
from shared_data.operator_api import AccessState, ProviderCredential

from src.anthropic_login import AnthropicLogin, read_anthropic_login, write_anthropic_login
from src.chatgpt_login import ChatGptTokens, read_login_file, write_login_file
from src.clients.launcher import LauncherClient
from src.clock import utc_now
from src.config import (
    DEFAULT_UPSTREAMS,
    AnthropicLoginSettings,
    ChatGptSettings,
    ConfigError,
    ControlPlaneConfig,
    GoogleLoginSettings,
    parse_config,
)
from src.credential_notices import list_notices, record_notice
from src.google_login import GoogleTokens
from src.google_login import read_access_file as read_google_access
from src.google_login import read_login_file as read_google_login
from src.google_login import write_login_file as write_google_login
from src.operator_app.live import live_updates
from src.store import AsyncStore

ACCOUNT = "acct-signed-in-0001"
GOOGLE_ACCESS = "ya29.GOOGLE-ACCESS-SIGNED-IN-0001"
GOOGLE_REFRESH = "1//GOOGLE-REFRESH-SIGNED-IN-0001"
CLAUDE_TOKEN = "sk-ant-oat01-SIGNED-IN-CLAUDE-TOKEN-0001"
API_KEY = "sk-ant-api03-OPERATOR-INSTALLED-KEY-0001"


def jwt(claims: dict[str, Any]) -> str:
    def part(data: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'RS256'})}.{part(claims)}.c2lnbmF0dXJl"


class FakeProvider:
    """Every provider endpoint the status check and the sign-ins use, with switchable answers."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.status: dict[str, int] = {}  # path -> status to answer (default 200)
        self.device_approved = False
        self.rotations = 0
        self.google_refresh_answer: dict[str, Any] | None = None  # override the Google refresh answer
        self.google_code_answer: dict[str, Any] | None = None  # override the Google code exchange answer
        self.runner: web.AppRunner | None = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> FakeProvider:
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self._handle)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        return self

    async def close(self) -> None:
        if self.runner is not None:
            await self.runner.cleanup()

    def paths(self) -> list[str]:
        return [r["path"] for r in self.requests]

    async def _handle(self, request: web.Request) -> web.Response:
        raw = await request.read()
        ctype = request.headers.get("content-type", "")
        body: Any = parse_qs(raw.decode()) if "form" in ctype else (json.loads(raw) if raw else None)
        path = request.path
        self.requests.append({"method": request.method, "path": path, "headers": dict(request.headers), "body": body})
        status = self.status.get(path, 200)
        if status != 200:
            return web.json_response({"error": "refused"}, status=status)
        if path == "/api/accounts/deviceauth/usercode":
            return web.json_response({"device_auth_id": "dev-auth-1", "user_code": "ABCD-1234", "interval": "1"})
        if path == "/api/accounts/deviceauth/token":
            if not self.device_approved:
                return web.json_response({"error": "pending"}, status=403)
            return web.json_response({"authorization_code": "auth-code-1", "code_challenge": "c",
                                      "code_verifier": "device-verifier-1"})  # fmt: skip
        if path == "/oauth/token" and "form" in ctype:
            return web.json_response({
                "access_token": "chatgpt-access-SIGNED-IN-0001",
                "refresh_token": "chatgpt-refresh-SIGNED-IN-0001",
                "id_token": jwt({"https://api.openai.com/auth": {"chatgpt_account_id": ACCOUNT}}),
            })  # fmt: skip
        if path == "/oauth/token":
            self.rotations += 1
            return web.json_response({"access_token": f"chatgpt-access-ROTATED-{self.rotations:04d}",
                                      "refresh_token": f"chatgpt-refresh-ROTATED-{self.rotations:04d}",
                                      "expires_in": 3600})  # fmt: skip
        if path == "/token":  # Google's token endpoint (form-encoded)
            grant = body.get("grant_type", [""])[0]
            if grant == "authorization_code":
                return web.json_response(self.google_code_answer or {
                    "access_token": GOOGLE_ACCESS, "refresh_token": GOOGLE_REFRESH, "expires_in": 3599,
                    "token_type": "Bearer", "scope": "openid"})
            self.rotations += 1
            answer = self.google_refresh_answer or {"access_token": f"ya29.GOOGLE-REFRESHED-{self.rotations:04d}",
                                                    "expires_in": 3599, "token_type": "Bearer"}
            return web.json_response(answer)
        if path == "/v1/oauth/token":
            return web.json_response({"access_token": CLAUDE_TOKEN, "expires_in": 31_536_000, "token_type": "bearer"})
        return web.json_response({"ok": True})


@pytest.fixture
async def fake() -> AsyncIterator[FakeProvider]:
    provider = await FakeProvider().start()
    yield provider
    await provider.close()


def provider_config(tmp_path: Path, fake: FakeProvider, **overrides: Any) -> ControlPlaneConfig:
    config = make_config(tmp_path, upstreams={**DEFAULT_UPSTREAMS, ModelProvider.ANTHROPIC: fake.url,
                                              ModelProvider.OPENAI: fake.url, ModelProvider.GOOGLE: fake.url})
    config = replace(
        config,
        chatgpt=ChatGptSettings(upstream=fake.url + "/backend-api/codex", issuer=fake.url,
                                token_url=fake.url + "/oauth/token", status_url=fake.url + "/backend-api/wham/usage"),
        anthropic_login=AnthropicLoginSettings(authorize_url="https://claude.example/oauth/authorize",
                                               token_url=fake.url + "/v1/oauth/token",
                                               redirect_uri="https://claude.example/oauth/code/callback"),
        google_login=GoogleLoginSettings(authorize_url="https://accounts.example/o/oauth2/v2/auth",
                                         token_url=fake.url + "/token", redirect_uri="https://agy.example/callback"),
    )  # fmt: skip
    return replace(config, **overrides)


@pytest.fixture
async def env(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher, fake: FakeProvider
              ) -> AsyncIterator[OperatorEnv]:  # fmt: skip
    (tmp_path / "credentials").mkdir()
    async with make_operator_env(tmp_path, store, launcher, provider_config(tmp_path, fake)) as operator:
        await operator.enroll()
        yield operator


def _audit(env: OperatorEnv) -> str:
    path = env.config.activity_dir / "operator-audit.jsonl"
    return path.read_text() if path.exists() else ""


async def _status(env: OperatorEnv, provider: str) -> dict[str, Any]:
    response = await env.client.get(f"/api/providers/{provider}/status")
    assert response.status_code == 200, response.text
    return response.json()


async def _security_events(store: AsyncStore) -> Any:
    """Security events other than recording gaps (these tests run sessions without a live run to record into)."""
    events = await store.run(lambda s: s.security_events_after(0))
    return [(seq, e) for seq, e in events if e.kind.value != "recording_gap"]


# -- status ---------------------------------------------------------------------------------------------


async def test_without_a_credential_anthropic_needs_a_claude_sign_in(env, fake):
    status = await _status(env, "anthropic")
    assert status["state"] == "needs_sign_in" and status["credential"] == "none"
    assert status["sign_in"] == "paste_code" and status["reason"] == "not signed in"
    assert fake.requests == []


async def test_a_signed_in_claude_token_is_checked_with_free_token_counting_and_cached(env, fake, store):
    write_anthropic_login(env.config.anthropic_login_path,
                          AnthropicLogin(CLAUDE_TOKEN, utc_now() + timedelta(days=30)))  # fmt: skip
    status = await _status(env, "anthropic")
    assert status["state"] == "ok" and status["credential"] == "claude_sign_in"
    assert fake.paths() == ["/v1/messages/count_tokens"]
    headers = {k.lower(): v for k, v in fake.requests[0]["headers"].items()}
    assert headers["authorization"] == f"Bearer {CLAUDE_TOKEN}" and headers["anthropic-beta"] == "oauth-2025-04-20"
    assert "max_tokens" not in fake.requests[0]["body"]  # counting tokens spends none
    assert CLAUDE_TOKEN not in json.dumps(status)
    await _status(env, "anthropic")
    await _status(env, "anthropic")
    assert len(fake.requests) == 1  # repeated clicks within 30 s reuse the answer


async def test_an_expired_claude_sign_in_needs_signing_in_without_asking_anthropic(env, fake):
    write_anthropic_login(env.config.anthropic_login_path, AnthropicLogin(CLAUDE_TOKEN, utc_now() - timedelta(1)))
    status = await _status(env, "anthropic")
    assert status["state"] == "needs_sign_in" and status["sign_in"] == "paste_code"
    assert "expired" in status["reason"] and fake.requests == []


async def test_a_refused_api_key_offers_no_sign_in_and_records_a_notice_not_a_security_event(env, fake, store):
    (env.config.credentials_dir / "anthropic.env").write_text(f"ANTHROPIC_API_KEY={API_KEY}\n")
    os.chmod(env.config.credentials_dir / "anthropic.env", 0o600)
    fake.status["/v1/messages/count_tokens"] = 401
    status = await _status(env, "anthropic")
    assert status["state"] == "needs_sign_in" and status["credential"] == "api_key" and status["sign_in"] is None
    assert "API key was refused" in status["reason"]
    assert {k.lower(): v for k, v in fake.requests[0]["headers"].items()}["x-api-key"] == API_KEY
    notices = await store.run(list_notices)
    assert [(n.provider, n.credential.value) for n in notices] == [(ModelProvider.ANTHROPIC, "api_key")]
    assert await _security_events(store) == []
    # No sign-in flow for an operator-installed key.
    response = await env.confirmed("POST", "/api/providers/anthropic/sign-in")
    assert response.status_code == 409 and response.json()["error"] == "api_key_configured"


async def test_an_unreachable_provider_says_why_and_is_no_security_event(tmp_path, store, launcher, fake):
    (tmp_path / "credentials").mkdir()
    dead = "http://127.0.0.1:9"  # nothing listens on the discard port
    config = provider_config(tmp_path, fake, upstreams={**DEFAULT_UPSTREAMS, ModelProvider.ANTHROPIC: dead})
    async with make_operator_env(tmp_path, store, launcher, config) as env:
        await env.enroll()
        write_anthropic_login(config.anthropic_login_path, AnthropicLogin(CLAUDE_TOKEN))
        status = await _status(env, "anthropic")
        assert status["state"] == "unreachable" and "cannot connect to 127.0.0.1" in status["reason"]
        assert await _security_events(store) == [] and await store.run(list_notices) == ()


async def test_a_provider_error_is_unreachable(env, fake):
    write_anthropic_login(env.config.anthropic_login_path, AnthropicLogin(CLAUDE_TOKEN))
    fake.status["/v1/messages/count_tokens"] = 503
    status = await _status(env, "anthropic")
    assert status["state"] == "unreachable" and "HTTP 503" in status["reason"]


async def test_openai_api_key_is_checked_on_the_models_list(env, fake):
    (env.config.credentials_dir / "openai.env").write_text("OPENAI_API_KEY=sk-proj-OPERATOR-KEY-0001\n")
    os.chmod(env.config.credentials_dir / "openai.env", 0o600)
    status = await _status(env, "openai")
    assert status["state"] == "ok" and status["credential"] == "api_key" and status["sign_in"] is None
    assert fake.requests[0]["method"] == "GET" and fake.paths() == ["/v1/models"]


async def test_a_chatgpt_login_due_for_renewal_is_refreshed_then_checked(env, fake):
    path = env.config.chatgpt_login_path
    old = ChatGptTokens("chatgpt-access-OLD-0001", "chatgpt-refresh-OLD-0001", ACCOUNT,
                        expires_at=utc_now() + timedelta(seconds=10))
    write_login_file(path, old, access_path=env.config.chatgpt_access_path)
    status = await _status(env, "openai")
    assert status["state"] == "ok" and status["credential"] == "chatgpt_login"
    assert fake.paths() == ["/oauth/token", "/backend-api/wham/usage"]
    headers = {k.lower(): v for k, v in fake.requests[1]["headers"].items()}
    assert headers["authorization"] == "Bearer chatgpt-access-ROTATED-0001" and headers["chatgpt-account-id"] == ACCOUNT
    assert read_login_file(path).refresh_token == "chatgpt-refresh-ROTATED-0001"  # written back, 0600
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert "chatgpt-refresh" not in env.config.chatgpt_access_path.read_text()  # the proxy's copy: access only


async def test_a_refused_chatgpt_refresh_needs_a_new_sign_in(env, fake, store):
    old = ChatGptTokens("chatgpt-access-OLD-0001", "chatgpt-refresh-OLD-0001", ACCOUNT, expires_at=utc_now())
    write_login_file(env.config.chatgpt_login_path, old, access_path=env.config.chatgpt_access_path)
    fake.status["/oauth/token"] = 400
    status = await _status(env, "openai")
    assert status["state"] == "needs_sign_in" and status["sign_in"] == "device_code"
    assert status["credential"] == "chatgpt_login"
    assert [n.provider for n in await store.run(list_notices)] == [ModelProvider.OPENAI]


async def test_unknown_providers_have_no_status_or_sign_in(env):
    assert (await env.client.get("/api/providers/nope/status")).status_code == 404
    assert (await env.client.post("/api/providers/nope/sign-in")).status_code == 404


# -- Google (Antigravity CLI): the control plane's own sign-in, the only credential mode -------------------


def _google(env: OperatorEnv, *, expires_in: float = 3600.0) -> None:
    tokens = GoogleTokens(GOOGLE_ACCESS, GOOGLE_REFRESH, utc_now() + timedelta(seconds=expires_in))
    write_google_login(env.config.google_login_path, tokens, access_path=env.config.google_access_path)


async def test_without_a_google_sign_in_antigravity_needs_one(env, fake):
    status = await _status(env, "google")
    assert status == {**status, "state": "needs_sign_in", "credential": "none", "sign_in": "paste_code",
                      "reason": "not signed in"}  # fmt: skip
    assert fake.requests == []


async def test_a_google_sign_in_is_checked_with_load_code_assist(env, fake):
    _google(env)
    status = await _status(env, "google")
    assert status["state"] == "ok" and status["credential"] == "google_sign_in"
    assert fake.paths() == ["/v1internal:loadCodeAssist"]  # agy's first call at start; spends no model tokens
    headers = {k.lower(): v for k, v in fake.requests[0]["headers"].items()}
    assert headers["authorization"] == f"Bearer {GOOGLE_ACCESS}"
    assert fake.requests[0]["body"] == {"metadata": {"ideType": "ANTIGRAVITY"}}
    assert GOOGLE_ACCESS not in json.dumps(status)


async def test_a_google_sign_in_due_for_renewal_is_refreshed_with_agys_client_then_checked(env, fake):
    _google(env, expires_in=10)
    status = await _status(env, "google")
    assert status["state"] == "ok"
    assert fake.paths() == ["/token", "/v1internal:loadCodeAssist"]
    form = fake.requests[0]["body"]
    assert form == {"client_id": [env.config.google_login.client_id],
                    "client_secret": [env.config.google_login.client_secret],
                    "grant_type": ["refresh_token"], "refresh_token": [GOOGLE_REFRESH]}  # fmt: skip
    headers = {k.lower(): v for k, v in fake.requests[1]["headers"].items()}
    assert headers["authorization"] == "Bearer ya29.GOOGLE-REFRESHED-0001"
    login = read_google_login(env.config.google_login_path)
    assert login.access_token == "ya29.GOOGLE-REFRESHED-0001" and login.refresh_token == GOOGLE_REFRESH  # kept
    assert os.stat(env.config.google_login_path).st_mode & 0o777 == 0o600
    access = env.config.google_access_path
    assert os.stat(access).st_mode & 0o777 == 0o640 and GOOGLE_REFRESH not in access.read_text()
    assert read_google_access(access).access_token == "ya29.GOOGLE-REFRESHED-0001"


async def test_a_refused_google_refresh_needs_a_new_sign_in_and_records_a_notice(env, fake, store):
    _google(env, expires_in=0)
    fake.status["/token"] = 400  # invalid_grant: the refresh token was revoked
    status = await _status(env, "google")
    assert status["state"] == "needs_sign_in" and status["sign_in"] == "paste_code"
    assert status["credential"] == "google_sign_in"
    assert [(n.provider, n.credential) for n in await store.run(list_notices)] == [
        (ModelProvider.GOOGLE, ProviderCredential.GOOGLE_SIGN_IN)]
    assert await _security_events(store) == []


async def test_a_google_401_refreshes_once_then_needs_a_sign_in(env, fake):
    _google(env)
    fake.status["/v1internal:loadCodeAssist"] = 401
    status = await _status(env, "google")
    assert fake.paths() == ["/v1internal:loadCodeAssist", "/token", "/v1internal:loadCodeAssist"]
    assert status["state"] == "needs_sign_in" and "sign-in was refused" in status["reason"]


async def test_a_google_env_file_is_refused_there_is_no_api_key_mode(env, fake):
    (env.config.credentials_dir / "google.env").write_text("GEMINI_API_KEY=AIzaOPERATOR-KEY-0001\n")
    os.chmod(env.config.credentials_dir / "google.env", 0o600)
    status = await _status(env, "google")
    assert status["state"] == "unreachable" and "google.env is not used" in status["reason"]
    assert status["credential"] == "none" and fake.requests == []


async def test_google_paste_code_sign_in_writes_both_files_and_never_shows_a_token(env, fake, store):
    record_notice_args = (ModelProvider.GOOGLE, ProviderCredential.GOOGLE_SIGN_IN)
    await store.run(lambda s: record_notice(s, *record_notice_args))
    first = await env.client.post("/api/providers/google/sign-in")
    assert first.status_code == 403 and first.json()["error"] == "step_up_required"
    started = await env.confirmed("POST", "/api/providers/google/sign-in")
    assert started.status_code == 201, started.text
    flow = started.json()
    assert flow["kind"] == "paste_code" and flow["user_code"] is None
    url = urlsplit(flow["url"])
    query = {k: v[0] for k, v in parse_qs(url.query).items()}
    settings = env.config.google_login
    assert f"{url.scheme}://{url.netloc}{url.path}" == settings.authorize_url
    assert query["client_id"] == settings.client_id and query["redirect_uri"] == settings.redirect_uri
    assert (query["response_type"], query["access_type"], query["prompt"]) == ("code", "offline", "consent")
    assert query["scope"] == settings.scope and query["code_challenge_method"] == "S256"
    assert "client_secret" not in query and settings.client_secret not in flow["url"]
    pasted = f"https://agy.example/callback?state={query['state']}&code=4/0AGOOGLE-CODE-0001&scope=openid"
    done = await env.client.post(f"/api/providers/google/sign-in/{flow['flow_id']}/code", json={"code": pasted})
    assert done.status_code == 200 and done.json()["state"] == "succeeded", done.text
    form = fake.requests[-1]["body"]
    verifier = form["code_verifier"][0]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert challenge == query["code_challenge"]
    assert form["code"] == ["4/0AGOOGLE-CODE-0001"] and form["grant_type"] == ["authorization_code"]
    assert form["client_secret"] == [settings.client_secret] and form["redirect_uri"] == [settings.redirect_uri]
    login = read_google_login(env.config.google_login_path)
    assert (login.access_token, login.refresh_token) == (GOOGLE_ACCESS, GOOGLE_REFRESH)
    assert os.stat(env.config.google_login_path).st_mode & 0o777 == 0o600
    assert read_google_access(env.config.google_access_path).access_token == GOOGLE_ACCESS
    assert os.stat(env.config.google_access_path).st_mode & 0o777 == 0o640
    assert await store.run(list_notices) == ()  # the sign-in cleared the notice
    for text in (done.text, started.text, _audit(env)):
        assert GOOGLE_ACCESS not in text and GOOGLE_REFRESH not in text
    assert '"provider_sign_in"' in _audit(env) and '"google"' in _audit(env)


async def test_google_accepts_the_bare_code_and_refuses_another_flows_address(env, fake):
    started = (await env.confirmed("POST", "/api/providers/google/sign-in")).json()
    state = {k: v[0] for k, v in parse_qs(urlsplit(started["url"]).query).items()}["state"]
    wrong = "https://agy.example/callback?state=someone-elses-state&code=4/0ACODE"
    failed = await env.client.post(f"/api/providers/google/sign-in/{started['flow_id']}/code", json={"code": wrong})
    assert failed.json()["state"] == "failed" and "another sign-in" in failed.json()["error"]
    assert fake.requests == [] and not env.config.google_login_path.exists()
    again = (await env.confirmed("POST", "/api/providers/google/sign-in")).json()
    assert {k: v[0] for k, v in parse_qs(urlsplit(again["url"]).query).items()}["state"] != state
    ok = await env.client.post(f"/api/providers/google/sign-in/{again['flow_id']}/code", json={"code": " 4/0ACODE "})
    assert ok.json()["state"] == "succeeded"
    assert fake.requests[-1]["body"]["code"] == ["4/0ACODE"]


async def test_google_without_a_refresh_token_fails_the_sign_in(env, fake):
    fake.google_code_answer = {"access_token": GOOGLE_ACCESS, "expires_in": 3599}
    started = (await env.confirmed("POST", "/api/providers/google/sign-in")).json()
    failed = await env.client.post(f"/api/providers/google/sign-in/{started['flow_id']}/code", json={"code": "4/0A"})
    assert failed.json()["state"] == "failed" and "no refresh token" in failed.json()["error"]
    assert not env.config.google_login_path.exists()


async def test_status_needs_a_signed_in_operator(env):
    env.sign_out()
    assert (await env.client.get("/api/providers/anthropic/status")).status_code == 401


# -- the ChatGPT device-code sign-in ------------------------------------------------------------------


async def test_chatgpt_device_sign_in_writes_the_login_and_never_shows_a_token(env, fake, store):
    first = await env.client.post("/api/providers/openai/sign-in")
    assert first.status_code == 403 and first.json()["error"] == "step_up_required"
    assert "OpenAI" in first.json()["step_up"]["action"]
    started = await env.confirmed("POST", "/api/providers/openai/sign-in")
    assert started.status_code == 201, started.text
    flow = started.json()
    assert flow["kind"] == "device_code" and flow["user_code"] == "ABCD-1234"
    assert flow["url"] == f"{fake.url}/codex/device"
    assert fake.requests[0]["body"] == {"client_id": "app_EMoamEEZ73f0CkXaXp7hrann"}
    progress = await env.client.get(f"/api/providers/openai/sign-in/{flow['flow_id']}")
    assert progress.json()["state"] == "pending"
    fake.device_approved = True
    for _ in range(50):
        progress = await env.client.get(f"/api/providers/openai/sign-in/{flow['flow_id']}")
        if progress.json()["state"] != "pending":
            break
        await asyncio.sleep(0.1)
    assert progress.json()["state"] == "succeeded", progress.text
    exchange = next(r for r in fake.requests if r["path"] == "/oauth/token")
    assert exchange["body"]["grant_type"] == ["authorization_code"]
    assert exchange["body"]["code_verifier"] == ["device-verifier-1"]
    assert exchange["body"]["redirect_uri"] == [f"{fake.url}/deviceauth/callback"]
    tokens = read_login_file(env.config.chatgpt_login_path)
    assert tokens.access_token == "chatgpt-access-SIGNED-IN-0001" and tokens.account_id == ACCOUNT
    assert os.stat(env.config.chatgpt_login_path).st_mode & 0o777 == 0o600
    assert os.stat(env.config.chatgpt_access_path).st_mode & 0o777 == 0o640
    for text in (started.text, progress.text, _audit(env)):
        assert "SIGNED-IN" not in text and "device-verifier" not in text
    assert '"provider_sign_in"' in _audit(env) and '"outcome":"succeeded"' in _audit(env)
    assert (await _status(env, "openai"))["state"] == "ok"  # the cache was cleared by the sign-in


async def test_a_sign_in_flow_belongs_to_its_operator_session(env, fake):
    flow = (await env.confirmed("POST", "/api/providers/openai/sign-in")).json()
    await env.login()  # another session of the same passkey
    assert (await env.client.get(f"/api/providers/openai/sign-in/{flow['flow_id']}")).status_code == 404
    assert (await env.client.get("/api/providers/openai/sign-in/not-a-flow-id")).status_code == 404


async def test_device_code_sign_in_disabled_for_the_account_is_explained(env, fake):
    fake.status["/api/accounts/deviceauth/usercode"] = 404
    response = await env.confirmed("POST", "/api/providers/openai/sign-in")
    assert response.status_code == 502 and "device code" in response.json()["detail"]


# -- the Claude sign-in (claude setup-token's flow) -----------------------------------------------------


async def test_claude_sign_in_uses_pkce_and_a_pasted_code(env, fake, store):
    started = await env.confirmed("POST", "/api/providers/anthropic/sign-in")
    assert started.status_code == 201, started.text
    flow = started.json()
    assert flow["kind"] == "paste_code" and flow["user_code"] is None
    query = parse_qs(urlsplit(flow["url"]).query)
    assert flow["url"].startswith("https://claude.example/oauth/authorize?")
    assert query["client_id"] == ["9d1c250a-e61b-44d9-88ed-5944d1962f5e"] and query["scope"] == ["user:inference"]
    assert query["code"] == ["true"] and query["response_type"] == ["code"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["https://claude.example/oauth/code/callback"]
    state = query["state"][0]
    url = f"/api/providers/anthropic/sign-in/{flow['flow_id']}/code"
    wrong = await env.client.post(url, json={"code": "the-code#another-state"})
    assert wrong.json()["state"] == "failed" and "another sign-in" in wrong.json()["error"]
    assert fake.requests == []  # nothing was exchanged
    flow = (await env.confirmed("POST", "/api/providers/anthropic/sign-in")).json()
    state = parse_qs(urlsplit(flow["url"]).query)["state"][0]
    challenge = parse_qs(urlsplit(flow["url"]).query)["code_challenge"][0]
    done = await env.client.post(f"/api/providers/anthropic/sign-in/{flow['flow_id']}/code",
                                 json={"code": f"  the-code#{state}\n"})  # fmt: skip
    assert done.json()["state"] == "succeeded", done.text
    body = fake.requests[0]["body"]
    assert body["grant_type"] == "authorization_code" and body["code"] == "the-code" and body["state"] == state
    assert body["expires_in"] == 31_536_000
    verifier_hash = base64.urlsafe_b64encode(hashlib.sha256(body["code_verifier"].encode()).digest()).rstrip(b"=")
    assert verifier_hash.decode() == challenge  # the verifier never left the control plane before this
    login = read_anthropic_login(env.config.anthropic_login_path)
    assert login.access_token == CLAUDE_TOKEN and login.expires_at is not None
    assert login.expires_at > utc_now() + timedelta(days=360)
    for text in (done.text, _audit(env)):
        assert CLAUDE_TOKEN not in text and body["code_verifier"] not in text


async def test_a_refused_claude_code_fails_the_flow(env, fake):
    flow = (await env.confirmed("POST", "/api/providers/anthropic/sign-in")).json()
    state = parse_qs(urlsplit(flow["url"]).query)["state"][0]
    fake.status["/v1/oauth/token"] = 400
    done = await env.client.post(f"/api/providers/anthropic/sign-in/{flow['flow_id']}/code",
                                 json={"code": f"bad#{state}"})  # fmt: skip
    assert done.json()["state"] == "failed" and "refused" in done.json()["error"]
    assert not env.config.anthropic_login_path.exists()


async def test_sign_in_post_needs_the_csrf_header(env):
    response = await env.client.post("/api/providers/anthropic/sign-in", headers={"X-Histarium-CSRF": ""})
    assert response.status_code == 403


# -- the sandbox-facing process picks a sign-in up live ---------------------------------------------


async def test_a_new_claude_sign_in_is_used_and_trips_the_wire_without_a_restart(tmp_path, store, launcher, fake):
    config = provider_config(tmp_path, fake)
    server = ProxyUnderTest(config, credentials={}, launcher=LauncherClient(launcher.socket_path))
    await server.start()
    try:
        definition = make_definition()
        token = await seed_session(store, definition)

        async def post(body: object) -> int:
            async with aiohttp.ClientSession() as http:
                url = f"http://127.0.0.1:{server.port}/proxy/anthropic/v1/messages"
                async with http.post(url, json=body, headers={"x-api-key": token}) as response:
                    return response.status

        assert await post({"messages": []}) == 503  # not signed in yet
        write_anthropic_login(config.anthropic_login_path, AnthropicLogin(CLAUDE_TOKEN))
        assert await post({"messages": []}) == 200
        sent = {k.lower(): v for k, v in fake.requests[-1]["headers"].items()}
        assert sent["authorization"] == f"Bearer {CLAUDE_TOKEN}" and token not in json.dumps(sent)
        # The new token is in the credential tripwire at once: it never enters a sandbox.
        before = len(fake.requests)
        assert await post({"messages": [{"role": "user", "content": f"x {CLAUDE_TOKEN}"}]}) == 403
        assert len(fake.requests) == before
        record = await store.run(lambda s: s.get_sandbox(definition.name))
        assert record is not None and record.access is AccessState.SUSPENDED
    finally:
        await server.stop()


async def test_an_upstream_401_marks_the_provider_not_a_security_event(tmp_path, store, launcher, fake):
    config = provider_config(tmp_path, fake)
    write_anthropic_login(config.anthropic_login_path, AnthropicLogin(CLAUDE_TOKEN))
    server = ProxyUnderTest(config, credentials={}, launcher=LauncherClient(launcher.socket_path))
    await server.start()
    try:
        token = await seed_session(store, make_definition(), harness=Harness.CLAUDE_CODE)
        fake.status["/v1/messages"] = 401
        async with aiohttp.ClientSession() as http:
            url = f"http://127.0.0.1:{server.port}/proxy/anthropic/v1/messages"
            async with http.post(url, json={"messages": []}, headers={"x-api-key": token}) as response:
                assert response.status == 401
        for _ in range(50):
            notices = await store.run(list_notices)
            if notices:
                break
            await asyncio.sleep(0.02)
        assert [(n.provider, n.credential.value) for n in notices] == [(ModelProvider.ANTHROPIC, "claude_sign_in")]
        assert await _security_events(store) == []
    finally:
        await server.stop()


async def test_the_live_stream_sends_credential_notices(env, store):
    await store.run(lambda s: record_notice(s, ModelProvider.OPENAI, ProviderCredential.CHATGPT_LOGIN))
    services = env.app.app.state.services
    frames = live_updates(services, env.token, (0, 0), poll_interval=0.01)
    seen = ""
    async for chunk in frames:
        seen += chunk
        if "credential_notices" in chunk:
            break
    await frames.aclose()
    assert '"provider":"openai"' in seen and '"credential":"chatgpt_login"' in seen


def test_sign_in_endpoints_are_https_only_and_strict():
    config = parse_config({**MINIMAL_CONFIG, "anthropic_login": {"scope": "user:inference"}, "chatgpt": {"issuer": "https://a.example/"}})
    assert config.chatgpt.issuer == "https://a.example"
    with pytest.raises(ConfigError):
        parse_config({**MINIMAL_CONFIG, "anthropic_login": {"token_url": "http://claude.example/v1/oauth/token"}})
    with pytest.raises(ConfigError):
        parse_config({**MINIMAL_CONFIG, "anthropic_login": {"surprise": 1}})
    with pytest.raises(ConfigError):
        parse_config({**MINIMAL_CONFIG, "chatgpt": {"status_url": "http://chatgpt.example/usage"}})
