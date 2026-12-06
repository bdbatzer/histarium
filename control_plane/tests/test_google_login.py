"""The control plane's own Google sign-in: strict files, refresh with agy's client, the lock, the proxy's reader."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs

import aiohttp
import pytest
from aiohttp import web

from src.chatgpt_login import token_sha256
from src.clock import to_text, utc_now
from src.config import GoogleLoginSettings
from src.google_login import (
    GoogleAccessReader,
    GoogleLogin,
    GoogleLoginError,
    GoogleRefreshRefused,
    GoogleRefreshUnreachable,
    GoogleTokens,
    parse_access,
    parse_login,
    read_access_file,
    read_login_file,
    write_login_file,
)

ACCESS = "ya29.google-access-REAL-0001"
REFRESH = "1//google-refresh-REAL-0001"


class FakeGoogleToken:
    """oauth2.googleapis.com/token: a new access token per refresh, the refresh token kept (or ``status``)."""

    def __init__(self) -> None:
        self.forms: list[dict[str, list[str]]] = []
        self.status = 200
        self.delay = 0.0
        self.counter = 0
        self.runner: web.AppRunner | None = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/token"

    async def start(self) -> FakeGoogleToken:
        app = web.Application()
        app.router.add_post("/token", self._handle)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        return self

    async def close(self) -> None:
        if self.runner is not None:
            await self.runner.cleanup()

    async def _handle(self, request: web.Request) -> web.Response:
        self.forms.append(parse_qs((await request.read()).decode()))
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.status != 200:
            return web.json_response({"error": "invalid_grant"}, status=self.status)
        self.counter += 1
        return web.json_response({"access_token": f"ya29.google-access-REFRESHED-{self.counter:04d}",
                                  "expires_in": 3599, "token_type": "Bearer"})  # fmt: skip


@pytest.fixture
async def endpoint() -> AsyncIterator[FakeGoogleToken]:
    fake = await FakeGoogleToken().start()
    yield fake
    await fake.close()


@pytest.fixture
async def http() -> AsyncIterator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession() as session:
        yield session


def settings(endpoint: FakeGoogleToken) -> GoogleLoginSettings:
    return GoogleLoginSettings(token_url=endpoint.url)


def paths(tmp_path: Path, *, expires_in: float = 3600.0) -> tuple[Path, Path]:
    login, access = tmp_path / "state" / "credentials" / "google-oauth.json", tmp_path / "shared" / "google-access.json"
    tokens = GoogleTokens(ACCESS, REFRESH, utc_now() + timedelta(seconds=expires_in))
    write_login_file(login, tokens, access_path=access)
    return login, access


def test_files_are_strict_and_never_echo_values() -> None:
    later = to_text(utc_now() + timedelta(hours=1))
    good = {"access_token": ACCESS, "refresh_token": REFRESH, "expires_at": later}
    assert parse_login(json.dumps(good)).refresh_token == REFRESH
    for bad in ({**good, "id_token": "x" * 20}, {**good, "expires_at": None}, {**good, "refresh_token": "bad token!"},
                {"access_token": ACCESS, "expires_at": later}):  # fmt: skip
        with pytest.raises(GoogleLoginError) as info:
            parse_login(json.dumps(bad))
        assert ACCESS not in str(info.value) and REFRESH not in str(info.value)
    assert parse_access(json.dumps({"access_token": ACCESS, "expires_at": later})).access_token == ACCESS
    with pytest.raises(GoogleLoginError):  # the proxy's copy never holds the refresh token
        parse_access(json.dumps({"access_token": ACCESS, "expires_at": later, "refresh_token": REFRESH}))


def test_write_publishes_only_the_access_token_to_the_proxy(tmp_path: Path) -> None:
    login, access = paths(tmp_path)
    assert os.stat(login).st_mode & 0o777 == 0o600 and os.stat(access).st_mode & 0o777 == 0o640
    assert read_login_file(login).refresh_token == REFRESH
    assert REFRESH not in access.read_text() and read_access_file(access).access_token == ACCESS
    os.chmod(login, 0o644)
    with pytest.raises(GoogleLoginError, match="0640"):
        read_login_file(login)


async def test_a_fresh_token_is_used_without_refreshing(tmp_path, endpoint, http) -> None:
    login_path, access = paths(tmp_path)
    login = GoogleLogin(login_path, settings(endpoint), http=http, publish_to=access)
    assert (await login.tokens()).access_token == ACCESS and endpoint.forms == []


async def test_a_due_token_is_refreshed_with_agys_client_and_written_back(tmp_path, endpoint, http) -> None:
    login_path, access = paths(tmp_path, expires_in=60)
    login = GoogleLogin(login_path, settings(endpoint), http=http, publish_to=access)
    tokens = await login.tokens()
    assert tokens.access_token == "ya29.google-access-REFRESHED-0001" and tokens.refresh_token == REFRESH
    defaults = GoogleLoginSettings()
    assert endpoint.forms == [{"client_id": [defaults.client_id], "client_secret": [defaults.client_secret],
                               "grant_type": ["refresh_token"], "refresh_token": [REFRESH]}]  # fmt: skip
    assert read_login_file(login_path) == tokens
    assert read_access_file(access).access_token == tokens.access_token


async def test_concurrent_and_cross_process_refreshes_use_the_refresh_token_once(tmp_path, endpoint, http) -> None:
    login_path, access = paths(tmp_path)
    endpoint.delay = 0.2
    first = GoogleLogin(login_path, settings(endpoint), http=http, publish_to=access)
    second = GoogleLogin(login_path, settings(endpoint), http=http, publish_to=access)
    results = await asyncio.gather(*(login.refresh_after_unauthorized(ACCESS) for login in (first, second, first)))
    assert len(endpoint.forms) == 1 and len({r.access_token for r in results}) == 1


async def test_refused_and_unreachable_refreshes(tmp_path, endpoint, http) -> None:
    login_path, access = paths(tmp_path)
    endpoint.status = 400
    login = GoogleLogin(login_path, settings(endpoint), http=http, publish_to=access)
    with pytest.raises(GoogleRefreshRefused) as info:
        await login.refresh_after_unauthorized(ACCESS)
    assert REFRESH not in str(info.value) and read_login_file(login_path).access_token == ACCESS
    endpoint.status = 503
    with pytest.raises(GoogleRefreshUnreachable):
        await login.refresh_after_unauthorized(ACCESS)


async def test_the_proxys_reader_asks_the_operator_and_rereads_the_file(tmp_path, endpoint, http) -> None:
    login_path, access = paths(tmp_path, expires_in=60)
    operator = GoogleLogin(login_path, settings(endpoint), http=http, publish_to=access)
    asked: list[tuple[str, bool]] = []

    async def remote(used_sha256: str, force: bool) -> str:  # the RPC's refresh_google, done by the operator
        asked.append((used_sha256, force))
        if force:
            await operator.refresh_after_unauthorized(operator.current.access_token)
        else:
            await operator.tokens()
        return "refreshed"

    reader = GoogleAccessReader(access, settings(endpoint), owner_uid=os.geteuid(), remote=remote)
    fresh = await reader.tokens()
    assert asked == [(token_sha256(ACCESS), False)] and fresh.access_token == "ya29.google-access-REFRESHED-0001"
    assert reader.generation == 1
    again = await reader.refresh_after_unauthorized(fresh.access_token)
    assert again.access_token == "ya29.google-access-REFRESHED-0002" and asked[-1][1] is True

    async def refused(_sha: str, _force: bool) -> str:
        return "refused"

    stale = GoogleAccessReader(access, settings(endpoint), owner_uid=os.geteuid(), remote=refused)
    with pytest.raises(GoogleRefreshRefused):
        await stale.refresh_after_unauthorized(stale.current.access_token)
    with pytest.raises(GoogleLoginError, match="owned by"):
        GoogleAccessReader(access, settings(endpoint), owner_uid=os.geteuid() + 1, remote=refused)
