"""The control plane's own ChatGPT login: file checks, refresh with rotation, atomic write-back, the lock."""

from __future__ import annotations

import asyncio
import base64
import json
import os
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web

from src.chatgpt_login import (
    ChatGptLogin,
    ChatGptLoginError,
    ChatGptTokens,
    jwt_expiry,
    parse_login,
    read_login_file,
    write_login_file,
)
from src.clock import utc_now
from src.config import ChatGptSettings

ACCESS = "chatgpt-access-token-REAL-0001"
REFRESH = "chatgpt-refresh-token-REAL-0001"
ACCOUNT = "acct-real-account-id"


def jwt(exp: int) -> str:
    def part(data: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'RS256'})}.{part({'exp': exp})}.c2lnbmF0dXJl"


class FakeTokenEndpoint:
    """auth.openai.com/oauth/token: rotates the refresh token on every refresh (or answers ``status``)."""

    def __init__(self) -> None:
        self.requests: list[dict[str, object]] = []
        self.status = 200
        self.delay = 0.0
        self.counter = 0
        self.runner: web.AppRunner | None = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/oauth/token"

    async def start(self) -> FakeTokenEndpoint:
        app = web.Application()
        app.router.add_post("/oauth/token", self._handle)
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
        body = await request.json()
        self.requests.append(body)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.status != 200:
            return web.json_response({"error": "invalid_grant"}, status=self.status)
        self.counter += 1
        return web.json_response(
            {
                "access_token": f"chatgpt-access-token-ROTATED-{self.counter:04d}",
                "refresh_token": f"chatgpt-refresh-token-ROTATED-{self.counter:04d}",
                "id_token": f"chatgpt-id-token-ROTATED-{self.counter:04d}",
                "expires_in": 3600,
            }
        )


@pytest.fixture
async def endpoint() -> AsyncIterator[FakeTokenEndpoint]:
    fake = await FakeTokenEndpoint().start()
    yield fake
    await fake.close()


@pytest.fixture
async def http() -> AsyncIterator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession() as session:
        yield session


def login_file(tmp_path: Path, **fields: object) -> Path:
    directory = tmp_path / "credentials"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / "openai-chatgpt.json"
    data = {"access_token": ACCESS, "refresh_token": REFRESH, "account_id": ACCOUNT, **fields}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump({k: v for k, v in data.items() if v is not None}, handle)
    return path


def access_file(tmp_path: Path, **fields: object) -> Path:
    """The proxy's access file (what the operator publishes from the login: no refresh or id token)."""
    directory = tmp_path / "credentials"
    directory.mkdir(mode=0o750, parents=True, exist_ok=True)
    path = directory / "openai-chatgpt-access.json"
    data = {"access_token": ACCESS, "account_id": ACCOUNT, **fields}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w") as handle:
        os.fchmod(handle.fileno(), 0o640)
        json.dump({k: v for k, v in data.items() if v is not None}, handle)
    return path


def settings(endpoint: FakeTokenEndpoint) -> ChatGptSettings:
    return ChatGptSettings(upstream="http://127.0.0.1:1/backend-api/codex", token_url=endpoint.url)


def test_parse_login_is_strict_and_never_echoes_values() -> None:
    tokens = parse_login(json.dumps({"access_token": ACCESS, "refresh_token": REFRESH, "account_id": ACCOUNT}))
    assert tokens.account_id == ACCOUNT and ACCESS not in repr(tokens) and REFRESH not in repr(tokens)
    for bad in (
        {"access_token": ACCESS, "refresh_token": REFRESH},  # no account id
        {"access_token": ACCESS, "refresh_token": REFRESH, "account_id": ACCOUNT, "extra": 1},
        {"access_token": "short", "refresh_token": REFRESH, "account_id": ACCOUNT},
        {"access_token": ACCESS + " x", "refresh_token": REFRESH, "account_id": ACCOUNT},
        {"access_token": ACCESS, "refresh_token": REFRESH, "account_id": ACCOUNT, "expires_at": "tomorrow"},
    ):
        with pytest.raises(ChatGptLoginError) as info:
            parse_login(json.dumps(bad))
        assert ACCESS not in str(info.value) and REFRESH not in str(info.value)


def test_login_file_must_be_private_and_not_a_symlink(tmp_path: Path) -> None:
    path = login_file(tmp_path)
    assert read_login_file(path).access_token == ACCESS
    os.chmod(path, 0o640)  # the proxy's group reads it
    assert read_login_file(path).access_token == ACCESS
    for unsafe in (0o644, 0o660):  # world-readable, or writable by the proxy's group
        os.chmod(path, unsafe)
        with pytest.raises(ChatGptLoginError, match="0640"):
            read_login_file(path)
    os.chmod(path, 0o600)
    with pytest.raises(ChatGptLoginError, match="owned by the operator"):
        read_login_file(path, owner_uid=os.getuid() + 1)  # the proxy accepts only the operator's files
    link = path.with_name("link.json")
    link.symlink_to(path)
    with pytest.raises(ChatGptLoginError, match="cannot open"):
        read_login_file(link)


def test_write_back_is_atomic_and_private(tmp_path: Path) -> None:
    path = login_file(tmp_path)
    tokens = ChatGptTokens(access_token="a" * 20, refresh_token="r" * 20, account_id=ACCOUNT, last_refresh=utc_now())
    access = tmp_path / "shared" / "openai-chatgpt-access.json"
    write_login_file(path, tokens, access_path=access)
    assert os.stat(path).st_mode & 0o777 == 0o600  # the login: the operator's alone
    assert os.stat(access).st_mode & 0o777 == 0o640  # what the proxy reads: no refresh or id token (review M1)
    published = json.loads(access.read_text())
    assert set(published) <= {"access_token", "account_id", "expires_at"} and REFRESH not in access.read_text()
    assert read_login_file(path) == tokens
    assert [p.name for p in path.parent.iterdir()] == [path.name]  # no temporary file left behind


def test_jwt_expiry() -> None:
    assert jwt_expiry(jwt(2_000_000_000)) is not None
    assert jwt_expiry("not-a-jwt") is None and jwt_expiry("a.b.c") is None


async def test_a_fresh_token_is_used_without_refreshing(tmp_path, endpoint, http) -> None:
    expires = utc_now() + timedelta(hours=2)
    login = ChatGptLogin(login_file(tmp_path, expires_at=expires.isoformat()), settings(endpoint), http=http)
    assert (await login.tokens()).access_token == ACCESS
    assert endpoint.requests == []


async def test_refresh_rotates_and_writes_back(tmp_path, endpoint, http) -> None:
    path = login_file(tmp_path, access_token=jwt(int(utc_now().timestamp()) + 60))  # expires within the margin
    login = ChatGptLogin(path, settings(endpoint), http=http)
    changes: list[ChatGptTokens] = []
    login.on_change(changes.append)
    tokens = await login.tokens()
    assert tokens.access_token == "chatgpt-access-token-ROTATED-0001"
    assert tokens.refresh_token == "chatgpt-refresh-token-ROTATED-0001" and tokens.account_id == ACCOUNT
    assert endpoint.requests == [{"client_id": "app_EMoamEEZ73f0CkXaXp7hrann", "grant_type": "refresh_token",
                                  "refresh_reason": "scheduled", "refresh_token": REFRESH}]  # fmt: skip
    on_disk = read_login_file(path)
    assert on_disk == tokens and on_disk.expires_at is not None and on_disk.last_refresh is not None
    assert changes == [tokens] and login.generation == 1


async def test_a_stale_login_without_an_expiry_is_refreshed(tmp_path, endpoint, http) -> None:
    old = (utc_now() - timedelta(days=8)).isoformat()
    login = ChatGptLogin(login_file(tmp_path, last_refresh=old), settings(endpoint), http=http)
    assert (await login.tokens()).access_token.endswith("ROTATED-0001")


async def test_concurrent_refreshes_use_the_refresh_token_once(tmp_path, endpoint, http) -> None:
    endpoint.delay = 0.2
    login = ChatGptLogin(login_file(tmp_path), settings(endpoint), http=http)
    results = await asyncio.gather(*(login.refresh_after_unauthorized(ACCESS) for _ in range(5)))
    assert len(endpoint.requests) == 1  # the lock serialised them; the rest saw the new token
    assert {r.access_token for r in results} == {"chatgpt-access-token-ROTATED-0001"}
    assert endpoint.requests[0]["refresh_reason"] == "unauthorized"


async def test_a_login_changed_by_another_process_is_adopted_not_refreshed(tmp_path, endpoint, http) -> None:
    path = login_file(tmp_path)
    login = ChatGptLogin(path, settings(endpoint), http=http)
    later = (utc_now() + timedelta(hours=1)).isoformat()
    login_file(tmp_path, access_token="chatgpt-access-token-OTHER", refresh_token="chatgpt-refresh-token-OTHER",
               expires_at=later)  # fmt: skip
    tokens = await login.refresh_after_unauthorized(ACCESS)
    assert tokens.access_token == "chatgpt-access-token-OTHER" and endpoint.requests == []


async def test_a_refused_refresh_is_an_error_without_values(tmp_path, endpoint, http) -> None:
    endpoint.status = 400
    path = login_file(tmp_path)
    login = ChatGptLogin(path, settings(endpoint), http=http)
    with pytest.raises(ChatGptLoginError, match="HTTP 400") as info:
        await login.refresh_after_unauthorized(ACCESS)
    assert REFRESH not in str(info.value)
    assert read_login_file(path).refresh_token == REFRESH  # nothing written


async def test_the_file_lock_serialises_processes(tmp_path, endpoint, http) -> None:
    """Two logins on one file (two processes): the second waits for the first and adopts its tokens."""
    path = login_file(tmp_path)
    endpoint.delay = 0.2
    first = ChatGptLogin(path, settings(endpoint), http=http)
    second = ChatGptLogin(path, settings(endpoint), http=http)
    one, two = await asyncio.gather(
        first.refresh_after_unauthorized(ACCESS), second.refresh_after_unauthorized(ACCESS)
    )
    # One exchanged the refresh token; the other found the rotated login on disk under the lock.
    assert len(endpoint.requests) == 1 and one == two
    assert read_login_file(path) == one


def test_load_without_a_file_is_none(tmp_path: Path) -> None:
    async def run() -> None:
        async with aiohttp.ClientSession() as session:
            assert ChatGptLogin.load(tmp_path / "missing.json", ChatGptSettings(), http=session) is None

    asyncio.run(run())
