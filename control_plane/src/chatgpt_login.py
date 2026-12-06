"""The control plane's own ChatGPT login for Codex: access token, rotating refresh token, account id.

Codex in a sandbox never holds any of this (its stand-in login is an API key equal to its session token;
``sandbox/src/runner/adapters/codex.py``). The model proxy sends Codex's Responses requests to the ChatGPT
backend with this login's access token and ``ChatGPT-Account-Id``, and refreshes the access token itself.

Two files (review M1: the proxy gets only what it injects):

- the login, ``<state_dir>/credentials/openai-chatgpt.json`` (``ControlPlaneConfig.chatgpt_login_path``; 0600,
  the operator's alone), with the refresh token and the id token. A refresh rotates the refresh token and the
  new one is written back here.
- what the proxy needs, ``<shared_dir>/credentials/openai-chatgpt-access.json``
  (``ControlPlaneConfig.chatgpt_access_path``; 0640, group ``histarium-proxy``): ``access_token``, ``account_id``,
  ``expires_at`` (``ChatGptAccess``), rewritten after every write of the login (``write_login_file``).

Checks and atomic writes in ``login_files.py``. It is made by the operator's sign-in from
"New session" (``signin/chatgpt_device.py``: the device-code flow of ``codex login --device-auth``, a login
of its own, never the operator's Mac login, which the two would rotate away from each other)::

    {"access_token": "...", "refresh_token": "...", "account_id": "...",
     "id_token": "..." (optional), "expires_at": "2026-11-20T10:00:00Z" (optional),
     "last_refresh": "2026-11-16T10:00:00Z" (optional)}

Refresh (what Codex CLI 0.169.0 sends, ``docs/harness-notes.md``, section 2.3): ``POST
<chatgpt.token_url>`` (``https://auth.openai.com/oauth/token``), JSON ``{"client_id": <chatgpt.client_id>,
"grant_type": "refresh_token", "refresh_reason": ..., "refresh_token": ...}``; the answer's
``access_token`` replaces the old one, a ``refresh_token`` in it replaces the old one (rotation), and
``id_token`` and ``expires_in`` are kept when present. When it happens: when the access token expires
within ``refresh_margin_seconds`` (from ``expires_at``, or the access token's JWT ``exp``), after
``STALE_AFTER`` without a refresh when neither is known, and once after the upstream answers 401.

Who refreshes: only the operator process, which owns both files. The sandbox-facing proxy reads the access file
(its mount is read-only) and reloads it when it changes (``sandbox_facing/credentials.py``); when its access
token is due or was refused, its ``ChatGptAccessReader`` asks the operator over the RPC (``refresh_chatgpt``,
naming the used token by its SHA-256) and then re-reads the access file. The operator refreshes for the status check,
for the proxy and after a sign-in. Within a process an ``asyncio.Lock`` serializes refreshes; across operator
processes an exclusive ``flock`` on ``<file>.lock`` is held for the whole read-refresh-write (and for a
sign-in's write), and the file is re-read under it, so a refresh token is never used twice. No value is ever
logged or put in an exception message.

Errors: ``ChatGptRefreshRefused`` when the token endpoint refuses the refresh (the login must be signed in
again), ``ChatGptRefreshUnreachable`` when it cannot be reached (a system problem, with the reason).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiohttp

from .clock import from_text, to_text, utc_now
from .config import ChatGptSettings
from .login_files import LoginFileError, lock_file, read_private, write_private
from .netdiag import describe_network_error

logger = logging.getLogger(__name__)

MAX_LOGIN_FILE_BYTES = 64 * 1024
MAX_TOKEN_RESPONSE_BYTES = 64 * 1024
STALE_AFTER = timedelta(days=7)  # refresh at least this often when the expiry is unknown
_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/=")
_FIELDS = frozenset({"access_token", "refresh_token", "account_id", "id_token", "expires_at", "last_refresh"})


class ChatGptLoginError(RuntimeError):
    """The login is missing, malformed or cannot be refreshed. Messages never include a token."""


class ChatGptRefreshRefused(ChatGptLoginError):
    """The token endpoint refused the refresh: the login has to be signed in again."""


class ChatGptRefreshUnreachable(ChatGptLoginError):
    """The token endpoint could not be reached; the message says why (DNS, connect, TLS, timeout)."""


@dataclass(frozen=True)
class ChatGptTokens:
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    account_id: str
    id_token: str | None = field(default=None, repr=False)
    expires_at: datetime | None = None
    last_refresh: datetime | None = None

    def secret_values(self) -> tuple[str, ...]:
        return tuple(v for v in (self.access_token, self.refresh_token, self.id_token) if v)

    def to_json(self) -> str:
        data: dict[str, Any] = {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "account_id": self.account_id,
        }
        if self.id_token:
            data["id_token"] = self.id_token
        if self.expires_at is not None:
            data["expires_at"] = to_text(self.expires_at)
        if self.last_refresh is not None:
            data["last_refresh"] = to_text(self.last_refresh)
        return json.dumps(data, indent=2) + "\n"


def token_value(value: object, name: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not 8 <= len(value) <= 16384 or not set(value) <= _TOKEN_CHARS:
        raise ChatGptLoginError(f"ChatGPT login: {name} must be 8-16384 token characters")
    return value


def _time(value: object, name: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ChatGptLoginError(f"ChatGPT login: {name} must be a UTC timestamp")
    try:
        return from_text(value)
    except ValueError:
        raise ChatGptLoginError(f"ChatGPT login: {name} must be a UTC timestamp") from None


def jwt_claims(token: str) -> dict[str, Any]:
    """The claims of a JWT-shaped token, unverified ({} if it is not one): only for scheduling and labels."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return {}
    return claims if isinstance(claims, dict) else {}


def jwt_expiry(token: str) -> datetime | None:
    """The ``exp`` claim of a JWT-shaped token (not verified: only used to schedule a refresh)."""
    exp = jwt_claims(token).get("exp")
    if isinstance(exp, int) and not isinstance(exp, bool) and 0 < exp < 2**33:
        return datetime.fromtimestamp(exp, tz=UTC)
    return None


def account_id_from_id_token(id_token: str) -> str | None:
    """``chatgpt_account_id`` from the id token's ``https://api.openai.com/auth`` claims (as Codex reads it)."""
    auth = jwt_claims(id_token).get("https://api.openai.com/auth")
    account = auth.get("chatgpt_account_id") if isinstance(auth, dict) else None
    if isinstance(account, str) and 1 <= len(account) <= 256 and account.isascii() and account.isprintable():
        return account
    return None


def parse_login(text: str) -> ChatGptTokens:
    try:
        data = json.loads(text)
    except ValueError:
        raise ChatGptLoginError("ChatGPT login file is not JSON") from None
    if not isinstance(data, dict):
        raise ChatGptLoginError("ChatGPT login file must be a JSON object")
    unknown = sorted(set(data) - _FIELDS)
    if unknown:
        raise ChatGptLoginError(f"ChatGPT login file has unknown keys: {', '.join(unknown)}")
    account = data.get("account_id")
    if not (isinstance(account, str) and 1 <= len(account) <= 256 and account.isascii() and account.isprintable()):
        raise ChatGptLoginError("ChatGPT login: account_id must be 1-256 printable ASCII characters")
    access = token_value(data.get("access_token"), "access_token")
    refresh = token_value(data.get("refresh_token"), "refresh_token")
    assert access is not None and refresh is not None
    return ChatGptTokens(
        access_token=access,
        refresh_token=refresh,
        account_id=account,
        id_token=token_value(data.get("id_token"), "id_token", optional=True),
        expires_at=_time(data.get("expires_at"), "expires_at"),
        last_refresh=_time(data.get("last_refresh"), "last_refresh"),
    )


def read_login_file(path: Path, *, owner_uid: int | None = None) -> ChatGptTokens:
    """Read and check the file (``login_files.read_private``). ``FileNotFoundError`` when it is missing."""
    try:
        return parse_login(read_private(path, MAX_LOGIN_FILE_BYTES, owner_uid=owner_uid))
    except LoginFileError as exc:
        raise ChatGptLoginError(str(exc)) from None


@dataclass(frozen=True)
class ChatGptAccess:
    """What the proxy injects (and nothing else): the access token, the account id, and when it expires."""

    access_token: str = field(repr=False)
    account_id: str
    expires_at: datetime | None = None

    def secret_values(self) -> tuple[str, ...]:
        return (self.access_token,)

    def to_json(self) -> str:
        data: dict[str, Any] = {"access_token": self.access_token, "account_id": self.account_id}
        if self.expires_at is not None:
            data["expires_at"] = to_text(self.expires_at)
        return json.dumps(data, indent=2) + "\n"


def parse_access(text: str) -> ChatGptAccess:
    try:
        data = json.loads(text)
    except ValueError:
        raise ChatGptLoginError("ChatGPT access file is not JSON") from None
    if not isinstance(data, dict) or set(data) - {"access_token", "account_id", "expires_at"}:
        raise ChatGptLoginError("ChatGPT access file must hold access_token, account_id and expires_at only")
    account = data.get("account_id")
    if not (isinstance(account, str) and 1 <= len(account) <= 256 and account.isascii() and account.isprintable()):
        raise ChatGptLoginError("ChatGPT access file: account_id must be 1-256 printable ASCII characters")
    access = token_value(data.get("access_token"), "access_token")
    assert access is not None
    return ChatGptAccess(access, account, _time(data.get("expires_at"), "expires_at"))


def read_access_file(path: Path, *, owner_uid: int | None = None) -> ChatGptAccess:
    """Read and check the proxy's access file. ``FileNotFoundError`` when it is missing."""
    try:
        return parse_access(read_private(path, MAX_LOGIN_FILE_BYTES, owner_uid=owner_uid))
    except LoginFileError as exc:
        raise ChatGptLoginError(str(exc)) from None


def write_login_file(path: Path, tokens: ChatGptTokens, *, access_path: Path | None) -> None:
    """Atomically replace the login (0600) and, with *access_path*, the proxy's access file (0640)."""
    write_private(path, tokens.to_json(), mode=0o600)
    if access_path is not None:
        expiry = tokens.expires_at or jwt_expiry(tokens.access_token)
        write_private(access_path, ChatGptAccess(tokens.access_token, tokens.account_id, expiry).to_json())


RemoteRefresh = Callable[[str, bool], Awaitable[str]]
"""The proxy's refresh: ``(SHA-256 of the used access token, force) -> outcome`` (``RefreshDone.outcome``)."""


def token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("ascii", errors="replace")).hexdigest()


class ChatGptAccessReader:
    """The proxy's view of the login: the access file only. ``tokens()`` for a request (asking the operator to
    refresh first when the access token is about to expire), ``refresh_after_unauthorized()`` after a 401."""

    def __init__(
        self,
        path: Path,
        settings: ChatGptSettings,
        *,
        owner_uid: int,
        remote: RemoteRefresh,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.path = path
        self.settings = settings
        self._owner = owner_uid
        self._remote = remote
        self._clock = clock
        self._access = read_access_file(path, owner_uid=owner_uid)
        self._lock = asyncio.Lock()
        self.generation = 0

    @property
    def current(self) -> ChatGptAccess:
        return self._access

    def adopt(self, access: ChatGptAccess) -> None:
        if access != self._access:
            self._access = access
            self.generation += 1

    def _due(self, access: ChatGptAccess) -> bool:
        expiry = access.expires_at or jwt_expiry(access.access_token)
        return expiry is not None and expiry - timedelta(seconds=self.settings.refresh_margin_seconds) <= self._clock()

    async def tokens(self) -> ChatGptAccess:
        access = self._access
        if self._due(access):
            access = await self._refresh(access.access_token, force=False)
        return access

    async def refresh_after_unauthorized(self, used_access_token: str) -> ChatGptAccess:
        return await self._refresh(used_access_token, force=True)

    async def _refresh(self, used: str, *, force: bool) -> ChatGptAccess:
        async with self._lock:
            if self._access.access_token != used:
                return self._access
            outcome = await self._remote(token_sha256(used), force)
            if outcome in ("refused", "no_login"):
                raise ChatGptRefreshRefused("the operator could not refresh the ChatGPT login; sign in again")
            if outcome == "unreachable":
                raise ChatGptRefreshUnreachable("the operator could not reach the ChatGPT token endpoint")
            self.adopt(await asyncio.to_thread(read_access_file, self.path, owner_uid=self._owner))
            return self._access


class ChatGptLogin:
    """The operator's loaded login. ``tokens()`` for a request, ``refresh_after_unauthorized()`` after a 401.

    Every write also publishes the proxy's access file (*publish_to*). ``on_change`` is called (in the event loop)
    whenever the tokens change.
    """

    def __init__(
        self,
        path: Path,
        settings: ChatGptSettings,
        *,
        http: aiohttp.ClientSession,
        clock: Callable[[], datetime] = utc_now,
        publish_to: Path | None = None,
    ) -> None:
        self.path = path
        self.settings = settings
        self._http = http
        self._clock = clock
        self._publish_to = publish_to
        self._tokens = read_login_file(path)
        self._lock = asyncio.Lock()
        self._listeners: list[Callable[[ChatGptTokens], None]] = []
        self.generation = 0  # bumped on every change of the tokens

    @classmethod
    def load(cls, path: Path, settings: ChatGptSettings, *, http: aiohttp.ClientSession,
             publish_to: Path | None = None) -> ChatGptLogin | None:  # fmt: skip
        """The login at *path*, or None if there is no file. Raises ``ChatGptLoginError`` on an unsafe file."""
        try:
            return cls(path, settings, http=http, publish_to=publish_to)
        except FileNotFoundError:
            return None

    @property
    def current(self) -> ChatGptTokens:
        return self._tokens

    def on_change(self, listener: Callable[[ChatGptTokens], None]) -> None:
        self._listeners.append(listener)

    def adopt(self, tokens: ChatGptTokens) -> None:
        """Take the tokens found in the file (written by another process: a sign-in or its refresh)."""
        self._set(tokens)

    def _expiry(self, tokens: ChatGptTokens) -> datetime | None:
        return tokens.expires_at or jwt_expiry(tokens.access_token)

    def _needs_refresh(self, tokens: ChatGptTokens) -> bool:
        now = self._clock()
        expiry = self._expiry(tokens)
        if expiry is not None:
            return expiry - timedelta(seconds=self.settings.refresh_margin_seconds) <= now
        return tokens.last_refresh is None or now - tokens.last_refresh >= STALE_AFTER

    async def tokens(self) -> ChatGptTokens:
        """Tokens for a request now, refreshed first if the access token is (nearly) expired."""
        tokens = self._tokens
        if self._needs_refresh(tokens):
            tokens = await self._refresh(used=tokens.access_token, reason="scheduled")
        return tokens

    async def refresh_after_unauthorized(self, used_access_token: str) -> ChatGptTokens:
        """The upstream refused *used_access_token*: refresh, unless another request already did."""
        return await self._refresh(used=used_access_token, reason="unauthorized", force=True)

    async def _refresh(self, *, used: str, reason: str, force: bool = False) -> ChatGptTokens:
        async with self._lock:
            if self._tokens.access_token != used:
                return self._tokens  # refreshed by a concurrent request meanwhile
            lock_fd = await asyncio.to_thread(lock_file, self.path)
            try:
                on_disk = await asyncio.to_thread(read_login_file, self.path)
                if on_disk != self._tokens:
                    # Another process (or the operator's helper) changed the login meanwhile: adopt it.
                    self._set(on_disk)
                    if on_disk.access_token != used and not self._needs_refresh(on_disk):
                        return on_disk
                if not force and not self._needs_refresh(self._tokens):
                    return self._tokens
                fresh = await self._exchange(self._tokens, reason)
                try:
                    await asyncio.to_thread(write_login_file, self.path, fresh, access_path=self._publish_to)
                except OSError as exc:
                    # Keep the rotated token in memory (the old one no longer works); the next refresh retries.
                    logger.error("ChatGPT login refreshed but could not be written back: %s", exc.strerror)
                self._set(fresh)
                logger.info("ChatGPT login refreshed (%s)", reason)
                return fresh
            finally:
                os.close(lock_fd)  # releases the flock

    async def _exchange(self, tokens: ChatGptTokens, reason: str) -> ChatGptTokens:
        settings = self.settings
        body = {
            "client_id": settings.client_id,
            "grant_type": "refresh_token",
            "refresh_reason": reason,
            "refresh_token": tokens.refresh_token,
        }
        try:
            async with asyncio.timeout(settings.refresh_timeout_seconds):
                async with self._http.post(
                    settings.token_url, json=body, headers={"Accept": "application/json"}, allow_redirects=False
                ) as response:
                    raw = await response.content.read(MAX_TOKEN_RESPONSE_BYTES + 1)
                    status = response.status
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise ChatGptRefreshUnreachable(describe_network_error(exc, settings.token_url)) from None
        if status in (400, 401, 403):
            raise ChatGptRefreshRefused(f"ChatGPT token refresh was refused (HTTP {status}); sign in again")
        if status != 200:
            raise ChatGptRefreshUnreachable(f"the ChatGPT token endpoint answered HTTP {status}")
        if len(raw) > MAX_TOKEN_RESPONSE_BYTES:
            raise ChatGptLoginError("ChatGPT token refresh answer is too large")
        try:
            data = json.loads(raw)
        except ValueError:
            raise ChatGptLoginError("ChatGPT token refresh answer is not JSON") from None
        if not isinstance(data, dict):
            raise ChatGptLoginError("ChatGPT token refresh answer is not a JSON object")
        access = token_value(data.get("access_token"), "refreshed access_token")
        assert access is not None
        rotated = token_value(data.get("refresh_token"), "refreshed refresh_token", optional=True)
        id_token = token_value(data.get("id_token"), "refreshed id_token", optional=True)
        now = self._clock()
        expires_in = data.get("expires_in")
        expires_at = (
            now + timedelta(seconds=expires_in)
            if isinstance(expires_in, int) and not isinstance(expires_in, bool) and 0 < expires_in <= 10**8
            else None
        )
        return replace(
            tokens,
            access_token=access,
            refresh_token=rotated or tokens.refresh_token,
            id_token=id_token or tokens.id_token,
            expires_at=expires_at,
            last_refresh=now,
        )

    def _set(self, tokens: ChatGptTokens) -> None:
        if tokens == self._tokens:
            return
        self._tokens = tokens
        self.generation += 1
        for listener in self._listeners:
            listener(tokens)
