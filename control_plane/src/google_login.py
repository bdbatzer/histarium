"""The control plane's own Google sign-in for Antigravity CLI: access token, refresh token, expiry.

Antigravity CLI (agy) in a sandbox never holds any of this: its token file is a stand-in holding its session token
(``sandbox/src/runner/adapters/antigravity.py``). The model proxy sends agy's Code Assist calls to
``https://daily-cloudcode-pa.googleapis.com`` with this sign-in's access token, which lasts an hour, and has the
operator refresh it.

Two files, as for the ChatGPT login (the proxy gets only what it injects):

- the sign-in, ``<state_dir>/credentials/google-oauth.json`` (``ControlPlaneConfig.google_login_path``; 0600, the
  operator's alone), with the refresh token::

      {"access_token": "ya29...", "refresh_token": "1//...", "expires_at": "2026-12-05T11:00:00Z",
       "last_refresh": "2026-12-05T10:00:00Z" (optional)}

- what the proxy needs, ``<shared_dir>/credentials/google-access.json`` (``google_access_path``; 0640, group
  ``histarium-proxy``): ``access_token`` and ``expires_at`` (``GoogleAccess``), rewritten after every write of the
  sign-in.

Made by the operator's sign-in from "New session" (``signin/google_oauth.py``: the PKCE paste-code flow agy 1.5.23
runs, with agy's own installed-app client). Refresh: ``POST <google_login.token_url>``
(``https://oauth2.googleapis.com/token``), form-encoded ``client_id``, ``client_secret`` (agy's public installed-app
values, ``config.GoogleLoginSettings``), ``grant_type=refresh_token`` and ``refresh_token``; the answer's
``access_token`` and ``expires_in`` replace the old ones, a ``refresh_token`` in it replaces the old one. When: within
``refresh_margin_seconds`` of the expiry, and once after the upstream answers 401.

Who refreshes: only the operator process, which owns both files, under an ``asyncio.Lock`` and an exclusive ``flock``
on ``<file>.lock`` with the file re-read under it. The proxy reads the access file (read-only mount) and, when its
access token is due or was refused, asks the operator over the RPC (``refresh_google``, naming the used token by its
SHA-256), then re-reads the access file (``GoogleAccessReader``). No value is ever logged or put in an exception.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import aiohttp

from .chatgpt_login import RemoteRefresh, token_sha256
from .clock import from_text, to_text, utc_now
from .config import GoogleLoginSettings
from .login_files import LoginFileError, lock_file, read_private, write_private
from .netdiag import describe_network_error

logger = logging.getLogger(__name__)

MAX_LOGIN_FILE_BYTES = 64 * 1024
MAX_TOKEN_RESPONSE_BYTES = 64 * 1024
_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/=")
_FIELDS = frozenset({"access_token", "refresh_token", "expires_at", "last_refresh"})


class GoogleLoginError(RuntimeError):
    """The sign-in is missing, malformed or cannot be refreshed. Messages never include a token."""


class GoogleRefreshRefused(GoogleLoginError):
    """Google refused the refresh: the operator has to sign in again."""


class GoogleRefreshUnreachable(GoogleLoginError):
    """Google's token endpoint could not be reached; the message says why (DNS, connect, TLS, timeout)."""


def google_token(value: object, name: str) -> str:
    if not isinstance(value, str) or not 8 <= len(value) <= 16384 or not set(value) <= _TOKEN_CHARS:
        raise GoogleLoginError(f"Google sign-in: {name} must be 8-16384 token characters")
    return value


def _time(value: object, name: str, *, optional: bool = False) -> datetime | None:
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise GoogleLoginError(f"Google sign-in: {name} must be a UTC timestamp")
    try:
        return from_text(value)
    except ValueError:
        raise GoogleLoginError(f"Google sign-in: {name} must be a UTC timestamp") from None


def expiry_after(now: datetime, expires_in: object) -> datetime:
    """When a token that lasts *expires_in* seconds (Google's answer) expires; a missing value is an error."""
    if not isinstance(expires_in, int) or isinstance(expires_in, bool) or not 0 < expires_in <= 10**8:
        raise GoogleLoginError("Google's token answer has no valid expires_in")
    return now + timedelta(seconds=expires_in)


@dataclass(frozen=True)
class GoogleTokens:
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_at: datetime
    last_refresh: datetime | None = None

    def secret_values(self) -> tuple[str, ...]:
        return (self.access_token, self.refresh_token)

    def to_json(self) -> str:
        data: dict[str, Any] = {"access_token": self.access_token, "refresh_token": self.refresh_token,
                                "expires_at": to_text(self.expires_at)}  # fmt: skip
        if self.last_refresh is not None:
            data["last_refresh"] = to_text(self.last_refresh)
        return json.dumps(data, indent=2) + "\n"


def _object(text: str, what: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except ValueError:
        raise GoogleLoginError(f"{what} is not JSON") from None
    if not isinstance(data, dict):
        raise GoogleLoginError(f"{what} must be a JSON object")
    return data


def parse_login(text: str) -> GoogleTokens:
    data = _object(text, "Google sign-in file")
    unknown = sorted(set(data) - _FIELDS)
    if unknown:
        raise GoogleLoginError(f"Google sign-in file has unknown keys: {', '.join(unknown)}")
    expires_at = _time(data.get("expires_at"), "expires_at")
    assert expires_at is not None
    return GoogleTokens(
        access_token=google_token(data.get("access_token"), "access_token"),
        refresh_token=google_token(data.get("refresh_token"), "refresh_token"),
        expires_at=expires_at,
        last_refresh=_time(data.get("last_refresh"), "last_refresh", optional=True),
    )


def read_login_file(path: Path, *, owner_uid: int | None = None) -> GoogleTokens:
    """Read and check the sign-in (``login_files.read_private``). ``FileNotFoundError`` when it is missing."""
    try:
        return parse_login(read_private(path, MAX_LOGIN_FILE_BYTES, owner_uid=owner_uid))
    except LoginFileError as exc:
        raise GoogleLoginError(str(exc)) from None


@dataclass(frozen=True)
class GoogleAccess:
    """What the proxy injects (and nothing else): the access token and when it expires."""

    access_token: str = field(repr=False)
    expires_at: datetime

    def secret_values(self) -> tuple[str, ...]:
        return (self.access_token,)

    def to_json(self) -> str:
        return json.dumps({"access_token": self.access_token, "expires_at": to_text(self.expires_at)}, indent=2) + "\n"


def parse_access(text: str) -> GoogleAccess:
    data = _object(text, "Google access file")
    if set(data) != {"access_token", "expires_at"}:
        raise GoogleLoginError("Google access file must hold access_token and expires_at only")
    expires_at = _time(data.get("expires_at"), "expires_at")
    assert expires_at is not None
    return GoogleAccess(google_token(data.get("access_token"), "access_token"), expires_at)


def read_access_file(path: Path, *, owner_uid: int | None = None) -> GoogleAccess:
    """Read and check the proxy's access file. ``FileNotFoundError`` when it is missing."""
    try:
        return parse_access(read_private(path, MAX_LOGIN_FILE_BYTES, owner_uid=owner_uid))
    except LoginFileError as exc:
        raise GoogleLoginError(str(exc)) from None


def write_login_file(path: Path, tokens: GoogleTokens, *, access_path: Path) -> None:
    """Atomically replace the sign-in (0600), then the proxy's access file (0640)."""
    write_private(path, tokens.to_json(), mode=0o600)
    write_private(access_path, GoogleAccess(tokens.access_token, tokens.expires_at).to_json())


class GoogleAccessReader:
    """The proxy's view of the sign-in: the access file only. ``tokens()`` for a request (asking the operator to
    refresh first when the access token is about to expire), ``refresh_after_unauthorized()`` after a 401."""

    def __init__(self, path: Path, settings: GoogleLoginSettings, *, owner_uid: int, remote: RemoteRefresh,
                 clock: Callable[[], datetime] = utc_now) -> None:  # fmt: skip
        self.path = path
        self.settings = settings
        self._owner = owner_uid
        self._remote = remote
        self._clock = clock
        self._access = read_access_file(path, owner_uid=owner_uid)
        self._lock = asyncio.Lock()
        self.generation = 0

    @property
    def current(self) -> GoogleAccess:
        return self._access

    def adopt(self, access: GoogleAccess) -> None:
        if access != self._access:
            self._access = access
            self.generation += 1

    def _due(self, access: GoogleAccess) -> bool:
        return access.expires_at - timedelta(seconds=self.settings.refresh_margin_seconds) <= self._clock()

    async def tokens(self) -> GoogleAccess:
        access = self._access
        if self._due(access):
            access = await self._refresh(access.access_token, force=False)
        return access

    async def refresh_after_unauthorized(self, used_access_token: str) -> GoogleAccess:
        return await self._refresh(used_access_token, force=True)

    async def _refresh(self, used: str, *, force: bool) -> GoogleAccess:
        async with self._lock:
            if self._access.access_token != used:
                return self._access
            outcome = await self._remote(token_sha256(used), force)
            if outcome in ("refused", "no_login"):
                raise GoogleRefreshRefused("the operator could not refresh the Google sign-in; sign in again")
            if outcome == "unreachable":
                raise GoogleRefreshUnreachable("the operator could not reach Google's token endpoint")
            self.adopt(await asyncio.to_thread(read_access_file, self.path, owner_uid=self._owner))
            return self._access


class GoogleLogin:
    """The operator's loaded sign-in. ``tokens()`` for a request or the status check, ``refresh_after_unauthorized()``
    after a 401. Every write also publishes the proxy's access file."""

    def __init__(self, path: Path, settings: GoogleLoginSettings, *, http: aiohttp.ClientSession, publish_to: Path,
                 clock: Callable[[], datetime] = utc_now) -> None:  # fmt: skip
        self.path = path
        self.settings = settings
        self._http = http
        self._publish_to = publish_to
        self._clock = clock
        self._tokens = read_login_file(path)
        self._lock = asyncio.Lock()

    @classmethod
    def load(cls, path: Path, settings: GoogleLoginSettings, *, http: aiohttp.ClientSession,
             publish_to: Path) -> GoogleLogin | None:  # fmt: skip
        """The sign-in at *path*, or None if there is no file. Raises ``GoogleLoginError`` on an unsafe file."""
        try:
            return cls(path, settings, http=http, publish_to=publish_to)
        except FileNotFoundError:
            return None

    @property
    def current(self) -> GoogleTokens:
        return self._tokens

    def _due(self, tokens: GoogleTokens) -> bool:
        return tokens.expires_at - timedelta(seconds=self.settings.refresh_margin_seconds) <= self._clock()

    async def tokens(self) -> GoogleTokens:
        tokens = self._tokens
        if self._due(tokens):
            tokens = await self._refresh(used=tokens.access_token, force=False)
        return tokens

    async def refresh_after_unauthorized(self, used_access_token: str) -> GoogleTokens:
        return await self._refresh(used=used_access_token, force=True)

    async def _refresh(self, *, used: str, force: bool) -> GoogleTokens:
        async with self._lock:
            if self._tokens.access_token != used:
                return self._tokens
            lock_fd = await asyncio.to_thread(lock_file, self.path)
            try:
                on_disk = await asyncio.to_thread(read_login_file, self.path)
                if on_disk != self._tokens:  # a sign-in or another refresh wrote it meanwhile
                    self._tokens = on_disk
                    if on_disk.access_token != used and not self._due(on_disk):
                        return on_disk
                if not force and not self._due(self._tokens):
                    return self._tokens
                fresh = await self._exchange(self._tokens)
                try:
                    await asyncio.to_thread(write_login_file, self.path, fresh, access_path=self._publish_to)
                except OSError as exc:
                    logger.error("Google sign-in refreshed but could not be written back: %s", exc.strerror)
                self._tokens = fresh
                logger.info("Google sign-in refreshed (%s)", "refused upstream" if force else "due")
                return fresh
            finally:
                os.close(lock_fd)

    async def _exchange(self, tokens: GoogleTokens) -> GoogleTokens:
        settings = self.settings
        form = {"client_id": settings.client_id, "client_secret": settings.client_secret,
                "grant_type": "refresh_token", "refresh_token": tokens.refresh_token}  # fmt: skip
        try:
            async with asyncio.timeout(settings.refresh_timeout_seconds):
                async with self._http.post(settings.token_url, data=form, headers={"Accept": "application/json"},
                                           allow_redirects=False) as response:  # fmt: skip
                    raw = await response.content.read(MAX_TOKEN_RESPONSE_BYTES + 1)
                    status = response.status
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise GoogleRefreshUnreachable(describe_network_error(exc, settings.token_url)) from None
        if status in (400, 401, 403):
            raise GoogleRefreshRefused(f"Google refused the token refresh (HTTP {status}); sign in again")
        if status != 200:
            raise GoogleRefreshUnreachable(f"Google's token endpoint answered HTTP {status}")
        if len(raw) > MAX_TOKEN_RESPONSE_BYTES:
            raise GoogleLoginError("Google's token answer is too large")
        data = _object(raw.decode("utf-8", errors="replace"), "Google's token answer")
        now = self._clock()
        rotated = data.get("refresh_token")
        return replace(
            tokens,
            access_token=google_token(data.get("access_token"), "refreshed access_token"),
            refresh_token=google_token(rotated, "refreshed refresh_token") if rotated is not None
            else tokens.refresh_token,
            expires_at=expiry_after(now, data.get("expires_in")),
            last_refresh=now,
        )  # fmt: skip
