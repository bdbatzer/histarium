"""The control plane's own Claude sign-in for Claude Code: one long-lived OAuth token and its expiry.

Made by the operator's sign-in from "New session" (``signin/anthropic_oauth.py``: the OAuth flow
``claude setup-token`` uses, a token with the ``user:inference`` scope valid for a year) and written to
``<shared_dir>/credentials/anthropic-oauth.json`` (``ControlPlaneConfig.anthropic_login_path``; 0640, written by
the operator, read by the proxy; checks and atomic writes in ``login_files.py``)::

    {"access_token": "sk-ant-oat01-...", "expires_at": "2027-12-02T10:00:00Z" (optional)}

There is no refresh: when it expires (or Anthropic refuses it) the operator signs in again. An operator who
prefers an API key puts ``ANTHROPIC_API_KEY=`` in ``/etc/histarium/credentials/anthropic.env`` instead; both
at once stop start-up (``sandbox_facing/credentials.py``). Codex's ChatGPT login is ``chatgpt_login.py``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .chatgpt_login import ChatGptLoginError, token_value
from .clock import from_text, to_text
from .login_files import LoginFileError, read_private, write_private

MAX_LOGIN_FILE_BYTES = 16 * 1024
_FIELDS = frozenset({"access_token", "expires_at"})


class AnthropicLoginError(RuntimeError):
    """The sign-in file is malformed or unsafe. Messages never include the token."""


@dataclass(frozen=True)
class AnthropicLogin:
    access_token: str = field(repr=False)
    expires_at: datetime | None = None

    def expired(self, now: datetime) -> bool:
        return self.expires_at is not None and self.expires_at <= now

    def to_json(self) -> str:
        data: dict[str, Any] = {"access_token": self.access_token}
        if self.expires_at is not None:
            data["expires_at"] = to_text(self.expires_at)
        return json.dumps(data, indent=2) + "\n"


def parse_anthropic_login(text: str) -> AnthropicLogin:
    try:
        data = json.loads(text)
    except ValueError:
        raise AnthropicLoginError("Claude sign-in file is not JSON") from None
    if not isinstance(data, dict) or set(data) - _FIELDS:
        raise AnthropicLoginError("Claude sign-in file must be an object with access_token and expires_at")
    try:
        access = token_value(data.get("access_token"), "access_token")
    except ChatGptLoginError:
        raise AnthropicLoginError("Claude sign-in: access_token must be 8-16384 token characters") from None
    assert access is not None
    expires = data.get("expires_at")
    if expires is not None and not isinstance(expires, str):
        raise AnthropicLoginError("Claude sign-in: expires_at must be a UTC timestamp")
    try:
        expires_at = from_text(expires) if expires is not None else None
    except ValueError:
        raise AnthropicLoginError("Claude sign-in: expires_at must be a UTC timestamp") from None
    return AnthropicLogin(access_token=access, expires_at=expires_at)


def read_anthropic_login(path: Path, *, owner_uid: int | None = None) -> AnthropicLogin:
    """Read and check the file (owned by *owner_uid*, default this process). ``FileNotFoundError`` when missing."""
    try:
        return parse_anthropic_login(read_private(path, MAX_LOGIN_FILE_BYTES, owner_uid=owner_uid))
    except LoginFileError as exc:
        raise AnthropicLoginError(str(exc)) from None


def write_anthropic_login(path: Path, login: AnthropicLogin) -> None:
    write_private(path, login.to_json())
