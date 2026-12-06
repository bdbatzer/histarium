"""The Claude sign-in for Claude Code: the OAuth flow ``claude setup-token`` (Claude Code 2.1.325) runs.

From the 2.1.325 binary (its OAuth constants and ``startOAuthFlow`` with ``inferenceOnly`` and
``expiresIn`` for ``setup-token``):

1. The authorize URL ``<authorize_url>?code=true&client_id=<id>&response_type=code&redirect_uri=<manual
   redirect>&scope=user:inference&code_challenge=<S256 of the verifier>&code_challenge_method=S256&state=<state>``
   (``https://claude.com/cai/oauth/authorize`` for a Claude subscription). The verifier and state are 32
   random bytes, base64url without padding; both stay in the control plane.
2. The operator signs in there; the manual redirect page
   (``https://platform.claude.com/oauth/code/callback``) shows ``<code>#<state>``, which the operator
   pastes back into the dialog.
3. ``POST <token_url>`` (``https://platform.claude.com/v1/oauth/token``) with JSON ``{"grant_type":
   "authorization_code", "code", "redirect_uri", "client_id", "code_verifier", "state", "expires_in":
   31536000}`` answers ``{"access_token", "expires_in", ...}``: a one-year token for inference only, used
   like ``CLAUDE_CODE_OAUTH_TOKEN`` (Bearer plus ``anthropic-beta: oauth-2025-04-20``). A refresh token in the
   answer is not kept: the operator signs in again when the token expires.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from datetime import timedelta
from urllib.parse import urlencode

import aiohttp

from ..anthropic_login import AnthropicLogin
from ..chatgpt_login import ChatGptLoginError, token_value
from ..clock import utc_now
from ..config import AnthropicLoginSettings
from .common import SignInProblem, json_object, post


def _random() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


@dataclass(frozen=True)
class Authorization:
    """One started sign-in: the URL for the operator and what the exchange needs (kept server-side)."""

    url: str
    state: str = field(repr=False)
    verifier: str = field(repr=False)


def start_authorization(settings: AnthropicLoginSettings) -> Authorization:
    verifier, state = _random(), _random()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urlencode({
        "code": "true",
        "client_id": settings.client_id,
        "response_type": "code",
        "redirect_uri": settings.redirect_uri,
        "scope": settings.scope,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
    })  # fmt: skip
    return Authorization(url=f"{settings.authorize_url}?{query}", state=state, verifier=verifier)


async def exchange_code(
    http: aiohttp.ClientSession, settings: AnthropicLoginSettings, authorization: Authorization, pasted: str
) -> AnthropicLogin:
    """Exchange the pasted ``<code>#<state>`` for the token. Raises ``SignInProblem``."""
    code, sep, state = pasted.strip().partition("#")
    if not sep or not code or not state:
        raise SignInProblem("paste the whole code the page shows (it contains a #)")
    if not hmac.compare_digest(state.encode(), authorization.state.encode()):
        raise SignInProblem("this code belongs to another sign-in; start again")
    status, raw = await post(http, settings.token_url, json={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": settings.redirect_uri,
        "client_id": settings.client_id,
        "code_verifier": authorization.verifier,
        "state": state,
        "expires_in": settings.expires_in_seconds,
    })  # fmt: skip
    if status in (400, 401, 403):
        raise SignInProblem(f"Anthropic refused the code (HTTP {status}); start the sign-in again")
    if status != 200:
        raise SignInProblem(f"Anthropic's token endpoint answered HTTP {status}")
    data = json_object(raw, "token")
    try:
        access = token_value(data.get("access_token"), "access_token")
    except ChatGptLoginError:
        raise SignInProblem("the token answer has no access token") from None
    assert access is not None
    expires_in = data.get("expires_in")
    expires_at = (
        utc_now() + timedelta(seconds=expires_in)
        if isinstance(expires_in, int) and not isinstance(expires_in, bool) and 0 < expires_in <= 10**9
        else None
    )
    return AnthropicLogin(access_token=access, expires_at=expires_at)
