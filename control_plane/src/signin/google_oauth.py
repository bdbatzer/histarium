"""The Google sign-in for Antigravity CLI: the PKCE paste-code flow agy 1.5.23 runs (harness notes 3.3).

1. The authorize URL ``<authorize_url>?client_id=<agy's client>&redirect_uri=https://antigravity.google/oauth-callback
   &response_type=code&scope=<agy's scopes>&access_type=offline&prompt=consent&code_challenge=<S256 of the
   verifier>&code_challenge_method=S256&state=<state>``. The verifier and state are 32 random bytes, base64url
   without padding; both stay in the control plane.
2. The operator signs in there; the redirect page shows the authorization code. The operator pastes the code, or
   the whole URL of that page (as agy accepts: "paste the authorization code, or the full URL of the page you land
   on"); a URL's ``state`` must be this flow's.
3. ``POST <token_url>`` (``https://oauth2.googleapis.com/token``), form-encoded ``code``, ``client_id``,
   ``client_secret`` (agy's public installed-app values), ``redirect_uri``, ``grant_type=authorization_code`` and
   ``code_verifier``, answers ``{"access_token", "expires_in", "refresh_token", ...}``. Without a refresh token the
   sign-in fails (``prompt=consent`` and ``access_type=offline`` always produce one).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlencode, urlsplit

import aiohttp

from ..clock import utc_now
from ..config import GoogleLoginSettings
from ..google_login import GoogleLoginError, GoogleTokens, expiry_after, google_token
from .common import SignInProblem, json_object, post


def _random() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


@dataclass(frozen=True)
class Authorization:
    """One started sign-in: the URL for the operator and what the exchange needs (kept server-side)."""

    url: str
    state: str = field(repr=False)
    verifier: str = field(repr=False)


def start_authorization(settings: GoogleLoginSettings) -> Authorization:
    verifier, state = _random(), _random()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urlencode({
        "client_id": settings.client_id,
        "redirect_uri": settings.redirect_uri,
        "response_type": "code",
        "scope": settings.scope,
        "access_type": "offline",
        "prompt": "consent",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
    })  # fmt: skip
    return Authorization(url=f"{settings.authorize_url}?{query}", state=state, verifier=verifier)


def pasted_code(pasted: str, authorization: Authorization) -> str:
    """The authorization code in what the operator pasted: the code itself, or the redirect page's whole URL."""
    text = pasted.strip()
    if text.startswith(("https://", "http://")):
        query = parse_qs(urlsplit(text).query)
        codes, states = query.get("code", []), query.get("state", [])
        if len(codes) != 1 or len(states) != 1:
            raise SignInProblem("the pasted address has no single code and state; paste the code the page shows")
        if not hmac.compare_digest(states[0].encode(), authorization.state.encode()):
            raise SignInProblem("this code belongs to another sign-in; start again")
        text = codes[0]
    if not text or len(text) > 2048 or not text.isascii() or not text.isprintable() or " " in text:
        raise SignInProblem("paste the authorization code the page shows (or the page's whole address)")
    return text


async def exchange_code(http: aiohttp.ClientSession, settings: GoogleLoginSettings, authorization: Authorization,
                        pasted: str) -> GoogleTokens:  # fmt: skip
    """Exchange the pasted code for the tokens. Raises ``SignInProblem``."""
    code = pasted_code(pasted, authorization)
    status, raw = await post(http, settings.token_url, data={
        "code": code,
        "client_id": settings.client_id,
        "client_secret": settings.client_secret,
        "redirect_uri": settings.redirect_uri,
        "grant_type": "authorization_code",
        "code_verifier": authorization.verifier,
    })  # fmt: skip
    if status in (400, 401, 403):
        raise SignInProblem(f"Google refused the code (HTTP {status}); start the sign-in again")
    if status != 200:
        raise SignInProblem(f"Google's token endpoint answered HTTP {status}")
    data = json_object(raw, "token")
    if data.get("refresh_token") is None:
        raise SignInProblem("Google returned no refresh token; start the sign-in again")
    try:
        return GoogleTokens(
            access_token=google_token(data.get("access_token"), "access_token"),
            refresh_token=google_token(data.get("refresh_token"), "refresh_token"),
            expires_at=expiry_after(utc_now(), data.get("expires_in")),
            last_refresh=utc_now(),
        )
    except GoogleLoginError as exc:
        raise SignInProblem(str(exc)) from None
