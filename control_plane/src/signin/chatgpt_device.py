"""The ChatGPT device-code sign-in for Codex, as ``codex login --device-auth`` (Codex CLI 0.169.0) runs it.

From ``codex-rs/login/src/device_code_auth.rs`` and ``server.rs`` at ``rust-v0.169.0``:

1. ``POST <issuer>/api/accounts/deviceauth/usercode`` with JSON ``{"client_id": ...}`` answers
   ``{"device_auth_id", "user_code" (or "usercode"), "interval" (seconds, as a string)}``; 404 means device
   codes are not enabled for the account's workspace.
2. The operator opens ``<issuer>/codex/device``, signs in and enters the user code (valid 15 minutes).
3. ``POST <issuer>/api/accounts/deviceauth/token`` with JSON ``{"device_auth_id", "user_code"}`` every
   ``interval`` seconds: 403 or 404 while the operator has not finished, 200 with
   ``{"authorization_code", "code_challenge", "code_verifier"}`` when done.
4. ``POST <token_url>`` (``<issuer>/oauth/token``), form-encoded ``grant_type=authorization_code``,
   ``client_id``, ``code``, ``redirect_uri=<issuer>/deviceauth/callback``, ``code_verifier``, answers
   ``{"id_token", "access_token", "refresh_token"}``. The account id is the id token's
   ``https://api.openai.com/auth`` ``chatgpt_account_id`` claim.

Nothing here logs or returns a token except to the caller, which writes the login file
(``signin/service.py``). Network failures raise ``SignInProblem`` with the reason (``netdiag.py``).
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import timedelta

import aiohttp

from ..chatgpt_login import ChatGptLoginError, ChatGptTokens, account_id_from_id_token, token_value
from ..clock import utc_now
from ..config import ChatGptSettings
from .common import SignInProblem, json_object, post

DEVICE_CODE_LIFETIME = timedelta(minutes=15)


@dataclass(frozen=True)
class DeviceCode:
    verification_url: str
    user_code: str
    device_auth_id: str
    interval: float


async def request_device_code(http: aiohttp.ClientSession, settings: ChatGptSettings) -> DeviceCode:
    status, raw = await post(http, f"{settings.issuer}/api/accounts/deviceauth/usercode",
                              json={"client_id": settings.client_id})  # fmt: skip
    if status == 404:
        raise SignInProblem("ChatGPT does not offer device-code sign-in for this account: enable device code "
                            "sign-in for Codex in the account's security settings")  # fmt: skip
    if status != 200:
        raise SignInProblem(f"ChatGPT refused the device-code request (HTTP {status})")
    data = json_object(raw, "device-code")
    device_auth_id = data.get("device_auth_id")
    user_code = data.get("user_code", data.get("usercode"))
    try:
        interval = float(str(data.get("interval", "5")).strip() or "5")
    except ValueError:
        interval = 5.0
    if not isinstance(device_auth_id, str) or not 1 <= len(device_auth_id) <= 512:
        raise SignInProblem("the device-code answer has no device_auth_id")
    if not isinstance(user_code, str) or not re.fullmatch(r"[A-Za-z0-9-]{4,32}", user_code):
        raise SignInProblem("the device-code answer has no user code")
    return DeviceCode(
        verification_url=f"{settings.issuer}/codex/device",
        user_code=user_code,
        device_auth_id=device_auth_id,
        interval=min(max(interval, 1.0), 30.0),
    )


async def wait_for_tokens(
    http: aiohttp.ClientSession, settings: ChatGptSettings, code: DeviceCode, *, lifetime: timedelta
) -> ChatGptTokens:
    """Poll until the operator has entered the code, then exchange it. Raises ``SignInProblem``."""
    deadline = utc_now() + lifetime
    url = f"{settings.issuer}/api/accounts/deviceauth/token"
    while True:
        status, raw = await post(http, url, json={"device_auth_id": code.device_auth_id, "user_code": code.user_code})
        if status == 200:
            break
        if status not in (403, 404):
            raise SignInProblem(f"ChatGPT refused the device-code sign-in (HTTP {status})")
        if utc_now() + timedelta(seconds=code.interval) >= deadline:
            raise TimeoutError("the one-time code expired")
        await asyncio.sleep(code.interval)
    grant = json_object(raw, "device-code token")
    authorization_code, verifier = grant.get("authorization_code"), grant.get("code_verifier")
    if not isinstance(authorization_code, str) or not isinstance(verifier, str):
        raise SignInProblem("the device-code token answer has no authorization code")
    status, raw = await post(http, settings.token_url, data={
        "grant_type": "authorization_code",
        "client_id": settings.client_id,
        "code": authorization_code,
        "redirect_uri": f"{settings.issuer}/deviceauth/callback",
        "code_verifier": verifier,
    })  # fmt: skip
    if status != 200:
        raise SignInProblem(f"ChatGPT refused the code exchange (HTTP {status})")
    tokens = json_object(raw, "token")
    try:
        access = token_value(tokens.get("access_token"), "access_token")
        refresh = token_value(tokens.get("refresh_token"), "refresh_token")
        id_token = token_value(tokens.get("id_token"), "id_token")
    except ChatGptLoginError:
        raise SignInProblem("the token answer is missing a token") from None
    assert access is not None and refresh is not None and id_token is not None
    account = account_id_from_id_token(id_token)
    if account is None:
        raise SignInProblem("the sign-in has no ChatGPT account (no chatgpt_account_id in the id token)")
    return ChatGptTokens(access_token=access, refresh_token=refresh, account_id=account, id_token=id_token,
                         last_refresh=utc_now())  # fmt: skip
