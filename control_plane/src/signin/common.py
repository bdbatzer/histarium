"""What the sign-in flows share: the operator-facing error and bounded JSON requests to a provider."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import aiohttp

from ..netdiag import describe_network_error

MAX_ANSWER_BYTES = 64 * 1024
REQUEST_TIMEOUT = 30.0


class SignInProblem(RuntimeError):
    """The sign-in cannot continue; the message is for the operator (never a token)."""


async def post(http: aiohttp.ClientSession, url: str, **kwargs: Any) -> tuple[int, bytes]:
    """POST with a timeout, no redirects and a bounded answer. Network failures raise ``SignInProblem``."""
    try:
        async with asyncio.timeout(REQUEST_TIMEOUT):
            async with http.post(url, allow_redirects=False, headers={"Accept": "application/json"}, **kwargs) as r:
                return r.status, await r.content.read(MAX_ANSWER_BYTES + 1)
    except (aiohttp.ClientError, TimeoutError) as exc:
        raise SignInProblem(describe_network_error(exc, url)) from None


def json_object(raw: bytes, what: str) -> dict[str, Any]:
    if len(raw) > MAX_ANSWER_BYTES:
        raise SignInProblem(f"the {what} answer is too large")
    try:
        data = json.loads(raw)
    except ValueError:
        raise SignInProblem(f"the {what} answer is not JSON") from None
    if not isinstance(data, dict):
        raise SignInProblem(f"the {what} answer is not a JSON object")
    return data
