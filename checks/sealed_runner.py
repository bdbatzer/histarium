"""The probes' runner client: the HMAC challenge, the runner's proof and the sealed channel, as the control plane's
``clients/runner.py`` (``RunnerClient``, ``SealedWebSocket``) does it.

Since the 4c review (M3) every request and reply body and every WebSocket frame between the control plane and a
runner is sealed with ``shared_data.runner_auth.RunnerChannel`` (ChaCha20-Poly1305, one key per direction from the
runner secret and the request's nonces). The probe scripts (``probe_runner.py``, ``probe_codex.py``,
``probe_agy.py``) run in a container from the sandbox image, next to the runner, and import this module from their
own directory (``probe-image.sh`` mounts it beside them).
"""

from __future__ import annotations

import json
import secrets
from collections.abc import AsyncIterator
from typing import Any

import aiohttp
from shared_data.runner_auth import (  # on the image's import path
    CHALLENGE_PATH,
    KIND_REQUEST,
    KIND_RESPONSE,
    PROOF_HEADER,
    WS_KIND_BINARY,
    WS_KIND_TEXT,
    WS_KINDS,
    RunnerChannel,
    format_authorization,
    request_mac,
    runner_proof,
)


class SealedSocket:
    """A runner WebSocket: frames sealed when sent, opened when received (iterate for ``WSMessage`` values)."""

    def __init__(self, ws: aiohttp.ClientWebSocketResponse, channel: RunnerChannel) -> None:
        self.ws = ws
        self.channel = channel

    async def send_bytes(self, data: bytes) -> None:
        await self.ws.send_bytes(self.channel.seal(data, WS_KIND_BINARY))

    async def send_str(self, data: str) -> None:
        await self.ws.send_bytes(self.channel.seal(data.encode(), WS_KIND_TEXT))

    async def close(self) -> None:
        await self.ws.close()

    def __aiter__(self) -> AsyncIterator[aiohttp.WSMessage]:
        return self._messages()

    async def _messages(self) -> AsyncIterator[aiohttp.WSMessage]:
        async for message in self.ws:
            if message.type is not aiohttp.WSMsgType.BINARY:
                return  # an unsealed frame or a close: the control plane closes the socket too
            kind, data = self.channel.open(message.data, WS_KINDS)  # raises on a changed frame
            if kind == WS_KIND_TEXT:
                yield aiohttp.WSMessage(aiohttp.WSMsgType.TEXT, data.decode(), None)
            else:
                yield aiohttp.WSMessage(aiohttp.WSMsgType.BINARY, data, None)


class SealedRunner:
    """Signed, sealed requests to one runner; ``proofs`` records whether every reply proved the secret."""

    def __init__(self, http: aiohttp.ClientSession, secret: str) -> None:
        self.http = http
        self.secret = secret
        self.proofs: list[bool] = []

    async def _sign(self, method: str, target: str, plaintext: bytes) -> tuple[dict[str, str], RunnerChannel, bytes,
                                                                               str]:  # fmt: skip
        nonce = (await (await self.http.post(CHALLENGE_PATH)).json())["nonce"]
        cnonce = secrets.token_urlsafe(24)
        channel = RunnerChannel(self.secret, nonce, cnonce, runner=False)
        body = channel.seal(plaintext, KIND_REQUEST) if plaintext else b""
        mac = request_mac(self.secret, nonce, method, target, body, cnonce=cnonce)
        return {"Authorization": format_authorization(nonce, mac, cnonce)}, channel, body, runner_proof(
            self.secret, nonce, cnonce)

    async def signed_headers(self, method: str, target: str) -> dict[str, str]:
        """Only the Authorization header (for the probes' replay and refusal checks)."""
        return (await self._sign(method, target, b""))[0]

    async def request(self, method: str, target: str, payload: dict[str, Any] | None = None) -> tuple[int, Any]:
        plaintext = json.dumps(payload).encode() if payload is not None else b""
        headers, channel, body, proof = await self._sign(method, target, plaintext)
        async with self.http.request(method, target, data=body or None, headers=headers) as response:
            raw = await response.read()
            self.proofs.append(response.headers.get(PROOF_HEADER) == proof)
            opened = channel.open(raw, (KIND_RESPONSE,), str(response.status).encode())[1] if raw else b""
            return response.status, json.loads(opened) if opened else None

    async def command(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return await self.request("POST", "/commands", payload)

    async def ws(self, target: str) -> SealedSocket:
        headers, channel, _body, proof = await self._sign("GET", target, b"")
        ws = await self.http.ws_connect(target, headers=headers)
        self.proofs.append(ws._response is not None and ws._response.headers.get(PROOF_HEADER) == proof)
        return SealedSocket(ws, channel)
