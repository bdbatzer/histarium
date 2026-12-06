"""Runner side of the HMAC challenge-response in ``shared_data/runner_auth.py``.

``NonceStore`` issues single-use nonces with a short expiry, bounded per peer
address and in total, so unauthenticated callers (including a harness
connecting to the runner from inside the sandbox) cannot grow memory or crowd
out the control plane's nonces. ``auth_middleware`` guards every route except
``POST /auth/challenge``, and seals the exchange (``RunnerChannel``): it opens
the request body (handlers read ``request[BODY_KEY]``) and seals every HTTP
reply bound to its status; WebSocket handlers wrap their socket in
``SealedSocket``. The control plane's requests arrive through the proxy's relay,
which can therefore read and change nothing.
"""

from __future__ import annotations

import hmac
import secrets
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable

from aiohttp import WSMessage, WSMsgType, web
from aiohttp.typedefs import Middleware
from shared_data.runner_auth import (
    AUTH_SCHEME,
    CHALLENGE_PATH,
    KIND_REQUEST,
    KIND_RESPONSE,
    NONCE_BYTES,
    PROOF_HEADER,
    WS_KIND_BINARY,
    WS_KIND_TEXT,
    WS_KINDS,
    ChannelError,
    RunnerChannel,
    parse_authorization,
    request_mac,
    runner_proof,
)

Handler = Callable[[web.Request], Awaitable[web.StreamResponse]]
PROOF_KEY = web.RequestKey("runner_proof", str)
CHANNEL_KEY = web.RequestKey("runner_channel", RunnerChannel)
BODY_KEY = web.RequestKey("runner_body", bytes)


class NonceStore:
    def __init__(self, *, ttl_seconds: float, per_peer: int, total: int, clock: Callable[[], float] = time.monotonic):
        self._ttl = ttl_seconds
        self._per_peer = per_peer
        self._total = total
        self._clock = clock
        self._nonces: OrderedDict[str, tuple[str, float]] = OrderedDict()  # nonce -> (peer, expiry), oldest first

    def __len__(self) -> int:
        return len(self._nonces)

    def _purge_expired(self, now: float) -> None:
        for nonce in [n for n, (_, expiry) in self._nonces.items() if expiry < now]:
            del self._nonces[nonce]

    def issue(self, peer: str) -> str:
        now = self._clock()
        self._purge_expired(now)
        mine = [n for n, (p, _) in self._nonces.items() if p == peer]
        for nonce in mine[: max(0, len(mine) - self._per_peer + 1)]:  # a peer only crowds out itself
            del self._nonces[nonce]
        while len(self._nonces) >= self._total:
            self._nonces.popitem(last=False)
        nonce = secrets.token_urlsafe(NONCE_BYTES)
        self._nonces[nonce] = (peer, now + self._ttl)
        return nonce

    def consume(self, nonce: str) -> bool:
        """True if *nonce* was issued and has not expired. Removes it either way (single use)."""
        entry = self._nonces.pop(nonce, None)
        return entry is not None and entry[1] >= self._clock()


def _unauthorized() -> web.Response:
    return web.json_response({"error": "unauthorized"}, status=401, headers={"WWW-Authenticate": AUTH_SCHEME})


def auth_middleware(secret: str, nonces: NonceStore, *, ttl_seconds: float) -> Middleware:
    @web.middleware
    async def middleware(request: web.Request, handler: Handler) -> web.StreamResponse:
        if request.path == CHALLENGE_PATH and request.method == "POST":
            nonce = nonces.issue(request.remote or "unknown")
            return web.json_response({"nonce": nonce, "expires_in": int(ttl_seconds)})

        parsed = parse_authorization(request.headers.get("Authorization", ""))
        if parsed is None:
            return _unauthorized()
        nonce, presented, cnonce = parsed
        if not nonces.consume(nonce):  # consumed before the MAC check: one attempt per nonce
            return _unauthorized()
        body = await request.read() if request.body_exists else b""
        expected = request_mac(secret, nonce, request.method, request.raw_path, body, cnonce=cnonce)
        if not hmac.compare_digest(presented, expected):
            return _unauthorized()
        request[PROOF_KEY] = runner_proof(secret, nonce, cnonce)
        channel = RunnerChannel(secret, nonce, cnonce, runner=True)
        try:
            request[BODY_KEY] = channel.open(body, (KIND_REQUEST,))[1] if body else b""
        except ChannelError:
            return _unauthorized()
        request[CHANNEL_KEY] = channel
        try:
            response = await handler(request)
        except web.HTTPException as exc:
            response = web.Response(status=exc.status, text=exc.text or exc.reason)
        if isinstance(response, web.WebSocketResponse):
            return response
        assert isinstance(response, web.Response)
        payload = response.body if isinstance(response.body, bytes) else b""
        sealed = channel.seal(payload, KIND_RESPONSE, str(response.status).encode())
        return web.Response(status=response.status, body=sealed, content_type="application/octet-stream")

    return middleware


class SealedSocket:
    """A WebSocket whose every message is sealed in both directions (``shared_data.runner_auth``).

    Sends binary messages only: the sealed message's type byte says whether the original frame was binary or text.
    ``messages()`` yields the opened frames as ``WSMessage`` values; a message that fails to open (tampered,
    replayed, reordered) closes the socket with 1008.
    """

    def __init__(self, ws: web.WebSocketResponse, channel: RunnerChannel) -> None:
        self.ws = ws
        self._channel = channel

    @property
    def closed(self) -> bool:
        return self.ws.closed

    async def send_bytes(self, data: bytes) -> None:
        await self.ws.send_bytes(self._channel.seal(data, WS_KIND_BINARY))

    async def send_str(self, data: str) -> None:
        await self.ws.send_bytes(self._channel.seal(data.encode("utf-8"), WS_KIND_TEXT))

    async def close(self, *, code: int = 1000, message: bytes = b"") -> bool:
        return await self.ws.close(code=code, message=message)

    async def messages(self) -> AsyncIterator[WSMessage]:
        async for message in self.ws:
            if message.type is not WSMsgType.BINARY:
                if message.type is WSMsgType.TEXT:
                    await self.ws.close(code=1008, message=b"unsealed frame")
                return
            try:
                kind, data = self._channel.open(message.data, WS_KINDS)
            except ChannelError:
                await self.ws.close(code=1008, message=b"sealed frame failed authentication")
                return
            if kind == WS_KIND_BINARY:
                yield WSMessage(WSMsgType.BINARY, data, None)
            else:
                yield WSMessage(WSMsgType.TEXT, data.decode("utf-8", errors="replace"), None)


async def add_runner_proof(request: web.Request, response: web.StreamResponse) -> None:
    """``on_response_prepare`` hook: attach the runner proof, including to WebSocket 101 responses."""
    proof = request.get(PROOF_KEY)
    if proof is not None:
        response.headers[PROOF_HEADER] = proof
