"""Async client for the session runner in a sandbox (``shared_data/sessions.py``, ``shared_data/runner_auth.py``).

Authentication, for every HTTP request and WebSocket upgrade:

1. ``POST /auth/challenge`` -> a single-use nonce.
2. The request carries ``Authorization: Histarium-HMAC nonce=..,mac=..,cnonce=..``;
   the MAC covers method, target and body under the per-start secret, which
   is read from ``<runner_secrets_dir>/<sandbox>`` (written by the launcher,
   mounted read-only) at each exchange, so a restarted sandbox's new secret is
   picked up. The secret never crosses the network.
3. The client always sends a ``cnonce`` and always checks the runner's
   ``Histarium-Runner-Proof`` response header; a missing or wrong proof raises
   ``RunnerAuthError``, as does a 401.
4. Redirects are never followed: a hostile runner could otherwise make this
   process (which has unrestricted egress) call any URL, and carry data both
   ways through the challenge nonce. Every request passes
   ``allow_redirects=False`` and any 3xx is ``RunnerUnavailable``; WebSocket
   upgrades (which aiohttp follows unconditionally) are stopped by a trace hook
   on the session that refuses any redirect before it is followed.

What may be sent only to a proven runner:

- Session tokens: ``start_session`` first makes an authenticated
  ``GET /sessions`` and checks its proof, and sends the token only if that
  passes. The command's own reply must carry a valid proof too; if it does
  not, ``RunnerAuthError.token_sent`` is true and the caller must revoke the
  token at once (``SessionSupervisor`` does).
- Terminal input: ``open_terminal`` returns the WebSocket only after the
  proof on its 101 response has been checked; nothing is written before.

Everything the runner returns is parsed with the strict ``shared_data``
parsers and treated as sandbox-reported data.

Transport (roadmap step 4c): the operator container is on no sandbox network,
so every connection goes through the proxy's runner relay
(``sandbox_facing/relay.py``) over a Unix socket whose other end must be the
proxy's uid (``RelayConnector``). Everything after the request line and headers
is sealed end to end (``shared_data.runner_auth.RunnerChannel``, keys from the
secret, nonce and cnonce): request bodies (a session token is never readable
by the relay), reply bodies bound to their status, and every WebSocket message
in both directions with per-direction sequence numbers (``SealedWebSocket``).
A reply or frame that fails to open is a ``RunnerAuthError`` or closes the
socket, so a compromised relay can deny service and nothing else.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import stat
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import ClientWebSocketResponse
from shared_data.common import OPAQUE_ID_PATTERN
from shared_data.runner_auth import (
    CHALLENGE_PATH,
    KIND_REQUEST,
    KIND_RESPONSE,
    PROOF_HEADER,
    RUNNER_SECRET_MIN_LENGTH,
    SEAL_OVERHEAD,
    WS_KIND_BINARY,
    WS_KIND_TEXT,
    WS_KINDS,
    ChannelError,
    RunnerChannel,
    aiohttp_limit,
    format_authorization,
    request_mac,
    runner_proof,
)
from shared_data.sessions import (
    RUNNER_MAX_MESSAGE_BYTES,
    TERMINAL_MAX_BINARY_FRAME_BYTES,
    InterruptSession,
    RunnerReply,
    RunnerSessionList,
    StartSession,
    StopSession,
    parse_runner_message,
)
from yarl import URL

from ..config import ControlPlaneConfig
from ..rpc.framing import peer_uid

MAX_SECRET_FILE_BYTES = 1024
MAX_RESPONSE_BYTES = 64 * 1024
REQUEST_TIMEOUT = 15.0
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_SESSION_ID_RE = re.compile(OPAQUE_ID_PATTERN)
HEARTBEAT_SECONDS = 30.0


class RunnerClientError(RuntimeError):
    """Base class; messages never include secrets, tokens or sandbox-supplied text."""


class RunnerUnavailable(RunnerClientError):
    """The runner could not be reached, timed out or answered with something unparseable."""


class RunnerAuthError(RunnerClientError):
    """The runner refused our MAC (401) or did not prove it knows the secret.

    ``token_sent`` is true when the failing reply answered a request that carried
    a session token: that token must be revoked.
    """

    def __init__(self, message: str, *, token_sent: bool = False) -> None:
        super().__init__(message)
        self.token_sent = token_sent


class ProofWebSocketResponse(ClientWebSocketResponse):
    """``ClientWebSocketResponse`` that keeps the handshake headers, where the runner proof travels."""

    def __init__(
        self, reader: Any, writer: Any, protocol: Any, response: aiohttp.ClientResponse, *args: Any, **kw: Any
    ) -> None:
        self.handshake_headers: Mapping[str, str] = response.headers
        super().__init__(reader, writer, protocol, response, *args, **kw)


class RunnerRedirectRefused(aiohttp.ClientError):
    """The runner answered with a redirect; it is never followed."""


async def _refuse_redirect(
    _session: aiohttp.ClientSession, _context: Any, _params: aiohttp.TraceRequestRedirectParams
) -> None:
    raise RunnerRedirectRefused("runner answered with a redirect")


ChannelFailure = Callable[[str], Awaitable[None]]
"""Told why a sealed runner WebSocket was closed (a forged, replayed, reordered or unsealed frame)."""


class SealedWebSocket:
    """A runner WebSocket whose messages are sealed both ways; iterate it for opened ``WSMessage`` values.

    A message that fails to open (forged, replayed, reordered or unsealed) closes the socket, ends iteration and is
    reported through *on_failure* (a security event: something between the operator and the runner changed the
    stream; review N8).
    """

    def __init__(self, ws: ClientWebSocketResponse, channel: RunnerChannel, *, label: str = "WebSocket",
                 on_failure: ChannelFailure | None = None) -> None:  # fmt: skip
        self.ws = ws
        self._channel = channel
        self._label = label
        self._on_failure = on_failure

    async def _refuse(self, why: str) -> None:
        await self.ws.close()
        if self._on_failure is not None:
            await self._on_failure(f"{why} on the runner's {self._label}; closed (changed on the way?)")

    @property
    def closed(self) -> bool:
        return self.ws.closed

    async def send_bytes(self, data: bytes) -> None:
        await self.ws.send_bytes(self._channel.seal(data, WS_KIND_BINARY))

    async def send_str(self, data: str) -> None:
        await self.ws.send_bytes(self._channel.seal(data.encode("utf-8"), WS_KIND_TEXT))

    async def close(self) -> bool:
        return await self.ws.close()

    @property
    def close_code(self) -> int | None:
        return self.ws.close_code

    def exception(self) -> BaseException | None:
        return self.ws.exception()

    def __aiter__(self) -> AsyncIterator[aiohttp.WSMessage]:
        return self._messages()

    async def _messages(self) -> AsyncIterator[aiohttp.WSMessage]:
        async for message in self.ws:
            if message.type is not aiohttp.WSMsgType.BINARY:
                if message.type is aiohttp.WSMsgType.TEXT:
                    await self._refuse("an unsealed frame")
                return
            try:
                kind, data = self._channel.open(message.data, WS_KINDS)
            except ChannelError:
                await self._refuse("a sealed frame that failed authentication")
                return
            if kind == WS_KIND_BINARY:
                yield aiohttp.WSMessage(aiohttp.WSMsgType.BINARY, data, None)
            else:
                yield aiohttp.WSMessage(aiohttp.WSMsgType.TEXT, data.decode("utf-8", errors="replace"), None)


async def _read_body(resp: aiohttp.ClientResponse, limit: int) -> bytes:
    """The body to its end, or its first *limit* bytes (one ``read(n)`` may return less: review N7)."""
    body = bytearray()
    while len(body) < limit:
        chunk = await resp.content.read(limit - len(body))
        if not chunk:
            break
        body += chunk
    return bytes(body)


class RelayConnector(aiohttp.UnixConnector):
    """Connects through the proxy's runner relay (``sandbox_facing/relay.py``), checking that the socket's other
    end is the proxy's uid, so a planted socket or a symlink in the relay directory is never talked to."""

    def __init__(self, path: Path, *, server_uid: int) -> None:
        super().__init__(str(path))
        self._server_uid = server_uid

    async def _create_connection(self, req: Any, traces: Any, timeout: Any) -> Any:
        protocol = await super()._create_connection(req, traces, timeout)
        transport = protocol.transport
        sock = transport.get_extra_info("socket") if transport is not None else None
        uid = peer_uid(sock) if sock is not None else None
        if uid != self._server_uid:
            if transport is not None:
                transport.close()
            raise aiohttp.ClientConnectionError(f"the runner relay is uid {uid}, not the proxy's ({self._server_uid})")
        return protocol


def new_runner_http_session(config: ControlPlaneConfig | None = None) -> aiohttp.ClientSession:
    """The HTTP session runner clients need (keeps WebSocket handshake headers for the proof check).

    With *config* (production) every connection goes through the proxy's runner relay; without (tests) it
    connects directly.

    The trace hook refuses every redirect before aiohttp follows it, including
    on ``ws_connect``, which has no ``allow_redirects`` switch.
    """
    trace = aiohttp.TraceConfig()
    trace.on_request_redirect.append(_refuse_redirect)
    connector = RelayConnector(config.relay_socket, server_uid=config.uids.proxy) if config is not None else None
    return aiohttp.ClientSession(
        connector=connector,
        ws_response_class=ProofWebSocketResponse,
        timeout=aiohttp.ClientTimeout(total=None, sock_connect=5.0),
        auto_decompress=False,
        trace_configs=[trace],
    )


def _is_redirect(status: int) -> bool:
    return 300 <= status < 400


def read_runner_secret(path: Path) -> str:
    """Read a per-start runner secret file (no symlinks, size-capped, at least 32 characters)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise RunnerAuthError(f"runner secret unavailable: {exc.strerror}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RunnerAuthError("runner secret is not a regular file")
        data = os.read(fd, MAX_SECRET_FILE_BYTES + 1)
    finally:
        os.close(fd)
    try:
        secret = data.decode("ascii").strip()
    except UnicodeDecodeError:
        raise RunnerAuthError("runner secret is not ASCII") from None
    if len(data) > MAX_SECRET_FILE_BYTES or len(secret) < RUNNER_SECRET_MIN_LENGTH:
        raise RunnerAuthError("runner secret has an invalid length")
    return secret


class RunnerClient:
    def __init__(
        self,
        *,
        sandbox: str,
        base_url: str,
        secret_path: Path,
        http: aiohttp.ClientSession,
        timeout: float = REQUEST_TIMEOUT,
        on_channel_failure: ChannelFailure | None = None,
    ) -> None:
        self.sandbox = sandbox
        self._on_channel_failure = on_channel_failure
        self._base = base_url.rstrip("/")
        self._secret_path = secret_path
        self._http = http
        self._timeout = aiohttp.ClientTimeout(total=timeout)

    def _url(self, target: str) -> URL:
        return URL(self._base + target, encoded=True)

    async def _challenge(self) -> str:
        try:
            async with self._http.post(
                self._url(CHALLENGE_PATH), timeout=self._timeout, allow_redirects=False
            ) as resp:
                raw = await resp.content.read(MAX_RESPONSE_BYTES + 1)
                status = resp.status
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise RunnerUnavailable(f"runner unreachable: {type(exc).__name__}") from None
        if status != 200 or len(raw) > MAX_RESPONSE_BYTES:
            raise RunnerUnavailable(f"runner challenge failed with status {status}")
        try:
            nonce = json.loads(raw)["nonce"]
        except (ValueError, KeyError, TypeError):
            raise RunnerUnavailable("runner challenge is malformed") from None
        if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
            raise RunnerUnavailable("runner challenge is malformed")
        return nonce

    async def _authorization(
        self, method: str, target: str, plaintext: bytes
    ) -> tuple[str, str, str, str, RunnerChannel, bytes]:
        """-> (Authorization, secret, nonce, cnonce, the exchange's channel, the sealed body to send)."""
        secret = read_runner_secret(self._secret_path)
        nonce = await self._challenge()
        cnonce = secrets.token_urlsafe(32)
        channel = RunnerChannel(secret, nonce, cnonce, runner=False)
        body = channel.seal(plaintext, KIND_REQUEST) if plaintext else b""
        header = format_authorization(nonce, request_mac(secret, nonce, method, target, body, cnonce=cnonce), cnonce)
        return header, secret, nonce, cnonce, channel, body

    @staticmethod
    def _check_proof(headers: Mapping[str, str], secret: str, nonce: str, cnonce: str, *, token_sent: bool) -> None:
        proof = headers.get(PROOF_HEADER, "")
        if not hmac.compare_digest(proof.encode("ascii", "replace"), runner_proof(secret, nonce, cnonce).encode()):
            raise RunnerAuthError("runner did not prove knowledge of the secret", token_sent=token_sent)

    async def _request(
        self, method: str, target: str, body: bytes = b"", *, token_sent: bool = False
    ) -> tuple[int, bytes]:
        header, secret, nonce, cnonce, channel, sealed = await self._authorization(method, target, body)
        headers = {"Authorization": header}
        if sealed:
            headers["Content-Type"] = "application/octet-stream"
        try:
            async with self._http.request(
                method, self._url(target), data=sealed or None, headers=headers, timeout=self._timeout,
                allow_redirects=False,
            ) as resp:
                raw = await _read_body(resp, MAX_RESPONSE_BYTES + SEAL_OVERHEAD + 1)
                status, response_headers = resp.status, resp.headers
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise RunnerUnavailable(f"runner request failed: {type(exc).__name__}") from None
        if _is_redirect(status):
            raise RunnerUnavailable(f"runner answered with a redirect ({status}); not followed")
        if status == 401:
            raise RunnerAuthError("runner rejected the request authentication", token_sent=token_sent)
        if status >= 500 and PROOF_HEADER not in response_headers:
            # The relay (or anything on the way) refusing or failing: unavailable, not an authentication failure
            # (which would revoke the session's tokens); a real runner always proves itself (review N7).
            raise RunnerUnavailable(f"runner unreachable (status {status} without a runner proof)")
        self._check_proof(response_headers, secret, nonce, cnonce, token_sent=token_sent)
        if len(raw) > MAX_RESPONSE_BYTES + SEAL_OVERHEAD:
            raise RunnerUnavailable("runner response too large")
        try:
            return status, channel.open(raw, (KIND_RESPONSE,), str(status).encode())[1]
        except ChannelError:
            raise RunnerAuthError("the runner's reply failed authentication (changed on the way?)",
                                  token_sent=token_sent) from None  # fmt: skip

    # -- HTTP API ----------------------------------------------------------

    async def list_sessions(self) -> RunnerSessionList:
        status, raw = await self._request("GET", "/sessions")
        if status != 200:
            raise RunnerUnavailable(f"runner session list failed with status {status}")
        try:
            return RunnerSessionList.model_validate_json(raw)
        except ValueError:
            raise RunnerUnavailable("runner session list is malformed") from None

    async def verify(self) -> RunnerSessionList:
        """An authenticated round trip whose proof is checked. Raises unless the runner is proven."""
        return await self.list_sessions()

    async def _command(self, command: StartSession | InterruptSession | StopSession, *, token: bool) -> RunnerReply:
        body = command.model_dump_json().encode("utf-8")
        if len(body) > RUNNER_MAX_MESSAGE_BYTES:
            raise RunnerClientError("command too large")
        _status, raw = await self._request("POST", "/commands", body, token_sent=token)
        try:
            reply = parse_runner_message(raw)
        except ValueError:
            raise RunnerUnavailable("runner reply is malformed") from None
        if not isinstance(reply, RunnerReply):
            raise RunnerUnavailable("runner answered a command with something other than a reply")
        if reply.command is not None and (reply.command != command.type or reply.session_id != command.session_id):
            raise RunnerUnavailable("runner reply does not match the command")
        return reply

    async def start_session(self, command: StartSession) -> RunnerReply:
        await self.verify()  # the token goes only to a runner that just proved itself
        return await self._command(command, token=True)

    async def interrupt(self, session_id: str) -> RunnerReply:
        return await self._command(InterruptSession(type="interrupt", session_id=session_id), token=False)

    async def stop_session(self, session_id: str) -> RunnerReply:
        return await self._command(StopSession(type="stop_session", session_id=session_id), token=False)

    # -- WebSockets --------------------------------------------------------

    async def _websocket(self, target: str, *, max_msg_size: int, label: str) -> SealedWebSocket:
        header, secret, nonce, cnonce, channel, _body = await self._authorization("GET", target, b"")
        try:
            ws = await self._http.ws_connect(
                self._url(target),
                headers={"Authorization": header},
                max_msg_size=aiohttp_limit(max_msg_size),
                heartbeat=HEARTBEAT_SECONDS,
                timeout=aiohttp.ClientWSTimeout(ws_close=5.0),
            )
        except aiohttp.WSServerHandshakeError as exc:
            if _is_redirect(exc.status):
                raise RunnerUnavailable(f"runner answered with a redirect ({exc.status}); not followed") from None
            if exc.status == 401:
                raise RunnerAuthError("runner rejected the WebSocket authentication") from None
            raise RunnerUnavailable(f"runner WebSocket refused with status {exc.status}") from None
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise RunnerUnavailable(f"runner WebSocket failed: {type(exc).__name__}") from None
        if not isinstance(ws, ProofWebSocketResponse):
            await ws.close()
            raise RunnerClientError("runner HTTP session must use ProofWebSocketResponse")
        try:
            self._check_proof(ws.handshake_headers, secret, nonce, cnonce, token_sent=False)
        except RunnerAuthError:
            await ws.close()
            raise
        return SealedWebSocket(ws, channel, label=label, on_failure=self._on_channel_failure)

    async def open_terminal(self, session_id: str) -> SealedWebSocket:
        """The session's terminal WebSocket, returned only after the runner's proof checked out."""
        if not _SESSION_ID_RE.fullmatch(session_id):
            raise RunnerClientError("invalid session id")
        return await self._websocket(f"/sessions/{session_id}/terminal", max_msg_size=TERMINAL_MAX_BINARY_FRAME_BYTES,
                                     label=f"terminal of session {session_id}")  # fmt: skip

    async def open_events(self) -> SealedWebSocket:
        return await self._websocket("/events", max_msg_size=RUNNER_MAX_MESSAGE_BYTES, label="event stream")
