"""Test doubles that speak the real protocols: the launcher socket, the session runner and a model provider."""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aiohttp import WSMessage, WSMsgType, web
from shared_data.launcher import (
    LauncherAction,
    LauncherReason,
    LauncherResponse,
    SandboxState,
    parse_launcher_request,
    refusal,
)
from shared_data.runner_auth import (
    AUTH_SCHEME,
    CHALLENGE_PATH,
    KIND_REQUEST,
    KIND_RESPONSE,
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
from shared_data.sessions import (
    HookEventReport,
    RunnerReply,
    RunnerSessionInfo,
    RunnerSessionList,
    RunnerSessionState,
    StartSession,
    TerminalExited,
    parse_session_command,
    parse_terminal_control_frame,
)

from src.clock import utc_now

PROOF_KEY = web.RequestKey("proof", str)

# ---------------------------------------------------------------------------
# Launcher
# ---------------------------------------------------------------------------

_RESULT_STATE = {
    LauncherAction.START: SandboxState.RUNNING,
    LauncherAction.STOP: SandboxState.STOPPED,
    LauncherAction.FREEZE: SandboxState.FROZEN,
    LauncherAction.KILL: SandboxState.STOPPED,
}


class FakeLauncher:
    """A Unix-socket server implementing the launcher framing and responses."""

    def __init__(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="gl-", dir="/tmp"))
        self.socket_path = self.dir / "l.sock"
        self.states: dict[str, SandboxState] = {}
        self.calls: list[tuple[LauncherAction, str]] = []
        self.fail: dict[LauncherAction, LauncherReason] = {}
        self.garble: set[LauncherAction] = set()
        self.delay: dict[LauncherAction, float] = {}
        self.on_action: Callable[[LauncherAction, str], Awaitable[None]] | None = None
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> FakeLauncher:
        self._server = await asyncio.start_unix_server(self._handle, path=str(self.socket_path))
        return self

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        line = await reader.readline()
        request = parse_launcher_request(line)
        self.calls.append((request.action, request.sandbox))
        if self.on_action is not None:
            await self.on_action(request.action, request.sandbox)
        await asyncio.sleep(self.delay.get(request.action, 0))
        if request.action in self.garble:
            writer.write(b"not json\n")
        else:
            state = self.states.get(request.sandbox, SandboxState.ABSENT)
            reason = self.fail.get(request.action)
            if request.action is LauncherAction.THAW and reason is None:  # as the launcher: frozen -> running only
                if state in (SandboxState.FROZEN, SandboxState.RUNNING):
                    state = self.states[request.sandbox] = SandboxState.RUNNING
                else:
                    reason = LauncherReason.STATE_NOT_REACHED
            if reason is None and request.action in _RESULT_STATE:
                state = _RESULT_STATE[request.action]
                self.states[request.sandbox] = state
            response = (
                refusal(request.action, request.sandbox, state, reason)
                if reason is not None
                else LauncherResponse(action=request.action, sandbox=request.sandbox, ok=True, state=state)
            )
            writer.write(response.model_dump_json().encode() + b"\n")
        await writer.drain()
        writer.close()


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


@dataclass
class FakeSession:
    command: StartSession
    inputs: list[bytes] = field(default_factory=list)
    resizes: list[tuple[int, int]] = field(default_factory=list)
    interrupted: int = 0
    exited: bool = False
    sockets: list[web.WebSocketResponse] = field(default_factory=list)


BODY_KEY = web.RequestKey("fake_body", bytes)
CHANNEL_KEY = web.RequestKey("fake_channel", RunnerChannel)


class _FakeSealed:
    """The runner's sealed WebSocket, as ``sandbox/src/runner/auth.SealedSocket`` does it."""

    def __init__(self, ws: web.WebSocketResponse, channel: RunnerChannel) -> None:
        self.ws = ws
        self.channel = channel

    @property
    def closed(self) -> bool:
        return self.ws.closed

    async def send_bytes(self, data: bytes) -> None:
        await self.ws.send_bytes(self.channel.seal(data, WS_KIND_BINARY))

    async def send_str(self, data: str) -> None:
        await self.ws.send_bytes(self.channel.seal(data.encode(), WS_KIND_TEXT))

    async def send_unsealed(self, data: bytes) -> None:
        """What a compromised relay could try: inject a frame."""
        await self.ws.send_bytes(data)

    async def close(self, *, code: int = 1000, message: bytes = b"") -> bool:
        return await self.ws.close(code=code, message=message)

    async def messages(self) -> Any:
        async for message in self.ws:
            if message.type is not WSMsgType.BINARY:
                return
            kind, data = self.channel.open(message.data, WS_KINDS)
            if kind == WS_KIND_TEXT:
                yield WSMessage(WSMsgType.TEXT, data.decode(), None)
            else:
                yield WSMessage(WSMsgType.BINARY, data, None)


class FakeRunner:
    """An aiohttp server implementing the runner's HMAC challenge, proof and API.

    ``proof`` selects the runner proof behaviour: ``"valid"``, ``"missing"``, ``"wrong"``,
    or ``"wrong_after_get"`` (a valid proof on ``GET /sessions`` only).
    """

    def __init__(self, secret: str, *, proof: str = "valid") -> None:
        self.secret = secret
        self.proof = proof
        self.nonces: set[str] = set()
        self.sessions: dict[str, FakeSession] = {}
        self.commands: list[str] = []
        self.received_tokens: list[str] = []
        self.received_resume: list[bool] = []
        self.event_queue: asyncio.Queue[str] = asyncio.Queue()
        self.events_sockets: list[web.WebSocketResponse] = []
        self.start_error: str | None = None
        self.start_gate: asyncio.Event | None = None  # set: a start waits for it before listing the session
        self.runner: web.AppRunner | None = None
        self.port = 0
        self.tamper_replies = False  # a relay in the middle changing the sealed replies

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @web.middleware
    async def _auth(self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]):
        if request.path == CHALLENGE_PATH and request.method == "POST":
            nonce = secrets.token_urlsafe(32)
            self.nonces.add(nonce)
            return web.json_response({"nonce": nonce, "expires_in": 30})
        parsed = parse_authorization(request.headers.get("Authorization", ""))
        unauthorized = web.json_response(
            {"error": "unauthorized"}, status=401, headers={"WWW-Authenticate": AUTH_SCHEME}
        )
        if parsed is None:
            return unauthorized
        nonce, mac, cnonce = parsed
        if nonce not in self.nonces:
            return unauthorized
        self.nonces.discard(nonce)
        body = await request.read() if request.body_exists else b""
        expected = request_mac(self.secret, nonce, request.method, request.raw_path, body, cnonce=cnonce)
        if not hmac.compare_digest(mac, expected):
            return unauthorized
        proof = runner_proof(self.secret, nonce, cnonce)
        mode = self.proof
        if mode == "wrong" or (mode == "wrong_after_get" and request.method != "GET"):
            proof = "0" * 64
        if mode != "missing":
            request[PROOF_KEY] = proof
        channel = RunnerChannel(self.secret, nonce, cnonce, runner=True)
        try:
            request[BODY_KEY] = channel.open(body, (KIND_REQUEST,))[1] if body else b""
        except ChannelError:
            return unauthorized
        request[CHANNEL_KEY] = channel
        try:
            response = await handler(request)
        except web.HTTPException as exc:
            response = web.Response(status=exc.status, text=exc.text or exc.reason)
        if isinstance(response, web.WebSocketResponse):
            return response
        payload = response.body if isinstance(response.body, bytes) else b""
        sealed = channel.seal(payload, KIND_RESPONSE, str(response.status).encode())
        if self.tamper_replies:
            sealed = sealed[:-1] + bytes([sealed[-1] ^ 1])  # one bit of the tag
        return web.Response(status=response.status, body=sealed, content_type="application/octet-stream")

    @staticmethod
    async def _add_proof(request: web.Request, response: web.StreamResponse) -> None:
        if PROOF_KEY in request:
            response.headers[PROOF_HEADER] = request[PROOF_KEY]

    async def start(self) -> FakeRunner:
        app = web.Application(middlewares=[self._auth])
        app.on_response_prepare.append(self._add_proof)
        app.router.add_post("/commands", self._commands)
        app.router.add_get("/sessions", self._sessions)
        app.router.add_get("/sessions/{session_id}/terminal", self._terminal)
        app.router.add_get("/events", self._events)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        return self

    async def close(self) -> None:
        for ws in [ws for s in self.sessions.values() for ws in s.sockets] + self.events_sockets:
            await ws.close()
        if self.runner is not None:
            await self.runner.cleanup()

    def _reply(self, command: str, session_id: str, error: str | None = None, status: int = 200) -> web.Response:
        reply = RunnerReply.model_validate_json(
            json.dumps(
                {"type": "reply", "command": command, "session_id": session_id, "ok": error is None, "error": error}
            )
        )
        return web.json_response(text=reply.model_dump_json(), status=status)

    async def _commands(self, request: web.Request) -> web.Response:
        command = parse_session_command(request[BODY_KEY])
        self.commands.append(command.type)
        if isinstance(command, StartSession):
            self.received_tokens.append(command.session_token.get_secret_value())
            self.received_resume.append(command.resume)
            if self.start_gate is not None:
                await self.start_gate.wait()  # a slow launch (Antigravity fetches its CA first): not listed yet
            if self.start_error is not None:
                return self._reply("start_session", command.session_id, self.start_error, 503)
            self.sessions[command.session_id] = FakeSession(command)
            return self._reply("start_session", command.session_id)
        session = self.sessions.get(command.session_id)
        if session is None:
            return self._reply(command.type, command.session_id, "unknown_session", 404)
        if command.type == "interrupt":
            session.interrupted += 1
        else:
            await self.exit_session(command.session_id, 0)
        return self._reply(command.type, command.session_id)

    async def exit_session(self, session_id: str, exit_code: int) -> None:
        session = self.sessions[session_id]
        session.exited = True
        frame = TerminalExited(type="exited", exit_code=exit_code, signal=None).model_dump_json()
        for ws in list(session.sockets):
            if not ws.closed:
                await ws.send_str(frame)
                await ws.close()

    async def _sessions(self, request: web.Request) -> web.Response:
        listing = RunnerSessionList(
            type="session_list",
            sessions=tuple(
                RunnerSessionInfo(
                    session_id=sid,
                    harness=s.command.harness,
                    state=RunnerSessionState.EXITED if s.exited else RunnerSessionState.RUNNING,
                    started_at=utc_now(),
                    exit_code=0 if s.exited else None,
                )
                for sid, s in self.sessions.items()
            ),
        )
        return web.json_response(text=listing.model_dump_json())

    async def _terminal(self, request: web.Request) -> web.StreamResponse:
        session = self.sessions.get(request.match_info["session_id"])
        if session is None:
            raise web.HTTPNotFound()
        raw = web.WebSocketResponse()
        await raw.prepare(request)
        ws = _FakeSealed(raw, request[CHANNEL_KEY])
        session.sockets.append(ws)  # type: ignore[arg-type]
        await ws.send_bytes(b"welcome\r\n")
        async for message in ws.messages():
            if message.type is WSMsgType.BINARY:
                session.inputs.append(message.data)
                await ws.send_bytes(b"echo:" + message.data)
            elif message.type is WSMsgType.TEXT:
                frame = parse_terminal_control_frame(message.data)
                if frame.type == "resize":
                    session.resizes.append((frame.cols, frame.rows))
        return raw

    async def _events(self, request: web.Request) -> web.StreamResponse:
        raw = web.WebSocketResponse()
        await raw.prepare(request)
        ws = _FakeSealed(raw, request[CHANNEL_KEY])
        self.events_sockets.append(ws)  # type: ignore[arg-type]

        async def pump() -> None:
            while True:
                text = await self.event_queue.get()
                await ws.send_str(text)

        task = asyncio.create_task(pump())
        try:
            async for _message in raw:
                break
        finally:
            task.cancel()
        return raw

    def push_event(self, report: HookEventReport | str) -> None:
        self.event_queue.put_nowait(report if isinstance(report, str) else report.model_dump_json())


# ---------------------------------------------------------------------------
# Model provider
# ---------------------------------------------------------------------------


class FakeUpstream:
    """A model provider that records requests. ``stream_chunks`` > 0 streams slowly (for mid-stream cutoffs)."""

    def __init__(self) -> None:
        self.requests: list[dict[str, object]] = []
        self.stream_chunks = 0
        self.chunk_interval = 0.1
        self.response_json: dict[str, object] = {
            "type": "message",
            "model": "claude-test",
            "content": [{"type": "text", "text": "hello from upstream"}],
        }
        self.status_queue: list[int] = []  # statuses for the next requests (then 200)
        self.head_delay = 0.0  # seconds before answering at all (a request waiting for its upstream's reply)
        self.chunk_padding = 0  # bytes added to every streamed chunk
        self.runner: web.AppRunner | None = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> FakeUpstream:
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self._handle)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        return self

    async def close(self) -> None:
        if self.runner is not None:
            await self.runner.cleanup()

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        self.requests.append(
            {"method": request.method, "path_qs": request.path_qs, "headers": dict(request.headers),
             "body": await request.read()}
        )  # fmt: skip
        if self.head_delay:
            await asyncio.sleep(self.head_delay)
        if self.status_queue:
            status = self.status_queue.pop(0)
            if status != 200:
                return web.json_response({"error": {"message": "refused"}}, status=status)
        if not self.stream_chunks:
            return web.json_response(self.response_json, headers={"x-upstream": "1", "set-cookie": "a=b"})
        response = web.StreamResponse(headers={"content-type": "text/event-stream"})
        await response.prepare(request)
        for index in range(self.stream_chunks):
            await response.write(f"data: chunk {index}{' ' * self.chunk_padding}\n\n".encode())
            await asyncio.sleep(self.chunk_interval)
        await response.write_eof()
        return response
