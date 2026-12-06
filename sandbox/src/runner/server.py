"""HTTP and WebSocket API of the session runner (aiohttp).

Every request except ``POST /auth/challenge``, including WebSocket upgrades
and unknown paths, must carry a valid single-use HMAC response to a runner
nonce (``shared_data/runner_auth.py``; runner side in ``auth.py``). Endpoints:

``POST /auth/challenge``           unauthenticated: a fresh nonce
``POST /commands``                 one ``SessionCommand`` JSON object -> one ``RunnerReply``
``GET  /sessions``                 ``RunnerSessionList``
``GET  /sessions/{id}/terminal``   WebSocket, framing per ``shared_data.sessions`` section 2
``GET  /events``                   WebSocket, one ``HookEventReport`` per text frame (section 3)

HTTP status codes mirror the reply (200 ok, 400 invalid_command, 404
unknown_session, 409 session_exists/already_exited, 422 harness_unavailable,
503 launch_failed); the body is always the ``RunnerReply``. Request and reply
bodies and every WebSocket message are sealed (``auth.py``, ``SealedSocket``):
the frame limits below apply to the opened plaintext, the sockets accept the
sealing overhead on top.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import weakref

from aiohttp import WSCloseCode, WSMsgType, web
from shared_data.common import OPAQUE_ID_PATTERN
from shared_data.runner_auth import aiohttp_limit
from shared_data.sessions import (
    RUNNER_MAX_MESSAGE_BYTES,
    TERMINAL_MAX_BINARY_FRAME_BYTES,
    TERMINAL_MAX_TEXT_FRAME_BYTES,
    RunnerError,
    RunnerReply,
    TerminalResize,
    parse_session_command,
    parse_terminal_control_frame,
)

from .auth import BODY_KEY, CHANNEL_KEY, NonceStore, SealedSocket, add_runner_proof, auth_middleware
from .config import RunnerConfig
from .events import EventHub
from .sessions import SessionManager
from .streams import Outbox, Signal, pump

logger = logging.getLogger(__name__)

CLOSE_POLICY = WSCloseCode.POLICY_VIOLATION  # 1008
CLOSE_TOO_BIG = WSCloseCode.MESSAGE_TOO_BIG  # 1009
HEARTBEAT_SECONDS = 30.0

MANAGER_KEY = web.AppKey("manager", SessionManager)
HUB_KEY = web.AppKey("hub", EventHub)
SOCKETS_KEY: web.AppKey[weakref.WeakSet[web.WebSocketResponse]] = web.AppKey("sockets", weakref.WeakSet)

_STATUS_FOR_ERROR = {
    RunnerError.INVALID_COMMAND: 400,
    RunnerError.UNKNOWN_SESSION: 404,
    RunnerError.SESSION_EXISTS: 409,
    RunnerError.ALREADY_EXITED: 409,
    RunnerError.HARNESS_UNAVAILABLE: 422,
    RunnerError.LAUNCH_FAILED: 503,
}

def _reply_response(reply: RunnerReply) -> web.Response:
    status = 200 if reply.error is None else _STATUS_FOR_ERROR[reply.error]
    return web.json_response(text=reply.model_dump_json(), status=status)


async def post_command(request: web.Request) -> web.Response:
    raw = request[BODY_KEY]  # read (size-limited by client_max_size), MAC-checked and opened by the middleware
    try:
        command = parse_session_command(raw)  # also rejects anything over the size limit
    except ValueError:
        return _reply_response(
            RunnerReply(type="reply", command=None, session_id=None, ok=False, error=RunnerError.INVALID_COMMAND)
        )
    return _reply_response(await request.app[MANAGER_KEY].handle(command))


async def get_sessions(request: web.Request) -> web.Response:
    return web.json_response(text=request.app[MANAGER_KEY].listing().model_dump_json())


async def _open_socket(request: web.Request, max_msg_size: int) -> SealedSocket:
    ws = web.WebSocketResponse(max_msg_size=aiohttp_limit(max_msg_size), heartbeat=HEARTBEAT_SECONDS)
    await ws.prepare(request)
    request.app[SOCKETS_KEY].add(ws)
    return SealedSocket(ws, request[CHANNEL_KEY])


async def _pump_then_close(ws: SealedSocket, outbox: Outbox) -> None:
    if await pump(ws, outbox) is Signal.END and not ws.closed:
        await ws.close(code=WSCloseCode.OK)


async def terminal(request: web.Request) -> web.StreamResponse:
    session = request.app[MANAGER_KEY].get(request.match_info["session_id"])
    if session is None:
        raise web.HTTPNotFound()
    ws = await _open_socket(request, TERMINAL_MAX_BINARY_FRAME_BYTES)
    outbox = session.attach()
    sender = asyncio.create_task(_pump_then_close(ws, outbox))
    try:
        async for message in ws.messages():
            if message.type is WSMsgType.BINARY:
                if not message.data:
                    await ws.close(code=CLOSE_POLICY, message=b"empty binary frame")
                    break
                await session.write_input(message.data)
            elif message.type is WSMsgType.TEXT:
                if len(message.data.encode("utf-8")) > TERMINAL_MAX_TEXT_FRAME_BYTES:
                    await ws.close(code=CLOSE_TOO_BIG, message=b"text frame too big")
                    break
                try:
                    frame = parse_terminal_control_frame(message.data)
                except ValueError:
                    frame = None
                if not isinstance(frame, TerminalResize):
                    await ws.close(code=CLOSE_POLICY, message=b"invalid control frame")
                    break
                session.resize(frame.cols, frame.rows)
    finally:
        session.detach(outbox)
        outbox.finish()
        sender.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await sender
    return ws.ws


async def events(request: web.Request) -> web.StreamResponse:
    hub = request.app[HUB_KEY]
    ws = await _open_socket(request, 1024)
    outbox = hub.subscribe()
    sender = asyncio.create_task(_pump_then_close(ws, outbox))
    try:
        async for _message in ws.messages():  # this stream is one-way: anything from the client is a violation
            await ws.close(code=CLOSE_POLICY, message=b"the events stream accepts no messages")
            break
    finally:
        hub.unsubscribe(outbox)
        outbox.finish()
        sender.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await sender
    return ws.ws


def create_app(config: RunnerConfig, secret: str, *, manager: SessionManager | None = None) -> web.Application:
    if not secret:
        raise ValueError("the runner secret must not be empty")
    hub = manager.hub if manager is not None else EventHub(
        backlog=config.event_backlog, subscriber_buffer=config.event_subscriber_buffer
    )
    manager = manager or SessionManager(config, hub)
    nonces = NonceStore(
        ttl_seconds=config.auth_nonce_ttl_seconds,
        per_peer=config.auth_nonces_per_peer,
        total=config.auth_nonces_total,
    )
    app = web.Application(
        middlewares=[auth_middleware(secret, nonces, ttl_seconds=config.auth_nonce_ttl_seconds)],
        client_max_size=aiohttp_limit(RUNNER_MAX_MESSAGE_BYTES),
    )
    app.on_response_prepare.append(add_runner_proof)
    app[MANAGER_KEY] = manager
    app[HUB_KEY] = hub
    app[SOCKETS_KEY] = weakref.WeakSet()
    session_path = "/sessions/{session_id:" + OPAQUE_ID_PATTERN.strip("^$") + "}/terminal"
    app.router.add_post("/commands", post_command)
    app.router.add_get("/sessions", get_sessions)
    app.router.add_get(session_path, terminal)
    app.router.add_get("/events", events)

    async def on_startup(_app: web.Application) -> None:
        manager.prepare()

    async def on_shutdown(app: web.Application) -> None:
        await manager.shutdown()
        sockets: weakref.WeakSet[web.WebSocketResponse] = app[SOCKETS_KEY]
        for ws in tuple(sockets):
            await ws.close(code=WSCloseCode.GOING_AWAY, message=b"runner shutting down")

    app.on_startup.append(on_startup)
    app.on_shutdown.append(on_shutdown)
    return app
