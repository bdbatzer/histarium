"""Terminal WebSocket: ``/api/sandboxes/{name}/sessions/{session_id}/terminal``, browser <-> ``TerminalBridge``.

The handshake is refused (HTTP 403, before any frame) when ``Origin`` is not the
configured origin (``guard.py``) or the session cookie is missing or invalid.
After that, framing is ``shared_data/sessions.py`` section 2 on both legs:

- runner -> browser: PTY output as binary frames, unchanged; ``exited`` as the
  one text frame, then a normal close (1000): the only way the browser learns that
  the session ended. A relay that ends any other way closes with ``DISCONNECTED``'s
  code (4409 ``access_revoked`` after a freeze or cut-off, 4503 when the runner's
  connection closed or this side fell behind, 4502 for a framing violation), so the
  browser shows it disconnected and can reattach (on Resume after a freeze);
- browser -> runner: binary frames are keystrokes, text frames must be a
  ``resize`` control frame; every frame goes through
  ``TerminalBridge.forward_browser_frame``. An oversized frame closes with
  1009, anything else invalid with 1008.

A supervisor refusal (sandbox not running, session ended, ...) is reported
after the handshake as close code ``4000 + HTTP status`` with the error code as
the reason, so the browser can show it. Logging out or removing the device
closes the terminal at once (``auth.StreamRegistry``), and the session is
re-checked every 15 s for expiry (1008).
"""

from __future__ import annotations

import asyncio
import contextlib
import re

from fastapi import APIRouter, WebSocket
from shared_data.common import OPAQUE_ID_PATTERN, is_slug
from shared_data.sessions import TERMINAL_MAX_BINARY_FRAME_BYTES, TERMINAL_MAX_TEXT_FRAME_BYTES, TerminalExited
from starlette.websockets import WebSocketDisconnect, WebSocketState

from ..supervisor import BridgeEnd, SupervisorError, TerminalBridge, TerminalClosed, TerminalProtocolError
from .api_support import SUPERVISOR_STATUS
from .auth import SESSION_COOKIE
from .services import OperatorServices

router = APIRouter()
_OPAQUE_ID = re.compile(OPAQUE_ID_PATTERN)
REAUTH_INTERVAL = 15.0


async def _close(ws: WebSocket, code: int, reason: str = "") -> None:
    if ws.application_state is not WebSocketState.DISCONNECTED:
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await ws.close(code=code, reason=reason)


# How the browser learns that its terminal disconnected without the session ending (only the ``exited`` frame says
# it ended): 4000 + an HTTP-like status and a code word, as for supervisor refusals.
DISCONNECTED: dict[BridgeEnd, tuple[int, str]] = {
    BridgeEnd.ACCESS: (4409, "access_revoked"),  # frozen or cut off: a Resume reattaches it
    BridgeEnd.RUNNER: (4503, "runner_disconnected"),  # the harness may be alive: reconnect
    BridgeEnd.SLOW_CONSUMER: (4503, "slow_consumer"),
    BridgeEnd.PROTOCOL: (4502, "runner_protocol"),
}


async def _to_browser(ws: WebSocket, bridge: TerminalBridge) -> None:
    async for item in bridge.output():
        if isinstance(item, TerminalExited):
            await ws.send_text(item.model_dump_json())
            await _close(ws, 1000)
            return
        await ws.send_bytes(item)
    end = bridge.end
    if end is None or end is BridgeEnd.EXITED:  # the output ends only once the bridge has ended
        raise RuntimeError(f"terminal output ended without its reason ({end})")
    code, word = DISCONNECTED.get(end, (1000, "closed"))
    await _close(ws, code, word)


async def _from_browser(ws: WebSocket, bridge: TerminalBridge) -> None:
    while True:
        message = await ws.receive()
        if message["type"] == "websocket.disconnect":
            return
        data: bytes | str | None = message.get("bytes")
        if data is None:
            data = message.get("text")
        if data is None:
            await _close(ws, 1008, "empty frame")
            return
        size = len(data) if isinstance(data, bytes) else len(data.encode("utf-8"))
        limit = TERMINAL_MAX_BINARY_FRAME_BYTES if isinstance(data, bytes) else TERMINAL_MAX_TEXT_FRAME_BYTES
        if size > limit:
            await _close(ws, 1009, "frame too large")
            return
        try:
            await bridge.forward_browser_frame(data)
        except TerminalProtocolError:
            await _close(ws, 1008, "invalid frame")
            return
        except TerminalClosed:
            return


async def _watch_operator(ws: WebSocket, services: OperatorServices, token: str | None, ended: asyncio.Event) -> None:
    while True:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(ended.wait(), REAUTH_INTERVAL)
        if ended.is_set() or await services.auth.authenticate(token, touch=False) is None:
            await _close(ws, 1008, "signed out")
            return


@router.websocket("/api/sandboxes/{name}/sessions/{session_id}/terminal")
async def terminal(ws: WebSocket, name: str, session_id: str) -> None:
    services: OperatorServices = ws.app.state.services
    token = ws.cookies.get(SESSION_COOKIE)
    operator = await services.auth.authenticate(token)
    if operator is None or not is_slug(name) or not _OPAQUE_ID.fullmatch(session_id):
        await ws.close(code=1008)  # before accept: the handshake fails with 403
        return
    try:
        bridge = await services.supervisor.attach_terminal(name, session_id)
    except SupervisorError as exc:
        await ws.accept()
        await _close(ws, 4000 + SUPERVISOR_STATUS.get(exc.code, 500), exc.code)
        return
    await ws.accept()
    services.audit.record("terminal_attach", sandbox=name, session=session_id, device=operator.record.credential_id)
    ended = asyncio.Event()
    handle = services.auth.streams.register(operator, ended.set)
    tasks = [
        asyncio.create_task(_to_browser(ws, bridge)),
        asyncio.create_task(_from_browser(ws, bridge)),
        asyncio.create_task(_watch_operator(ws, services, token, ended)),
    ]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        services.auth.streams.unregister(handle)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await bridge.close()
        await _close(ws, 1000)
