"""Terminal relay between a session's runner WebSocket and one consumer (4b attaches the browser's WebSocket).

The runner leg is opened only after the runner proved the per-start secret
(``RunnerClient.open_terminal``). Framing follows ``shared_data/sessions.py``
section 2, enforced in both directions:

- runner -> consumer: binary frames (1 to 64 KiB of PTY output) are passed
  through unchanged; the only text frame allowed is ``exited``, after which
  the relay ends. Anything else closes the relay (``protocol violation``).
- consumer -> runner: ``send_input`` (bytes, split into 64 KiB frames) and
  ``resize``; ``forward_browser_frame`` validates a raw browser frame
  (binary = input, text = a ``resize`` control frame only) for 4b.

Output is buffered up to ``buffer_bytes`` (1 MiB); a consumer that falls
further behind is cut off (``slow consumer``) rather than blocking the
runner or growing memory. The relay is registered with the
``ConnectionRegistry``, so a security stop or the session's end closes it.

How it ended (``BridgeEnd``) is kept apart, because only one ending means the session ended: the runner's
``exited`` frame. A freeze or cut-off (``access``), the runner's connection closing or dropping without an exit
(``runner``: the harness may well be alive; its close code and reason are logged and kept in ``closed_reason``),
this side's overflow, a framing violation or a close from here are disconnections the operator UI shows as such,
never as an ended session.

Usage (4b)::

    bridge = await supervisor.attach_terminal(sandbox, session_id)
    async for frame in bridge.output():   # bytes, or TerminalExited at the end
        ...
    await bridge.send_input(b"ls\\r")
    await bridge.close()
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from enum import StrEnum
from typing import TypeAlias

from aiohttp import WSMsgType
from shared_data.sessions import (
    TERMINAL_MAX_BINARY_FRAME_BYTES,
    TerminalExited,
    TerminalResize,
    check_frame_size,
    parse_terminal_control_frame,
)

from ..clients.runner import SealedWebSocket
from ..connections import ConnectionKind, ConnectionRegistry

logger = logging.getLogger(__name__)

DEFAULT_BUFFER_BYTES = 1024 * 1024
Frame: TypeAlias = bytes | TerminalExited


class BridgeEnd(StrEnum):
    EXITED = "exited"  # the runner's exited frame: the harness exited and the session ended
    ACCESS = "access"  # closed by a freeze, a cut-off or the session's end (the ConnectionRegistry)
    RUNNER = "runner"  # the runner's connection closed or dropped without an exit frame: the harness may be alive
    SLOW_CONSUMER = "slow_consumer"  # this side's output buffer overflowed
    PROTOCOL = "protocol"  # the runner broke the terminal framing
    CONTROL_PLANE = "control_plane"  # closed here (the browser went away)


class TerminalClosed(RuntimeError):
    """The relay is closed; ``reason`` says why."""


class TerminalProtocolError(ValueError):
    """A frame from the consumer violates the terminal framing (close the browser socket with 1008/1009)."""


class TerminalBridge:
    def __init__(
        self,
        ws: SealedWebSocket,
        *,
        sandbox: str,
        session_id: str,
        registry: ConnectionRegistry,
        buffer_bytes: int = DEFAULT_BUFFER_BYTES,
        on_exit: Callable[[TerminalExited], Awaitable[None]] | None = None,
    ) -> None:
        self.sandbox = sandbox
        self.session_id = session_id
        self._ws = ws
        self._registry = registry
        self._limit = buffer_bytes
        self._queued = 0
        self._queue: asyncio.Queue[Frame | None] = asyncio.Queue()
        self._on_exit = on_exit
        self.closed_reason: str | None = None
        self.end: BridgeEnd | None = None
        self._registration = registry.register(
            ConnectionKind.TERMINAL, sandbox, lambda: self._shutdown("access revoked", BridgeEnd.ACCESS),
            session_id=session_id,
        )
        self._reader = asyncio.create_task(self._read())

    @property
    def closed(self) -> bool:
        return self.closed_reason is not None

    def _shutdown(self, reason: str, end: BridgeEnd) -> None:
        if self.closed_reason is None:
            self.closed_reason = reason
            self.end = end
            self._queue.put_nowait(None)
        self._registry.unregister(self._registration)
        if not self._ws.closed:
            asyncio.ensure_future(self._ws.close())

    async def _read(self) -> None:
        try:
            async for message in self._ws:
                if message.type is WSMsgType.BINARY:
                    data: bytes = message.data
                    if not 1 <= len(data) <= TERMINAL_MAX_BINARY_FRAME_BYTES:
                        self._shutdown("protocol violation: bad output frame size", BridgeEnd.PROTOCOL)
                        return
                    if self._queued + len(data) > self._limit:
                        self._shutdown("slow consumer: output buffer overflow", BridgeEnd.SLOW_CONSUMER)
                        return
                    self._queued += len(data)
                    self._queue.put_nowait(data)
                elif message.type is WSMsgType.TEXT:
                    try:
                        frame = parse_terminal_control_frame(message.data)
                    except ValueError:
                        frame = None
                    if not isinstance(frame, TerminalExited):
                        self._shutdown("protocol violation: unexpected control frame", BridgeEnd.PROTOCOL)
                        return
                    self._queue.put_nowait(frame)
                    if self._on_exit is not None:
                        with contextlib.suppress(Exception):
                            await self._on_exit(frame)
                    self._shutdown("session exited", BridgeEnd.EXITED)
                    return
                else:
                    break
            self._runner_closed()
        except Exception:  # noqa: BLE001 - any failure ends the relay
            logger.exception("terminal relay for %s failed", self.session_id)
            self._shutdown("relay error", BridgeEnd.RUNNER)

    def _runner_closed(self) -> None:
        """The runner's leg ended without an exit frame: say how, here and in the operator's log, since the harness
        may be alive (a runner-side slow-consumer close is 1013, a heartbeat timeout an exception)."""
        if self.closed_reason is not None:
            return  # closed from here first
        code, error = self._ws.close_code, self._ws.exception()
        detail = f"code {code}" + (f", {type(error).__name__}" if error is not None else "")
        logger.warning("the runner's terminal connection for session %s of %s closed without an exit (%s)",
                       self.session_id, self.sandbox, detail)  # fmt: skip
        self._shutdown(f"the runner's connection closed without an exit ({detail})", BridgeEnd.RUNNER)

    async def output(self) -> AsyncIterator[Frame]:
        """PTY output frames, then ``TerminalExited`` if the harness exited. Ends when the relay closes."""
        while True:
            frame = await self._queue.get()
            if frame is None:
                return
            if isinstance(frame, bytes):
                self._queued -= len(frame)
            yield frame

    async def send_input(self, data: bytes) -> None:
        if self.closed:
            raise TerminalClosed(self.closed_reason or "closed")
        for start in range(0, len(data), TERMINAL_MAX_BINARY_FRAME_BYTES):
            await self._ws.send_bytes(data[start : start + TERMINAL_MAX_BINARY_FRAME_BYTES])

    async def resize(self, cols: int, rows: int) -> None:
        if self.closed:
            raise TerminalClosed(self.closed_reason or "closed")
        await self._ws.send_str(TerminalResize(type="resize", cols=cols, rows=rows).model_dump_json())

    async def forward_browser_frame(self, data: bytes | str) -> None:
        """Validate one frame from the browser and forward it. Raises ``TerminalProtocolError`` if invalid."""
        if isinstance(data, bytes):
            try:
                check_frame_size(data, binary=True)
            except ValueError as exc:
                raise TerminalProtocolError(str(exc)) from None
            await self.send_input(data)
            return
        try:
            frame = parse_terminal_control_frame(data)
        except ValueError as exc:
            raise TerminalProtocolError("invalid control frame") from exc
        if not isinstance(frame, TerminalResize):
            raise TerminalProtocolError("the browser may only send resize frames")
        await self.resize(frame.cols, frame.rows)

    async def close(self) -> None:
        self._shutdown("closed by the control plane", BridgeEnd.CONTROL_PLANE)
        self._reader.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self._reader
        if not self._ws.closed:
            await self._ws.close()
