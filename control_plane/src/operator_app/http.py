"""uvicorn settings for the operator port: connection cap, header size and a request-head timeout (review H4).

uvicorn has no request-head timeout: a client could open connections and
send their heads one byte at a time. ``HeadTimeoutH11Protocol`` closes a
connection whose request head is not complete within ``HEAD_TIMEOUT`` seconds
of the connection opening or of the previous response finishing (keep-alive).
``limit_concurrency`` caps connections plus tasks (503 beyond);
``h11_max_incomplete_event_size`` caps the head size.
"""

from __future__ import annotations

import asyncio
from typing import Any

import h11
from uvicorn.protocols.http.h11_impl import H11Protocol

HEAD_TIMEOUT = 10.0
LIMIT_CONCURRENCY = 128
MAX_HEAD_BYTES = 64 * 1024
KEEP_ALIVE_SECONDS = 5


class HeadTimeoutH11Protocol(H11Protocol):
    head_timeout = HEAD_TIMEOUT

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._head_timer: asyncio.TimerHandle | None = None

    def _arm_head_timer(self) -> None:
        self._cancel_head_timer()
        self._head_timer = self.loop.call_later(self.head_timeout, self._head_timed_out)

    def _cancel_head_timer(self) -> None:
        if self._head_timer is not None:
            self._head_timer.cancel()
            self._head_timer = None

    def _head_timed_out(self) -> None:
        self._head_timer = None
        if self.conn.their_state is h11.IDLE and not self.transport.is_closing():
            self.transport.close()

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        self._arm_head_timer()

    def handle_events(self) -> None:
        super().handle_events()
        if self.conn.their_state is not h11.IDLE:
            self._cancel_head_timer()

    def on_response_complete(self) -> None:
        super().on_response_complete()
        if not self.transport.is_closing() and self.conn.their_state is h11.IDLE:
            self._arm_head_timer()

    def connection_lost(self, exc: Exception | None) -> None:
        self._cancel_head_timer()
        super().connection_lost(exc)


def uvicorn_options() -> dict[str, Any]:
    """The bounds every operator-port uvicorn server uses (production and tests)."""
    return {
        "http": HeadTimeoutH11Protocol,
        "limit_concurrency": LIMIT_CONCURRENCY,
        "timeout_keep_alive": KEEP_ALIVE_SECONDS,
        "h11_max_incomplete_event_size": MAX_HEAD_BYTES,
    }
