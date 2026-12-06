"""Bounded per-consumer outboxes and the WebSocket pump that drains them.

Every WebSocket consumer (a terminal attachment, an events subscriber) gets its
own ``Outbox`` with a fixed budget. Producers never wait for consumers: when a
consumer falls behind by more than its budget, its outbox is discarded and the
pump closes that socket with 1013 and a reason. The harness keeps running and
memory stays bounded; the consumer may reconnect (terminal attachments get the
scrollback replay first, event subscribers the event backlog).
"""

from __future__ import annotations

import asyncio
import enum
from collections import deque
from typing import Protocol

CLOSE_SLOW_CONSUMER = 1013  # "try again later"
SLOW_CONSUMER_REASON = b"slow consumer: output buffer overflow"


class Signal(enum.Enum):
    OVERFLOW = "overflow"
    END = "end"


Frame = bytes | str  # bytes -> binary frame, str -> text frame


class Outbox:
    """FIFO of frames with a budget in bytes (``count_items=False``) or in frames (``count_items=True``)."""

    def __init__(self, limit: int, *, count_items: bool = False) -> None:
        self._limit = limit
        self._count_items = count_items
        self._items: deque[Frame] = deque()
        self._size = 0
        self._wakeup = asyncio.Event()
        self.overflowed = False
        self.finished = False

    @property
    def size(self) -> int:
        return self._size

    def _cost(self, item: Frame) -> int:
        return 1 if self._count_items else len(item)

    def push(self, item: Frame) -> None:
        if self.overflowed or self.finished:
            return
        cost = self._cost(item)
        if self._size + cost > self._limit:
            self.overflowed = True
            self._items.clear()
            self._size = 0
        else:
            self._items.append(item)
            self._size += cost
        self._wakeup.set()

    def finish(self) -> None:
        """No more frames will be pushed; the consumer gets ``Signal.END`` after draining."""
        self.finished = True
        self._wakeup.set()

    async def next(self) -> Frame | Signal:
        while True:
            if self.overflowed:
                return Signal.OVERFLOW
            if self._items:
                item = self._items.popleft()
                self._size -= self._cost(item)
                return item
            if self.finished:
                return Signal.END
            self._wakeup.clear()
            await self._wakeup.wait()


class Socket(Protocol):
    """What the pump sends to: the runner's ``auth.SealedSocket``."""

    @property
    def closed(self) -> bool: ...
    async def send_bytes(self, data: bytes) -> None: ...
    async def send_str(self, data: str) -> None: ...
    async def close(self, *, code: int = 1000, message: bytes = b"") -> bool: ...


async def pump(ws: Socket, outbox: Outbox) -> Signal:
    """Send frames from *outbox* until it ends or overflows. Closes the socket on overflow."""
    while True:
        item = await outbox.next()
        if item is Signal.OVERFLOW:
            await ws.close(code=CLOSE_SLOW_CONSUMER, message=SLOW_CONSUMER_REASON)
            return Signal.OVERFLOW
        if item is Signal.END:
            return Signal.END
        if ws.closed:
            return Signal.END
        try:
            if isinstance(item, bytes):
                await ws.send_bytes(item)
            else:
                await ws.send_str(item)
        except (ConnectionError, RuntimeError):  # the peer went away mid-send
            return Signal.END
