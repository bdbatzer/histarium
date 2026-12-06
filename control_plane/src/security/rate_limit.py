"""Sliding-window rate limiting for the sandbox-facing process (per session, and per peer for auth failures).

In-memory and per process. Also used by the operator process for its
per-session ceremony budgets (``operator_app/auth.py``).
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from collections.abc import Callable

MAX_TRACKED_KEYS = 10_000


class SlidingWindowRateLimiter:
    def __init__(
        self,
        *,
        limit: int,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if limit <= 0:
            raise ValueError("rate limit must be positive")
        if window_seconds <= 0:
            raise ValueError("rate-limit window must be positive")
        self._limit = limit
        self._window_seconds = window_seconds
        self._clock = clock
        self._requests: dict[str, deque[float]] = {}
        self._lock = asyncio.Lock()

    def exceeded(self, key: str) -> bool:
        """True if *key* has no budget left in the current window (records nothing)."""
        cutoff = self._clock() - self._window_seconds
        requests = self._requests.get(key)
        return requests is not None and sum(1 for t in requests if t > cutoff) >= self._limit

    async def allow(self, key: str) -> bool:
        async with self._lock:
            return self.allow_sync(key)

    def allow_sync(self, key: str) -> bool:
        """``allow`` for synchronous callers on the event loop thread."""
        now = self._clock()
        cutoff = now - self._window_seconds
        if len(self._requests) > MAX_TRACKED_KEYS:
            self._requests = {k: v for k, v in self._requests.items() if v and v[-1] > cutoff}
        requests = self._requests.setdefault(key, deque())
        while requests and requests[0] <= cutoff:
            requests.popleft()
        if len(requests) >= self._limit:
            return False
        requests.append(now)
        return True
