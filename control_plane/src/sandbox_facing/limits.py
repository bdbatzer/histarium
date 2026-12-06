"""Resource bounds of the sandbox-facing process: connections, concurrent requests and buffered bytes.

Everything arriving on port 8080 comes from an untrusted sandbox, so nothing a
sandbox sends may grow memory without a bound (review finding H4; the proxy
has its own container since step 4c, but serves every sandbox):

- ``ConnectionLimiter``: at most ``max_connections`` open connections in
  total and ``max_connections_per_peer`` per peer address (one sandbox). A
  connection over either limit is closed at once.
- ``RequestBudget``: at most ``max_concurrent_requests_per_sandbox`` model
  requests in flight per sandbox, and a process-wide byte budget for buffered
  request bodies, charged ``PARSE_FACTOR`` times the body size (the body, its
  decoded text and parse tree for scanning). A request that does not fit is
  refused (429 / 503) rather than queued. The bytes of model replies held
  during a freeze (``model_proxy._Relay``) are charged too, once each, to the
  same process-wide budget and to ``max_held_bytes_per_sandbox`` per sandbox:
  a held reply that does not fit is closed (recorded with what was read,
  marked discarded) and reported as a ``held_reply_discarded`` event.

The request head itself is bounded in ``server.py`` (size and time) and the
body by ``max_body_bytes`` and ``body_read_timeout_seconds``. The process also
runs under ``RLIMIT_AS`` (``memory_limit_bytes``), so if all of this were
not enough it ends, and Docker restarts its container (the operator's stop
button is in another container and keeps working).
"""

from __future__ import annotations

import asyncio

from .binding import _ip_of

PARSE_FACTOR = 4


class ConnectionLimiter:
    def __init__(self, *, max_total: int, max_per_peer: int) -> None:
        self._max_total = max_total
        self._max_per_peer = max_per_peer
        self._open: dict[asyncio.BaseTransport, str] = {}

    def admit(self, transport: asyncio.BaseTransport) -> bool:
        """Count a new connection; False (and nothing counted) if it would exceed a limit."""
        self._open = {t: peer for t, peer in self._open.items() if not t.is_closing()}
        peer = _ip_of(transport.get_extra_info("peername")) or "unknown"
        if len(self._open) >= self._max_total:
            return False
        if sum(1 for p in self._open.values() if p == peer) >= self._max_per_peer:
            return False
        self._open[transport] = peer
        return True

    @property
    def open_connections(self) -> int:
        return sum(1 for t in self._open if not t.is_closing())


class RequestBudget:
    def __init__(self, *, per_sandbox: int, total_bytes: int, held_per_sandbox: int) -> None:
        self._per_sandbox = per_sandbox
        self._total = total_bytes
        self._held_per_sandbox = held_per_sandbox
        self._active: dict[str, int] = {}
        self._held: dict[str, int] = {}
        self._reserved = 0

    def enter(self, sandbox: str) -> bool:
        if self._active.get(sandbox, 0) >= self._per_sandbox:
            return False
        self._active[sandbox] = self._active.get(sandbox, 0) + 1
        return True

    def leave(self, sandbox: str) -> None:
        count = self._active.get(sandbox, 0) - 1
        if count > 0:
            self._active[sandbox] = count
        else:
            self._active.pop(sandbox, None)

    def reserve(self, size: int) -> bool:
        charge = size * PARSE_FACTOR
        if self._reserved + charge > self._total:
            return False
        self._reserved += charge
        return True

    def release(self, size: int) -> None:
        self._reserved = max(0, self._reserved - size * PARSE_FACTOR)

    def hold(self, sandbox: str, size: int) -> bool:
        """Charge *size* bytes of a reply held during a freeze; False (nothing charged) when it would pass the
        sandbox's held-bytes limit or the process budget."""
        held = self._held.get(sandbox, 0)
        if held + size > self._held_per_sandbox or self._reserved + size > self._total:
            return False
        self._held[sandbox] = held + size
        self._reserved += size
        return True

    def unhold(self, sandbox: str, size: int) -> None:
        held = self._held.get(sandbox, 0) - size
        if held > 0:
            self._held[sandbox] = held
        else:
            self._held.pop(sandbox, None)
        self._reserved = max(0, self._reserved - size)

    def held_bytes(self, sandbox: str) -> int:
        return self._held.get(sandbox, 0)

    @property
    def reserved_bytes(self) -> int:
        return self._reserved

    def in_flight(self, sandbox: str) -> int:
        return self._active.get(sandbox, 0)

