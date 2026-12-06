"""Open sandbox connections in this process, and the watcher that cuts them when access is revoked.

Each process registers every long-lived connection it holds for a sandbox:
model streams, CONNECT tunnels and held CONNECTs (the proxy), terminal relays,
event subscriptions and held approval requests (the operator).
Registration carries a ``close`` callback that must cut the connection at
once, without the sandbox's cooperation. A ``close`` that raises is not
counted as closed: the registration stays and is tried again by the next check.

``AccessWatcher`` polls the revocation epoch through an ``AccessSource``
(``StoreAccess`` in the operator; ``sandbox_facing/operator_link.ProxyAccess``
in the proxy, which reads ``access.db`` and acknowledges over the RPC). When it
changes, and in any case every ``full_check_interval`` seconds, it re-checks
every registered connection: those whose token is no longer live, or whose
sandbox is cut off, are closed. The epoch is recorded only after a check
succeeded, so a failed check (a locked store, an unreachable operator) is
retried on the next tick. Each side then acknowledges the pending cutoffs for
itself, which is how a stop learns that the other side's connections are gone. The order
matters: the unacknowledged cutoffs are read first, then the live tokens, the
blocked and suspended sandboxes and the paused tokens in one read transaction
(``AccessSource.access_view``: a Resume or a freeze committing meanwhile is seen
whole or not at all), then connections are closed, and only those cutoff ids are
acknowledged (never one that committed after the close), and never for a
sandbox whose closer failed.
Revocation therefore takes effect within one interval (0.2 s by default) for
open connections, and immediately for new requests (which check the store).

**A freeze holds model streams instead of closing them.** A registration can carry ``hold`` and ``release``
(the proxy's model streams do once their upstream reply has begun, ``Registration.holdable``; before that a freeze
closes them, so a request still waiting for its credential or its connection never goes upstream). While its
sandbox is suspended (frozen, or blocked by the proxy on its way to a freeze) and its token is only suspended, not
revoked, it is held: the proxy keeps reading the upstream reply into memory (bounded by
``max_held_bytes_per_sandbox``) and sends nothing into the sandbox. When the sandbox's access is enabled again and
the token live (the operator's Resume), it is released and delivers what it held, at most 64 KiB per write and
checking ``held`` again between writes (``model_proxy.DRAIN_CHUNK``), so a new freeze stops the drain at once. A
revocation (Shut down, the freeze timeout) or a cut-off closes it as before, discarding what it held; its closer
reserves the exchange's record first (``ProxyRecorder.reserve``), so the ``before_ack`` flush waits for it and the
discarded reply is in the run before the cutoff is acknowledged. Everything else (tunnels, terminals, held
CONNECTs) is closed by a freeze as before. A held stream counts as stopped for the cutoff's acknowledgement:
nothing reaches the sandbox from it.
"""

from __future__ import annotations

import asyncio
import itertools
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from .clock import utc_now
from .store import AccessView, AsyncStore, CutoffRecord, CutoffSide

logger = logging.getLogger(__name__)

FULL_CHECK_INTERVAL = 5.0


class ConnectionKind(StrEnum):
    MODEL_STREAM = "model_stream"
    TUNNEL = "tunnel"
    HELD_REQUEST = "held_request"  # a CONNECT waiting for an operator decision
    TERMINAL = "terminal"
    EVENTS = "events"


@dataclass(eq=False)
class Registration:
    id: int
    kind: ConnectionKind
    sandbox: str
    close: Callable[[], None]
    token_hash: str | None = None
    session_id: str | None = None
    closed: bool = field(default=False)
    hold: Callable[[], None] | None = None  # a model stream: keep reading upstream, send nothing (a freeze)
    release: Callable[[], None] | None = None  # deliver what was held and go on (the Resume)
    held: bool = field(default=False)

    def holdable(self, hold: Callable[[], None], release: Callable[[], None]) -> None:
        """From now on a freeze holds this stream instead of closing it (its upstream reply has begun)."""
        self.hold, self.release = hold, release


class ConnectionRegistry:
    def __init__(self) -> None:
        self._items: dict[int, Registration] = {}
        self._ids = itertools.count(1)

    def register(
        self,
        kind: ConnectionKind,
        sandbox: str,
        close: Callable[[], None],
        *,
        token_hash: str | None = None,
        session_id: str | None = None,
    ) -> Registration:
        registration = Registration(next(self._ids), kind, sandbox, close, token_hash, session_id)
        self._items[registration.id] = registration
        return registration

    def unregister(self, registration: Registration) -> None:
        self._items.pop(registration.id, None)

    def snapshot(self) -> list[Registration]:
        return list(self._items.values())

    def count(self, *, sandbox: str | None = None, kind: ConnectionKind | None = None) -> int:
        return sum(
            1
            for r in self._items.values()
            if (sandbox is None or r.sandbox == sandbox) and (kind is None or r.kind is kind)
        )

    def _close(self, registration: Registration) -> bool | None:
        """True if closed now, False if it was closed already, None if its closer raised (kept for a retry)."""
        if registration.closed:
            self._items.pop(registration.id, None)
            return False
        try:
            registration.close()
        except Exception:  # a failing closer must not stop the others, and is not counted as closed
            logger.exception("closing %s connection for %s failed", registration.kind, registration.sandbox)
            return None
        registration.closed = True
        self._items.pop(registration.id, None)
        return True

    def close_matching(self, predicate: Callable[[Registration], bool]) -> CloseCounts:
        """Close every matching connection; returns per-sandbox counts of closes and of closers that failed."""
        counts = CloseCounts()
        for registration in self.snapshot():
            if not predicate(registration):
                continue
            outcome = self._close(registration)
            if outcome is True:
                counts.closed[registration.sandbox] = counts.closed.get(registration.sandbox, 0) + 1
            elif outcome is None:
                counts.failed[registration.sandbox] = counts.failed.get(registration.sandbox, 0) + 1
        return counts

    def hold_or_release(self, hold: Callable[[Registration], bool], release: Callable[[Registration], bool]) -> None:
        """Hold the holdable registrations *hold* matches and release the held ones *release* matches."""
        for registration in self.snapshot():
            if registration.hold is None or registration.release is None or registration.closed:
                continue
            if not registration.held and hold(registration):
                registration.held = True
                registration.hold()
            elif registration.held and release(registration):
                registration.held = False
                registration.release()

    def close_where(self, predicate: Callable[[Registration], bool]) -> dict[str, int]:
        """Close every matching connection; returns the number closed per sandbox."""
        return self.close_matching(predicate).closed

    def close_sandbox(self, sandbox: str) -> CloseCounts:
        return self.close_matching(lambda r: r.sandbox == sandbox)

    def close_session(self, session_id: str) -> int:
        return sum(self.close_where(lambda r: r.session_id == session_id).values())


@dataclass
class CloseCounts:
    closed: dict[str, int] = field(default_factory=dict)
    failed: dict[str, int] = field(default_factory=dict)

    def closed_for(self, sandbox: str) -> int:
        return self.closed.get(sandbox, 0)

    def failed_for(self, sandbox: str) -> int:
        return self.failed.get(sandbox, 0)


class AccessSource(Protocol):
    """Where a watcher reads access state and acknowledges cutoffs."""

    async def revocation_epoch(self) -> int: ...
    async def unacked_cutoffs(self) -> list[CutoffRecord]: ...
    async def access_view(self, token_hashes: list[str], holdable: list[str]) -> AccessView:
        """Live tokens, blocked and suspended sandboxes and paused tokens, read in one transaction."""
        ...

    async def ack(self, cutoff_id: int, streams_closed: int, at: datetime) -> None: ...


class StoreAccess:
    """The operator's source: its own store, acknowledging for *side* (tests stand in for the proxy with it)."""

    def __init__(self, store: AsyncStore, side: CutoffSide = "operator") -> None:
        self._store = store
        self._side: CutoffSide = side

    async def revocation_epoch(self) -> int:
        return await self._store.run(lambda s: s.revocation_epoch())

    async def unacked_cutoffs(self) -> list[CutoffRecord]:
        side = self._side
        return await self._store.run(lambda s: s.unacked_cutoffs(side))

    async def access_view(self, token_hashes: list[str], holdable: list[str]) -> AccessView:
        return await self._store.run(lambda s: s.access_view(token_hashes, holdable))

    async def ack(self, cutoff_id: int, streams_closed: int, at: datetime) -> None:
        side = self._side
        await self._store.run(lambda s: s.ack_cutoff(cutoff_id, side=side, streams_closed=streams_closed, at=at))


class AccessWatcher:
    """Closes revoked connections in this process and acknowledges cutoffs for its side."""

    def __init__(
        self,
        source: AccessSource,
        registry: ConnectionRegistry,
        *,
        interval: float = 0.2,
        full_check_interval: float = FULL_CHECK_INTERVAL,
        clock: Callable[[], float] = time.monotonic,
        before_ack: Callable[[set[str]], Awaitable[object]] | None = None,
    ) -> None:
        self._before_ack = before_ack  # run before acknowledging cutoffs (the run recorder's flush)
        self._source = source
        self._registry = registry
        self._interval = interval
        self._full_interval = full_check_interval
        self._clock = clock
        self._epoch: int | None = None
        self._last_check: float | None = None
        self._retry = False

    async def check(self) -> dict[str, int]:
        """Close every registered connection that lost access, then acknowledge. Returns closes per sandbox."""
        pending = await self._source.unacked_cutoffs()
        registrations = self._registry.snapshot()
        hashes = [r.token_hash for r in registrations if r.token_hash is not None]
        holdable = [r.token_hash for r in registrations if r.hold is not None and r.token_hash is not None]
        view = await self._source.access_view(hashes, holdable)  # one read: never half of a Resume or a freeze
        live, cut, suspended, paused = view.live, view.blocked, view.suspended, view.paused

        def kept(r: Registration) -> bool:  # a model stream of a frozen sandbox whose token is suspended, not revoked
            return r.hold is not None and r.sandbox in suspended and (
                r.token_hash is None or r.token_hash in paused or r.token_hash in live)

        counts = self._registry.close_matching(
            lambda r: not kept(r) and (r.sandbox in cut or (r.token_hash is not None and r.token_hash not in live))
        )
        self._registry.hold_or_release(
            kept, lambda r: r.sandbox not in cut and (r.token_hash is None or r.token_hash in live)
        )
        self._retry = bool(counts.failed)
        if pending and self._before_ack is not None:
            await self._before_ack({cutoff.sandbox for cutoff in pending})  # bounded by the callee
        now = utc_now()
        reported: set[str] = set()
        for cutoff in reversed(pending):  # newest first: the closes are reported on the latest cutoff
            if counts.failed_for(cutoff.sandbox):
                continue  # not every connection could be closed: no acknowledgement, retried next tick
            count = 0 if cutoff.sandbox in reported else counts.closed_for(cutoff.sandbox)
            reported.add(cutoff.sandbox)
            await self._source.ack(cutoff.cutoff_id, count, now)
        return counts.closed

    async def tick(self) -> None:
        epoch = await self._source.revocation_epoch()
        now = self._clock()
        due = self._last_check is None or now - self._last_check >= self._full_interval
        if epoch != self._epoch or due or self._retry:
            await self.check()
            self._epoch = epoch  # only after the check succeeded
            self._last_check = now

    async def run(self) -> None:
        failing = False
        while True:
            try:
                await self.tick()
                if failing:
                    logger.info("access watcher checks work again")
                failing = False
            except asyncio.CancelledError:
                raise
            except Exception:
                if not failing:  # once per outage (the proxy waiting for the operator would log 5 times a second)
                    logger.exception("access watcher check failed; retrying")
                failing = True
            await asyncio.sleep(self._interval)
