"""Exit-point approvals: holding an operation for an operator decision, and recording that decision.

Held side (the operator process, on the proxy's ``hold`` RPC for an ``egress``
CONNECT; the proxy keeps the CONNECT open meanwhile and closing it cancels):
``hold_for_decision`` stores a pending
``ApprovalRequest`` with an expiry (at most one hour), registers it so a
security stop can cancel it, and polls the store until it is decided, expires,
is canceled, or the requester disconnects. An approval permits exactly one
forward: the holder must win ``Store.consume_approval`` before proceeding, and
a retry by the sandbox is a new request with a new id.

Operator side (4b's endpoint calls this): ``record_decision`` applies an
``ApprovalDecision`` atomically (``Store.decide_approval``: lookup, binding and
expiry checks and the state change in one transaction), so a second decision
for the same id sees ``already_decided``.

Holds are off by default: an operation outside policy is denied unless the
operator enabled holds for that kind (``set_hold_enabled``; the ``hold`` RPC
answers ``disabled`` otherwise).
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime, timedelta
from enum import StrEnum

from shared_data.common import new_opaque_id
from shared_data.operator_api import (
    APPROVAL_MAX_TTL,
    ApprovalDecision,
    ApprovalDecisionResult,
    ApprovalRequest,
    ApprovalState,
    EgressOperation,
    OracleOperation,
    SecurityEventKind,
    approval_operation_digest,
)
from shared_data.runs import ApprovalPayload

from .clock import utc_now
from .connections import ConnectionKind, ConnectionRegistry
from .events import SecurityEventPipeline
from .store import AsyncStore

HOLD_KINDS = frozenset({"egress", "oracle"})


class HoldOutcome(StrEnum):
    APPROVED = "approved"  # decided, and this holder consumed the single use
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELED = "canceled"  # access cut off, session ended, requester gone, or holder stopped


def _setting_key(kind: str) -> str:
    if kind not in HOLD_KINDS:
        raise ValueError(f"unknown approval kind {kind!r}")
    return f"approvals.{kind}.hold"


async def is_hold_enabled(store: AsyncStore, kind: str) -> bool:
    key = _setting_key(kind)
    return await store.run(lambda s: s.get_setting(key)) == "on"


async def set_hold_enabled(store: AsyncStore, kind: str, enabled: bool) -> None:
    key = _setting_key(kind)
    await store.run(lambda s: s.set_setting(key, "on" if enabled else "off"))


async def _mirror(events: SecurityEventPipeline, request: ApprovalRequest) -> None:
    """Record the approval's current state in the sandbox's live run (``src/runs/``)."""
    if events.recorder is not None:
        await events.recorder.note(request.sandbox, ApprovalPayload(request=request), agent_id=request.session_id)


async def _emit_expired(events: SecurityEventPipeline, request: ApprovalRequest) -> None:
    operation = request.operation
    what = f"{operation.host}:{operation.port}" if isinstance(operation, EgressOperation) else operation.provider.value
    await events.emit(
        sandbox=request.sandbox,
        session_id=request.session_id,
        kind=SecurityEventKind.APPROVAL_EXPIRED,
        summary=f"Approval for {operation.kind} to {what} expired without a decision; denied",
    )


async def hold_for_decision(
    *,
    store: AsyncStore,
    events: SecurityEventPipeline,
    registry: ConnectionRegistry,
    sandbox: str,
    session_id: str,
    token_hash: str | None,
    operation: EgressOperation | OracleOperation,
    ttl_seconds: float,
    poll_interval: float = 0.25,
    requester_gone: asyncio.Event | None = None,
    on_created: asyncio.Event | None = None,
) -> tuple[HoldOutcome, ApprovalRequest]:
    created_at = utc_now()
    ttl = min(timedelta(seconds=ttl_seconds), APPROVAL_MAX_TTL)
    request = ApprovalRequest(
        request_id=new_opaque_id(),
        sandbox=sandbox,
        session_id=session_id,
        operation=operation,
        operation_digest=approval_operation_digest(operation),
        created_at=created_at,
        expires_at=created_at + ttl,
        state=ApprovalState.PENDING,
    )
    await store.run(lambda s: s.create_approval(request))
    await _mirror(events, request)
    closed = asyncio.Event()
    registration = registry.register(
        ConnectionKind.HELD_REQUEST, sandbox, closed.set, token_hash=token_hash, session_id=session_id
    )
    if on_created is not None:
        on_created.set()
    gone = requester_gone or asyncio.Event()
    try:
        while True:
            if closed.is_set() or gone.is_set():
                await store.run(lambda s: s.cancel_approval(request.request_id, at=utc_now()))
                current = await store.run(lambda s: s.get_approval(request.request_id))
                return HoldOutcome.CANCELED, current or request
            current = await store.run(lambda s: s.get_approval(request.request_id))
            if current is None:
                return HoldOutcome.CANCELED, request
            if current.state is ApprovalState.APPROVED:
                consumed = await store.run(lambda s: s.consume_approval(request.request_id, now=utc_now()))
                return (HoldOutcome.APPROVED if consumed else HoldOutcome.CANCELED), current
            if current.state is not ApprovalState.PENDING:
                return HoldOutcome(current.state.value), current
            now = utc_now()
            if now >= current.expires_at:
                expired = await store.run(lambda s: s.expire_approval(request.request_id, now=now))
                if expired is not None:
                    await _emit_expired(events, expired)
                    return HoldOutcome.EXPIRED, expired
                continue  # decided in the meantime: re-read
            await _wait_any((closed, gone), timeout=poll_interval)
    finally:
        registry.unregister(registration)
        with contextlib.suppress(Exception):  # the run timeline gets the final state; never fails the hold
            await _mirror(events, await store.run(lambda s: s.get_approval(request.request_id)) or request)


async def _wait_any(flags: tuple[asyncio.Event, ...], *, timeout: float) -> None:
    waiters = [asyncio.ensure_future(flag.wait()) for flag in flags]
    try:
        await asyncio.wait(waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for waiter in waiters:
            waiter.cancel()


async def record_decision(
    store: AsyncStore, events: SecurityEventPipeline, decision: ApprovalDecision, *, now: datetime | None = None
) -> ApprovalDecisionResult:
    """Apply one operator decision (single use, bound to sandbox, session and digest, before expiry)."""
    at = now or utc_now()
    result, expired = await store.run(lambda s: s.decide_approval(decision, now=at))
    if expired is not None:
        await _emit_expired(events, expired)
    return result


async def expire_due(store: AsyncStore, events: SecurityEventPipeline) -> int:
    """Expire pending requests past their deadline (a safety net for holders that went away)."""
    expired = await store.run(lambda s: s.expire_due_approvals(now=utc_now()))
    for request in expired:
        await _emit_expired(events, request)
    return len(expired)
