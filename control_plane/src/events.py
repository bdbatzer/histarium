"""The security-event pipeline: one way in for every source, two durable copies, one way out.

Every component (secret scanner, model proxy, forward proxy, launcher calls,
runner reports, approvals, security stop) calls ``SecurityEventPipeline.emit``.
It builds a ``shared_data.operator_api.SecurityEvent`` (which itself refuses a
source that may not produce the kind: a sandbox report can never look like a
control-plane decision), redacts the summary, appends it to the store's
append-only ``security_events`` table and to ``activity/security-events.jsonl``
(a ``BoundedLog``: rotated, a byte quota per sandbox).

``emit`` never raises because the store failed (the event is then only in
the JSONL file and the service log): callers are refusals and security stops,
which must finish regardless.

**Coalescing.** Kinds a sandbox can trigger at will (``COALESCED_KINDS``:
refusals, rejected credentials, non-stopping secret matches, sandbox reports)
are limited to ``EVENTS_PER_KEY`` per (sandbox, kind, rule) and
``EVENTS_PER_SANDBOX`` per sandbox in each ``WINDOW_SECONDS``; the rest are
counted, and the next emit after the window closes first records one summary
event per key ("N more ... suppressed"). The table is append-only, so this
keeps a misbehaving sandbox from growing it without bound. Critical kinds
(cutoffs, launcher failures, ``stop_sandbox`` matches, state changes) are
never coalesced.

**Resent events.** The proxy keeps an event the operator could not take on its own disk and sends it again
later (``sandbox_facing/operator_link.ProxyEvents``), with the id and time it gave it: an id already stored is
not recorded again, the time is the proxy's (never later than now), and an event recorded at least
``LATE_SECONDS`` after it happened starts its summary with how late it is.

Every recorded event is also mirrored into the sandbox's live run, if any
(``recorder``, ``src/runs/``), as a ``security_event`` entry.

Readers (4b's SSE stream) use ``tail``, which polls the store by sequence
number. The pipeline runs in the operator process only; the proxy's events
arrive over the RPC (``rpc/service.py``: only the kinds the proxy observes).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from shared_data.common import EventSource, new_opaque_id
from shared_data.definitions import SecretRuleAction
from shared_data.operator_api import SecurityEvent, SecurityEventKind, Severity
from shared_data.runs import Provenance, SecurityEventPayload

from .clock import utc_now
from .observability.logfile import BoundedLog
from .runs.recorder import RunRecorder
from .security.redaction import NO_SECRETS
from .store import AsyncStore

logger = logging.getLogger(__name__)

SUMMARY_MAX_CHARS = 512
WINDOW_SECONDS = 60.0
EVENTS_PER_KEY = 10
EVENTS_PER_SANDBOX = 30
LATE_SECONDS = 5.0  # an event recorded this long after it happened says so (the proxy resent it later)

DEFAULT_SEVERITY: dict[SecurityEventKind, Severity] = {
    SecurityEventKind.SECRET_RULE_MATCH: Severity.WARNING,
    SecurityEventKind.PROVIDER_DENIED: Severity.WARNING,
    SecurityEventKind.EGRESS_DENIED: Severity.WARNING,
    SecurityEventKind.CREDENTIAL_REJECTED: Severity.WARNING,
    SecurityEventKind.APPROVAL_EXPIRED: Severity.INFO,
    SecurityEventKind.ACCESS_CUT_OFF: Severity.CRITICAL,
    SecurityEventKind.SANDBOX_RESUMED: Severity.WARNING,
    SecurityEventKind.FREEZE_TIMED_OUT: Severity.CRITICAL,
    SecurityEventKind.STARTED_AFTER_SECURITY_STOP: Severity.WARNING,
    SecurityEventKind.SANDBOX_STATE_CHANGED: Severity.INFO,
    SecurityEventKind.LAUNCHER_FAILED: Severity.CRITICAL,
    SecurityEventKind.CAGE_LAUNCH_FAILED: Severity.CRITICAL,
    SecurityEventKind.ACCESS_DENIED_REPORTED: Severity.WARNING,
    SecurityEventKind.PROXY_MISBEHAVED: Severity.CRITICAL,
    SecurityEventKind.RECORDING_GAP: Severity.WARNING,
    SecurityEventKind.HELD_REPLY_DISCARDED: Severity.WARNING,
    SecurityEventKind.BUDGET_REACHED: Severity.WARNING,
    SecurityEventKind.BUDGET_CONTINUED: Severity.INFO,
}

SEVERITY_FOR_ACTION: dict[SecretRuleAction, Severity] = {
    SecretRuleAction.WARN: Severity.WARNING,
    SecretRuleAction.BLOCK: Severity.WARNING,
    SecretRuleAction.STOP_SANDBOX: Severity.CRITICAL,
}

COALESCED_KINDS = frozenset(
    {
        SecurityEventKind.SECRET_RULE_MATCH,
        SecurityEventKind.PROVIDER_DENIED,
        SecurityEventKind.EGRESS_DENIED,
        SecurityEventKind.CREDENTIAL_REJECTED,
        SecurityEventKind.APPROVAL_EXPIRED,
        SecurityEventKind.ACCESS_DENIED_REPORTED,
        SecurityEventKind.RECORDING_GAP,  # per sandbox and reason (``coalesce_key``)
    }
)

_Key = tuple[str, SecurityEventKind, str | None, SecretRuleAction | None, EventSource]


@dataclass
class _Window:
    start: float
    count: int = 0
    suppressed: int = 0


class SecurityEventPipeline:
    def __init__(
        self,
        store: AsyncStore,
        jsonl_path: Path,
        *,
        clock: Callable[[], float] = time.monotonic,
        recorder: RunRecorder | None = None,
    ) -> None:
        self.recorder = recorder  # mirrors events (and, through approvals.py, approvals) into the live run
        self._store = store
        self._jsonl = BoundedLog(jsonl_path)
        self._clock = clock
        self._windows: dict[_Key, _Window] = {}
        self._sandbox_windows: dict[str, _Window] = {}
        self.suppressed = 0

    async def emit(
        self,
        *,
        sandbox: str,
        kind: SecurityEventKind,
        summary: str,
        source: EventSource = EventSource.CONTROL_PLANE,
        severity: Severity | None = None,
        session_id: str | None = None,
        rule_name: str | None = None,
        rule_action: SecretRuleAction | None = None,
        redact: Callable[[str], str] = NO_SECRETS,
        coalesce_key: str | None = None,
        run_id: str | None = None,
        event_id: str | None = None,
        occurred_at: datetime | None = None,
    ) -> SecurityEvent:
        """Store and log one event and mirror it into the sandbox's live run (or *run_id*, a run that has ended
        but is not sealed yet: a write it can no longer take is the recorder's ``late``; the feed still has it).

        *event_id* and *occurred_at* are the observer's (the proxy's, ``rpc/service.py``): an event already stored
        under that id is not recorded again, and a time later than now is taken as now. An event recorded more
        than ``LATE_SECONDS`` after it happened says so first in its summary."""
        now = utc_now()
        at = now if occurred_at is None else min(occurred_at, now)
        text = redact(summary).replace("\n", " ").strip() or kind.value
        late = (now - at).total_seconds()
        if late >= LATE_SECONDS:
            text = f"Recorded {int(late)} s after it happened: {text}"
        event = SecurityEvent(
            event_id=event_id or new_opaque_id(),
            sandbox=sandbox,
            session_id=session_id,
            source=source,
            kind=kind,
            severity=severity or DEFAULT_SEVERITY[kind],
            occurred_at=at,
            summary=text[:SUMMARY_MAX_CHARS],
            rule_name=rule_name,
            rule_action=rule_action,
        )
        if event_id is not None and await self._store.run(lambda s: s.has_security_event(event.event_id)):
            return event  # a resend of an event already recorded
        await self.flush_suppressed()
        if self._coalesce(event, coalesce_key):
            return event
        await self._record(event, run_id=run_id)
        return event

    def _coalesce(self, event: SecurityEvent, coalesce_key: str | None = None) -> bool:
        """True if this event is suppressed (counted for a later summary)."""
        if event.kind not in COALESCED_KINDS or event.rule_action is SecretRuleAction.STOP_SANDBOX:
            return False
        now = self._clock()
        key: _Key = (event.sandbox, event.kind, event.rule_name or coalesce_key, event.rule_action, event.source)
        window = self._windows.setdefault(key, _Window(now))
        total = self._sandbox_windows.get(event.sandbox)
        if total is None or now - total.start >= WINDOW_SECONDS:
            total = self._sandbox_windows[event.sandbox] = _Window(now)
        if window.count >= EVENTS_PER_KEY or total.count >= EVENTS_PER_SANDBOX:
            window.suppressed += 1
            self.suppressed += 1
            return True
        window.count += 1
        total.count += 1
        return False

    async def flush_suppressed(self, *, everything: bool = False) -> None:
        """Write one summary per window that suppressed events: windows that have closed, or (*everything*, at
        stop) every window. Runs on a timer (``summarise_forever``), never only when the next event comes."""
        now = self._clock()
        due = [k for k, w in self._windows.items() if everything or now - w.start >= WINDOW_SECONDS]
        for key in due:
            window = self._windows.pop(key, None)
            if window is None or not window.suppressed:  # another flush took it, or nothing was suppressed
                continue
            sandbox, kind, rule_name, rule_action, source = key
            rule = kind is SecurityEventKind.SECRET_RULE_MATCH
            what = f" ({rule_name})" if rule_name and not rule else ""  # a gap's reason, say
            span = max(1, int(min(now - window.start, WINDOW_SECONDS)))
            summary = (f"{window.suppressed} more {kind.value} event(s){what} from this sandbox were suppressed in "
                       f"the last {span} s (too many to record one by one)")
            await self._record(
                SecurityEvent(
                    event_id=new_opaque_id(), sandbox=sandbox, session_id=None, source=source, kind=kind,
                    severity=Severity.WARNING, occurred_at=utc_now(),
                    summary=summary[:SUMMARY_MAX_CHARS],
                    rule_name=rule_name if rule else None, rule_action=rule_action,
                )
            )  # fmt: skip

    async def summarise_forever(self, interval: float = WINDOW_SECONDS / 4) -> None:
        """Flush closed windows' summaries every *interval* seconds (the operator runs this as a task)."""
        while True:
            await asyncio.sleep(interval)
            try:
                await self.flush_suppressed()
            except Exception:
                logger.exception("suppressed-event summaries could not be written")

    async def _record(self, event: SecurityEvent, *, run_id: str | None = None) -> None:
        try:
            if await self._store.run(lambda s: s.append_security_event(event)) is None:
                return  # its id was stored meanwhile (two deliveries of one resent event)
        except Exception:  # a full or locked store must not abort the caller (a security stop, a refusal)
            logger.exception("security event could not be stored; kept in %s only", self._jsonl.path.name)
        line = event.model_dump_json()
        await asyncio.to_thread(self._jsonl.append, [line], key=event.sandbox)
        if self.recorder is not None:
            reported = event.source is EventSource.SANDBOX_REPORTED
            try:
                await self.recorder.note(
                    event.sandbox, SecurityEventPayload(event=event), agent_id=event.session_id,
                    provenance=Provenance.REPORTED if reported else Provenance.OBSERVED, at=event.occurred_at,
                    run_id=run_id,
                )  # fmt: skip
            except Exception:  # recording must never stop a security stop or a refusal
                logger.exception("security event could not be queued for the run timeline")
        logger.info("security event", extra={"event": json.loads(line)})

    async def recent(
        self, *, after_seq: int = 0, limit: int = 100, sandbox: str | None = None
    ) -> list[tuple[int, SecurityEvent]]:
        return await self._store.run(lambda s: s.security_events_after(after_seq, limit=limit, sandbox=sandbox))

    async def tail(
        self, *, after_seq: int = 0, sandbox: str | None = None, poll_interval: float = 0.5
    ) -> AsyncIterator[tuple[int, SecurityEvent]]:
        """Yield ``(seq, event)`` for every event after *after_seq*, forever (cancel to stop)."""
        cursor = after_seq
        while True:
            batch = await self.recent(after_seq=cursor, limit=200, sandbox=sandbox)
            for seq, event in batch:
                cursor = seq
                yield seq, event
            if len(batch) < 200:
                await asyncio.sleep(poll_interval)
