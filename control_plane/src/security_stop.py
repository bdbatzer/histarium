"""The whole-sandbox freeze, run by the operator process (the only one with the store and the launcher).

It starts from an operator action (Emergency freeze) or from the proxy: a ``stop_sandbox`` secret match there
blocks the sandbox in the proxy at once and asks for this stop over the RPC (``cut_off``, naming the matched
rules; ``SessionSupervisor.proxy_cut_off``).

A freeze suspends, it does not revoke: the operator may Resume the same processes later (``SessionSupervisor.
resume``: the launcher's thaw, then ``Store.lift_suspension``), or Shut down destroys them; a frozen sandbox not
resumed within its definition's ``security.freeze_timeout_minutes`` is shut down by the control plane.

Order (``docs/security-overview.md`` section 5, "Pause and Kill"):

1. **Access suspended, without the sandbox.** In one store transaction (``Store.suspend_sandbox``): access set
   to ``suspended``, so every session token of the sandbox is refused (kept, not revoked), with the stored
   ``Suspension``: what froze it (the operator, the definition's rules the proxy named, the credential tripwire)
   and the freeze timeout's deadline; its pending and approved-but-unused approvals canceled, the revocation
   epoch bumped (``access.db``, which the proxy reads). Then this process closes its own connections for the
   sandbox (``ConnectionRegistry``) and acknowledges its side of the cutoff row; the proxy closes its streams
   and tunnels through its ``AccessWatcher`` and acknowledges its side over the RPC.
2. **Process stop by the launcher.** ``freeze`` (Docker pause) of the whole
   container, while the proxy's acknowledgement is awaited (at most
   ``ack_timeout``). The freeze is started *before* step 1's store write and
   runs concurrently with it (review H2), and step 1 uses its own store
   connection (``cutoff_store``, its own thread), so neither waits behind the
   operator's other writes, many of which the proxy can trigger over the RPC.
   ``ProcessStop`` reports the state the launcher observed after the freeze
   and whether it is the expected one; ``None`` if the launcher could not be
   reached for it. Destroying the frozen container is a
   separate, later action: the graceful stop (shut down), which revokes every
   token for good, leaves access cut off and needs the operator's step-up (or
   the freeze timeout).

Step 2 always runs, even when step 1 failed (a full or locked store): then the
freeze is the only thing that stops the sandbox's traffic, and
``AccessCutoff.completed`` is false. Step 1 also records the freeze as the
sandbox's requested outcome (``Store.request_outcome``): every launcher answer
is recorded against it (``Store.outcome_attempted``), and until the launcher
reports the sandbox frozen (or stopped) the supervisor keeps asking
(``SessionSupervisor.enforce_outcomes``, also after a restart). A repeated
attempt that fails the same way raises no new event. ``AccessCutoff`` is ``completed`` only
when the store recorded the cutoff and both sides confirmed closing every
connection they held for the sandbox (a closer that raised counts as not
closed). A store failure while recording the outcome is logged, never raised.

The two facts are reported separately in ``StopResult`` and stored. Nothing here, and nothing the proxy or a
sandbox can send, resumes a frozen sandbox: only the operator's Resume through the operator API, with a passkey
step-up, lifts a suspension, and only after the launcher confirmed the container running again.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime

from shared_data.common import EventSource
from shared_data.definitions import ProjectDefinition, SecretRuleAction
from shared_data.launcher import LauncherAction, LauncherReason, SandboxState
from shared_data.operator_api import (
    AccessCutoff,
    AccessState,
    FreezeTrigger,
    OutcomeRequest,
    ProcessStop,
    RequestedOutcome,
    SecurityEventKind,
    SessionProcessState,
    Severity,
    StopReason,
    StopResult,
    Suspension,
    SystemAlarmKind,
)

from .clients.launcher import LauncherClient, LauncherUnavailable
from .clock import utc_now
from .connections import ConnectionRegistry
from .events import SecurityEventPipeline
from .runs.recorder import RunRecorder
from .runs.sessions import end_session_recorded
from .security.secret_scanner import CREDENTIAL_RULE_NAMES
from .store import AsyncStore, CutoffSide
from .system_alarms import SystemAlarms

logger = logging.getLogger(__name__)

_CONFIRMED_STATES: dict[LauncherAction, frozenset[SandboxState]] = {
    LauncherAction.FREEZE: frozenset({SandboxState.FROZEN}),
    LauncherAction.STOP: frozenset({SandboxState.STOPPED, SandboxState.ABSENT}),
}


def freeze_cause(
    definition: ProjectDefinition | None, reported: tuple[str, ...]
) -> tuple[FreezeTrigger, tuple[str, ...]]:
    """What froze a sandbox, from the rule names the proxy reported, checked against the definition the sandbox runs
    under: ``(trigger, the definition's stop_sandbox rules among them)``. Only those names are ever shown; a name
    the definition does not have (and that is not the credential tripwire's) makes the cause ``unknown_rule``."""
    stop_rules = {r.name for r in definition.secret_rules if r.action is SecretRuleAction.STOP_SANDBOX} \
        if definition is not None else set()  # fmt: skip
    known = tuple(sorted({name for name in reported if name in stop_rules}))
    rest = {name for name in reported if name not in stop_rules}
    if rest & CREDENTIAL_RULE_NAMES:
        return FreezeTrigger.CREDENTIAL, known
    if rest:
        return FreezeTrigger.UNKNOWN_RULE, known
    return FreezeTrigger.SECRET_RULE, known


def describe_freeze(trigger: FreezeTrigger, rules: tuple[str, ...]) -> str:
    """The freeze's cause in Histarium's own words (rule names come from the host's definition)."""
    named = f"secret rule {', '.join(rules)} matched" if rules else ""
    if trigger is FreezeTrigger.OPERATOR:
        return "Emergency freeze by the operator"
    if trigger is FreezeTrigger.SECRET_RULE:
        return named
    if trigger is FreezeTrigger.CREDENTIAL:
        return "one of Histarium's own credentials was in a request" + (f"; {named}" if named else "")
    return "the proxy reported a stop_sandbox match of a rule this sandbox's definition does not have" + (
        f"; {named}" if named else "")


def describe_suspension(suspension: Suspension) -> str:
    """When and why a sandbox was frozen (every cause, oldest first), for the Resume confirmation and the events."""
    first, *later = suspension.causes
    text = f"frozen at {first.at:%Y-%m-%d %H:%M:%S} UTC: {describe_freeze(first.trigger, first.rules)}"
    for cause in later:
        text += f"; then at {cause.at:%H:%M:%S} UTC: {describe_freeze(cause.trigger, cause.rules)}"
    return text


@dataclass(frozen=True)
class PendingStop:
    """Step 1 done (or failed); step 2 (the launcher) still to run."""

    sandbox: str
    reason: StopReason
    requested_at: datetime
    session_id: str | None
    cutoff_id: int | None  # None: the store could not record the cutoff
    sessions_suspended: int
    sessions_revoked: int
    approvals_canceled: int
    closed_here: int
    closed_cleanly: bool  # every local closer succeeded


class SecurityStopper:
    def __init__(
        self,
        *,
        store: AsyncStore,
        launcher: LauncherClient,
        events: SecurityEventPipeline,
        registry: ConnectionRegistry,
        ack_timeout: float = 2.0,
        ack_poll_interval: float = 0.05,
        recorder: RunRecorder | None = None,
        cutoff_store: AsyncStore | None = None,
        alarms: SystemAlarms | None = None,
    ) -> None:
        self._recorder = recorder
        self.alarms = alarms or SystemAlarms()
        self._store = store
        self._cutoff_store = cutoff_store or store
        self._launcher = launcher
        self._events = events
        self._registry = registry
        self._side: CutoffSide = "operator"
        self._other: CutoffSide = "sandbox_facing"  # the proxy, which acknowledges over the RPC
        self._ack_timeout = ack_timeout
        self._ack_poll = ack_poll_interval

    async def security_stop(
        self,
        sandbox: str,
        *,
        reason: StopReason,
        trigger: FreezeTrigger,
        rules: tuple[str, ...] = (),
        session_id: str | None = None,
    ) -> StopResult:
        requested_at = utc_now()  # before the freeze is sent: its answer belongs to this request
        freeze = self.start_freeze(sandbox)
        pending = await self.cut_off(sandbox, reason=reason, trigger=trigger, rules=rules, session_id=session_id,
                                     requested_at=requested_at)  # fmt: skip
        return await self.stop_process(pending, freeze=freeze)

    def start_freeze(self, sandbox: str) -> asyncio.Task[ProcessStop | None]:
        """Step 2's launcher call, started at once (before and alongside the store write of step 1)."""
        return asyncio.create_task(self.launcher_action(sandbox, LauncherAction.FREEZE))

    async def proxy_cause(self, sandbox: str, reported: tuple[str, ...]) -> tuple[FreezeTrigger, tuple[str, ...]]:
        """The cause of a proxy-reported match, checked against the sandbox's definition snapshot (``freeze_cause``).
        A store that cannot be read leaves only the credential tripwire's names recognisable."""
        try:
            record = await self._cutoff_store.run(lambda s: s.get_sandbox(sandbox))
        except Exception:
            logger.exception("the definition of %s could not be read to name its freeze's cause", sandbox)
            record = None
        return freeze_cause(record.definition if record is not None else None, reported)

    async def cut_off(
        self,
        sandbox: str,
        *,
        reason: StopReason,
        trigger: FreezeTrigger,
        rules: tuple[str, ...] = (),
        requested_at: datetime,
        session_id: str | None = None,
    ) -> PendingStop:
        """Step 1. Never raises: a store failure is reported in the result, and step 2 must still run.
        *requested_at* is taken before the freeze was sent (``start_freeze``)."""
        cutoff = None
        detail = describe_freeze(trigger, rules)
        try:
            why = f"{reason.value}: {detail}"[:200]
            cutoff = await self._cutoff_store.run(
                lambda s: s.suspend_sandbox(sandbox, trigger=trigger, rules=rules, reason=why, at=requested_at)
            )
        except Exception as exc:
            logger.exception("the suspension of %s could not be recorded; freezing anyway", sandbox)
            self.alarms.raise_alarm(
                SystemAlarmKind.SUSPENSION_NOT_RECORDED, sandbox,
                f"{sandbox} is being frozen, but its suspension could not be stored ({type(exc).__name__}): the store "
                "may show its access enabled. Its tokens are refused while the container is frozen; Start asks for "
                "a passkey while the launcher reports it frozen. Check the state store, then shut it down.",
            )  # fmt: skip
        else:
            self.alarms.clear(SystemAlarmKind.SUSPENSION_NOT_RECORDED, sandbox)
        try:  # kept until the launcher confirms the freeze, retried by the supervisor
            await self._cutoff_store.run(lambda s: s.request_outcome(sandbox, RequestedOutcome.FROZEN, at=requested_at))
            self.alarms.clear(SystemAlarmKind.OUTCOME_NOT_RECORDED, sandbox)
        except Exception as exc:
            logger.exception("the freeze of %s could not be recorded as requested", sandbox)
            self.alarms.raise_alarm(
                SystemAlarmKind.OUTCOME_NOT_RECORDED, sandbox,
                f"The freeze of {sandbox} could not be stored as requested ({type(exc).__name__}), so it is "
                "not retried if the launcher does not confirm it or the control plane restarts. Check the sandbox's "
                "state and freeze it again.",
            )  # fmt: skip
        counts = self._registry.close_sandbox(sandbox)  # closed whether or not the store worked
        clean = not counts.failed_for(sandbox)
        if cutoff is not None and clean:
            await self._ack_own(cutoff.cutoff_id, counts.closed_for(sandbox))
        if cutoff is None:
            summary = "The suspension could not be recorded (state store failure); freezing the sandbox instead"
        elif await self._is_cut_off(sandbox):
            summary = (
                f"Access cut off ({reason.value}; nothing left to resume): {cutoff.sessions_revoked} session(s) "
                f"revoked, {counts.closed_for(sandbox)} connection(s) closed here, {cutoff.approvals_canceled} "
                "approval(s) canceled"
            )
        else:
            summary = (
                f"Access suspended ({reason.value}): {cutoff.sessions_suspended} session(s) suspended until the "
                f"operator resumes or shuts down the sandbox, {counts.closed_for(sandbox)} connection(s) closed "
                f"here, {cutoff.approvals_canceled} approval(s) canceled"
            )
        await self._events.emit(
            sandbox=sandbox, kind=SecurityEventKind.ACCESS_CUT_OFF, summary=f"{summary}. Cause: {detail}",
            session_id=session_id,
        )  # fmt: skip
        return PendingStop(
            sandbox=sandbox, reason=reason, requested_at=requested_at, session_id=session_id,
            cutoff_id=cutoff.cutoff_id if cutoff else None,
            sessions_suspended=cutoff.sessions_suspended if cutoff else 0,
            sessions_revoked=cutoff.sessions_revoked if cutoff else 0,
            approvals_canceled=cutoff.approvals_canceled if cutoff else 0,
            closed_here=counts.closed_for(sandbox), closed_cleanly=clean,
        )  # fmt: skip

    async def _is_cut_off(self, sandbox: str) -> bool:
        try:
            record = await self._cutoff_store.run(lambda s: s.get_sandbox(sandbox))
        except Exception:
            logger.exception("the access of %s could not be read back", sandbox)
            return False
        return record is not None and record.access is AccessState.CUT_OFF

    async def _ack_own(self, cutoff_id: int, closed: int) -> None:
        side = self._side
        try:
            await self._cutoff_store.run(
                lambda s: s.ack_cutoff(cutoff_id, side=side, streams_closed=closed, at=utc_now())
            )
        except Exception:
            logger.exception("could not acknowledge cutoff %s", cutoff_id)

    async def wait_for_other_side(self, cutoff_id: int | None) -> tuple[bool, int]:
        """Wait (at most ``ack_timeout``) until the proxy acknowledged; ``(acknowledged, closed there)``."""
        if cutoff_id is None:
            return False, 0
        other = self._other
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._ack_timeout
        while True:
            try:
                cutoff = await self._cutoff_store.run(lambda s: s.get_cutoff(cutoff_id))
            except Exception:
                logger.exception("cannot read cutoff %s", cutoff_id)
                cutoff = None
            if cutoff is not None and cutoff.acked_by(other):
                return True, cutoff.closed_by(other)
            if loop.time() >= deadline:
                return False, 0
            await asyncio.sleep(self._ack_poll)

    async def stop_process(
        self, pending: PendingStop, *, freeze: asyncio.Task[ProcessStop | None] | None = None
    ) -> StopResult:
        """Step 2: the freeze (*freeze* if already started), while the proxy's acknowledgement is awaited."""
        ack_wait = asyncio.create_task(self.wait_for_other_side(pending.cutoff_id))
        try:
            process_stop = await (freeze if freeze is not None else self.start_freeze(pending.sandbox))
        finally:
            acknowledged, closed_there = await ack_wait
        # The freeze may have answered before step 1 recorded the request: record its answer against it now.
        sent = pending.requested_at  # the freeze was sent after this
        if process_stop is None:
            await self._attempted(pending.sandbox, sent, utc_now(), None)
        else:
            await self._attempted(pending.sandbox, sent, process_stop.observed_at, process_stop.observed_state,
                                  process_stop.reason, process_stop.message)  # fmt: skip
        completed = pending.cutoff_id is not None and pending.closed_cleanly and acknowledged
        closed = pending.closed_here + closed_there
        access_cutoff = AccessCutoff(
            completed=completed,
            completed_at=utc_now() if completed else None,
            sessions_suspended=pending.sessions_suspended,
            sessions_revoked=pending.sessions_revoked,
            streams_closed=closed,
            approvals_canceled=pending.approvals_canceled,
        )
        await self._report_cutoff(pending, access_cutoff, acknowledged)
        result = StopResult(
            sandbox=pending.sandbox,
            reason=pending.reason,
            requested_at=pending.requested_at,
            access_cutoff=access_cutoff,
            process_stop=process_stop,
        )
        try:
            await self._store.run(lambda s: s.record_stop(result))
        except Exception:
            logger.exception("stop result for %s could not be stored", pending.sandbox)
        return result

    async def _report_cutoff(self, pending: PendingStop, cutoff: AccessCutoff, acknowledged: bool) -> None:
        """A second, explicit event when the cutoff is not complete (the first one was sent in step 1)."""
        if cutoff.completed or pending.cutoff_id is None:
            return
        problems = []
        if not pending.closed_cleanly:
            problems.append("some connections in this process could not be closed")
        if not acknowledged:
            problems.append("the proxy did not confirm closing its connections")
        await self._events.emit(
            sandbox=pending.sandbox,
            kind=SecurityEventKind.ACCESS_CUT_OFF,
            summary=f"Access cutoff incomplete: {'; '.join(problems)}",
            session_id=pending.session_id,
        )

    async def _attempted(
        self,
        sandbox: str,
        sent_at: datetime,
        at: datetime,
        observed: SandboxState | None,
        reason: LauncherReason | None = None,
        message: str | None = None,
    ) -> tuple[OutcomeRequest | None, OutcomeRequest | None]:
        """Record an answer (*observed* None: no launcher) against the sandbox's requested outcome; ``(before,
        after)`` as ``Store.outcome_attempted`` returns them."""
        try:
            return await self._store.run(lambda s: s.outcome_attempted(
                sandbox, sent_at=sent_at, at=at, observed=observed, reason=reason, message=message))  # fmt: skip
        except Exception:
            logger.exception("the attempt at %s's requested outcome could not be recorded", sandbox)
            return None, None

    @staticmethod
    def _repeated(before: OutcomeRequest | None, after: OutcomeRequest | None) -> bool:
        """A retry that failed exactly like the previous attempt: nothing new to tell the operator."""
        return (before is not None and after is not None and before.attempted_at is not None
                and (before.launcher_reached, before.observed_state, before.reason, before.message)
                == (after.launcher_reached, after.observed_state, after.reason, after.message))  # fmt: skip

    async def launcher_action(self, sandbox: str, action: LauncherAction) -> ProcessStop | None:
        """Run freeze or stop; record and report what the launcher observed (None if unreachable). (Thaw is the
        supervisor's ``resume``: it is no stop and settles no requested outcome.)"""
        sent_at = utc_now()
        try:
            response = await self._launcher.request(action, sandbox)
        except LauncherUnavailable as exc:
            before, after = await self._attempted(sandbox, sent_at, utc_now(), None)
            if not self._repeated(before, after):
                await self._events.emit(
                    sandbox=sandbox,
                    kind=SecurityEventKind.LAUNCHER_FAILED,
                    summary=f"Launcher {action.value} failed: {exc}",
                )
            return None
        observed_at = utc_now()
        confirmed = response.state in _CONFIRMED_STATES[action]
        if action is LauncherAction.FREEZE and confirmed:
            self.alarms.clear(SystemAlarmKind.REFREEZE_UNCONFIRMED, sandbox)
        before, after = await self._attempted(sandbox, sent_at, observed_at, response.state, response.reason,
                                              response.message)  # fmt: skip
        try:
            await self._store.run(lambda s: s.record_sandbox_state(sandbox, response.state, observed_at))
            if response.state is SandboxState.FROZEN:
                await self._store.run(lambda s: s.mark_live_sessions(sandbox, SessionProcessState.UNKNOWN))
            elif response.state in (SandboxState.STOPPED, SandboxState.ABSENT):
                await self._end_live_sessions(sandbox, observed_at, f"sandbox {action.value}")
        except Exception:
            logger.exception("launcher-observed state of %s could not be stored", sandbox)
        summary = f"Launcher {action.value}: observed {response.state.value}"
        summary += " (confirmed)" if confirmed else " (not confirmed)"
        if response.reason is not None:
            summary += f", {response.reason.value}: {response.message}"
        if after is not None:
            summary += "; Histarium keeps asking until the launcher confirms"
        if not self._repeated(before, after):
            await self._events.emit(
                sandbox=sandbox,
                kind=SecurityEventKind.SANDBOX_STATE_CHANGED,
                source=EventSource.LAUNCHER,
                severity=Severity.INFO if confirmed else Severity.CRITICAL,
                summary=summary,
            )
        return ProcessStop(
            action=action,
            observed_state=response.state,
            observed_at=observed_at,
            confirmed=confirmed,
            reason=response.reason,
            message=response.message,
        )

    async def _end_live_sessions(self, sandbox: str, at: datetime, reason: str) -> None:
        sessions = await self._store.run(lambda s: s.list_sessions(sandbox, live_only=True))
        for session in sessions:
            await self._end_session(session.session_id, at, reason)

    async def _end_session(self, session_id: str, at: datetime, reason: str) -> None:
        await end_session_recorded(self._store, self._recorder, session_id, reason=reason, at=at)
