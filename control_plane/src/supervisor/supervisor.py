"""The session supervisor: model-free code in the operator process that runs sandboxes and harness sessions.

This is the API 4b's operator routes call. Every method is ordinary code: it
asks the launcher (``clients/launcher.py``) to start, stop, freeze or thaw a
sandbox, talks to the sandbox's runner (``clients/runner.py``, always
proof-checked), and records what it did and observed in the store. Nothing
here decides from harness output; status comes only from hook events, and
process stops only from the launcher's observations.

Public methods (raise ``SupervisorError`` with a stable ``code``):

``list_projects()``                      definitions on disk, with per-project load errors
``list_sandboxes()`` / ``get_sandbox()`` ``SandboxSummary`` views (definition + store state + sessions)
``refresh_state(name)``                  launcher ``status`` -> recorded and returned
``start_sandbox(name, confirmed_cut_off=False)``
                                         launcher start, wait for a proven runner, record the
                                         definition snapshot, watch hook events; a cut-off sandbox (after a
                                         security stop) only when the caller confirmed it with a step-up
``stop_sandbox(name, confirmed_cut_off=False)``
                                         graceful (shut down): revoke tokens, launcher stop -> ``StopResult``;
                                         a frozen (suspended) or cut-off sandbox needs the caller's step-up,
                                         since its frozen container is destroyed, and is cut off afterwards
``enforce_outcomes()``                   ask the launcher again for every freeze or shut down it has not
                                         confirmed (every ``OUTCOME_RETRY_INTERVAL``, and at start), each
                                         sandbox in a task of its own; a confirmed shut down's run is ended
                                         and sealed in another task, so one slow sandbox (a long final scan,
                                         a slow launcher answer) never delays another's freeze or stop
``security_stop(name)``                  Emergency freeze: suspension + freeze -> ``StopResult``
``proxy_cut_off(name, rules=)``          the proxy's ``stop_sandbox`` match (RPC ``cut_off``): suspension now, freeze
                                         in the background -> the cutoff id
``resume(name)``                         the operator's Resume of a frozen sandbox (the route asks for a step-up):
                                         the launcher's thaw, then the suspension lifted -> ``SandboxSummary``
``enforce_freeze_timeouts()``            shut down every frozen sandbox whose freeze timeout passed (every
                                         ``OUTCOME_RETRY_INTERVAL`` and at start; the deadline is stored)
``open_session(sandbox, harness, ...)``  issue a token, runner ``start_session`` (``resume=True``:
                                         continue the last conversation) -> ``SessionView``
``attach_terminal(sandbox, session_id)`` -> ``TerminalBridge``
``interrupt_session`` / ``stop_session`` runner commands (stop also revokes the session's token)
``list_sessions(sandbox)``               ``SessionView`` list
``subscribe_hook_events(sandbox=None)``  live ``RecordedHookEvent`` stream (bounded)
``security_events(after_seq, sandbox)``  tail of the security-event feed (the proxy's arrive over the RPC)
``pending_approvals(sandbox=None)``      pending ``ApprovalRequest``s
``decide_approval(decision)``            single-use decision -> ``ApprovalDecisionResult``
``set_approval_hold(kind, enabled)``     hold outside-policy egress for approval instead of denying
``system_alarms()``                      faults of the control plane itself the operator must see (never
                                         security events): an access snapshot not published, failed
                                         recording writes, and ``self.alarms`` (``system_alarms.py``)
``sweep_sessions()``                     end sessions whose harness exited (runner ``/sessions``), so
                                         their tokens die even if no terminal was attached
``runs``                                 the ``RunManager`` (``src/runs/``): every Start begins a run,
                                         every Shut down ends and seals it (replay step 1)

A session also ends (token revoked) when the terminal bridge sees the harness exit. Hook events never end a
session: a harness's own "session end" hook also fires on /resume and /clear while its process keeps running.

**Runs.** ``start_sandbox`` ends a run left live (``sandbox_gone``), creates the
new run's database, records it live together with the definition snapshot and
starts watching the workspace; ``stop_sandbox`` ends and seals it once the
launcher confirms the stop (``frozen_then_shut_down`` after a freeze, ``frozen_then_timed_out`` when the freeze
timeout shut it down, else ``shut_down``; the cause is kept with the requested outcome); ``reconcile`` ends the
live run of a sandbox found stopped or absent and resumes watching a running one.

**Requested outcomes.** A freeze (Emergency freeze, a security stop) or a Shut down is stored as the
sandbox's requested outcome before the launcher is asked (``Store.request_outcome``) and stays until the
launcher reports a state that satisfies it. Until then the control plane keeps asking
(``enforce_outcomes``, every ``OUTCOME_RETRY_INTERVAL`` and after a restart), the operator UI shows the request
as not confirmed with the launcher's last answer (``SandboxSummary.outcome_request``), and an unconfirmed Shut
down keeps the run open and recording (its sessions, hook events and workspace watcher) and refuses Start.

Sessions opened and closed and SubagentStart/SubagentStop hooks are recorded in the live run.

**Freeze and Resume.** A freeze suspends the sandbox's access (its tokens are kept and refused) and pauses the
container. Only ``resume`` lifts it, and only in this order: the launcher's ``thaw`` (which the launcher accepts
from the operator container's uid only) must answer that the container runs, then ``Store.lift_suspension``
re-checks, in one transaction, that no freeze was requested or arrived meanwhile; the same harness sessions then
continue with their tokens. Nothing a sandbox sends (hook events, runner replies) and nothing the proxy can ask
calls it. A frozen sandbox not resumed within its definition's ``security.freeze_timeout_minutes`` is shut down
exactly like the operator's confirmed Shut down (``ShutdownCause.FREEZE_TIMEOUT``), with a ``freeze_timed_out``
security event; the deadline is stored with the suspension, so a restart keeps it.

**Last prompt.** A ``prompt_submitted`` event's ``payload["prompt"]`` (sandbox-
reported, untrusted) is cleaned to one line again, redacted with the sandbox's
secret rules (the global baseline plus the project's ``secret_rules``, as for
security events; the upstream-credential literals are known only to the
sandbox-facing process, and session-token-shaped strings are always removed),
cut to ``SESSION_PROMPT_MAX_CHARS`` and stored as the session's
``last_prompt``. The stored hook event keeps no prompt text at all.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from datetime import datetime

import aiohttp
from pydantic import SecretStr
from shared_data.common import EventSource, Harness, new_opaque_id
from shared_data.definition_loader import ProjectDefinitionError, definition_dirs, load_project_definition
from shared_data.definitions import PROVIDER_BY_HARNESS, ProjectDefinition, definition_digest
from shared_data.launcher import LauncherAction, LauncherResponse, SandboxState
from shared_data.operator_api import (
    SESSION_PROMPT_MAX_CHARS,
    AccessCutoff,
    AccessState,
    ApprovalDecision,
    ApprovalDecisionResult,
    ApprovalRequest,
    FreezeTrigger,
    OutcomeRequest,
    RequestedOutcome,
    RunUsage,
    SandboxSummary,
    SecurityEvent,
    SecurityEventKind,
    SessionProcessState,
    SessionView,
    Severity,
    ShutdownCause,
    StopReason,
    StopResult,
    SystemAlarm,
    SystemAlarmKind,
    policy_summary,
)
from shared_data.runs import RunEndReason
from shared_data.sessions import (
    HookEventKind,
    HookEventReport,
    RecordedHookEvent,
    RunnerError,
    RunnerReply,
    RunnerSessionList,
    RunnerSessionState,
    SessionEnv,
    StartSession,
    TerminalExited,
    clean_display_text,
    parse_runner_message,
)

from .. import approvals
from ..clients.launcher import LauncherClient, LauncherUnavailable
from ..clients.runner import (
    RunnerAuthError,
    RunnerClient,
    RunnerClientError,
    RunnerUnavailable,
    SealedWebSocket,
    new_runner_http_session,
)
from ..clock import utc_now
from ..config import ControlPlaneConfig
from ..connections import AccessWatcher, ConnectionKind, ConnectionRegistry, StoreAccess
from ..events import SecurityEventPipeline
from ..runs import sessions as run_sessions
from ..runs.manager import RunManager
from ..runs.recorder import RunRecorder
from ..security.rate_limit import SlidingWindowRateLimiter
from ..security.redaction import Redactor
from ..security.secret_scanner import build_secret_policy
from ..security_stop import SecurityStopper, describe_suspension
from ..store import (
    AccessCutOffError,
    AccessSuspendedError,
    AsyncStore,
    HookOutcome,
    OutcomeUnconfirmedError,
    ResumeRefusedError,
    SandboxRecord,
    StoreError,
    TokenBinding,
)
from ..system_alarms import SystemAlarms
from ..tokens import hash_token, mint_session_token
from .terminal import TerminalBridge

logger = logging.getLogger(__name__)

HARNESSES_WITH_HOOKS = frozenset({Harness.CLAUDE_CODE, Harness.CODEX})  # the runner adapters that relay status
RUNNER_READY_TIMEOUT = 60.0
HOOK_SUBSCRIBER_BUFFER = 1000
SWEEP_INTERVAL = 5.0
HOOK_STATUS_UPDATES_PER_MINUTE = 600  # per sandbox: live status updates; beyond, coalesced to each session's latest
HOOK_FLUSH_INTERVAL = 1.0  # seconds between applying coalesced status updates
OUTCOME_RETRY_INTERVAL = 5.0  # seconds between attempts at a freeze or shut down the launcher has not confirmed
OUTCOME_FIRST_ATTEMPT_GRACE = 30.0  # a request whose first attempt left no record is retried after this
RUN_END_FOR: dict[ShutdownCause, RunEndReason] = {
    ShutdownCause.OPERATOR: RunEndReason.SHUT_DOWN,
    ShutdownCause.AFTER_FREEZE: RunEndReason.FROZEN_THEN_SHUT_DOWN,
    ShutdownCause.FREEZE_TIMEOUT: RunEndReason.FROZEN_THEN_TIMED_OUT,
}


def _excluded(definition: ProjectDefinition) -> frozenset[str]:
    """The workspace paths the run recorder leaves out (``recording.exclude``)."""
    return definition.recording.paths if definition.recording is not None else frozenset()


def describe_usage(usage: RunUsage) -> str:
    """"1234567 of 2000000 tokens, 12 tool calls": what was used, against what is allowed where there is a limit."""
    def part(used: int, allowed: int | None, what: str) -> str:
        return f"{used} of {allowed} {what}" if allowed is not None else f"{used} {what}"

    return ", ".join((part(usage.tokens, usage.tokens_allowed, "tokens"),
                      part(usage.tool_calls, usage.tool_calls_allowed, "tool calls")))  # fmt: skip


class SupervisorError(RuntimeError):
    """A supervisor operation was refused or failed. ``code`` is stable for 4b's HTTP mapping.

    ``launcher`` carries the launcher's reason and fixed message when the launcher
    refused (``launcher_refused``), for the operator UI to show as they are.
    """

    def __init__(self, code: str, message: str, *, launcher: LauncherResponse | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.launcher = launcher if launcher is not None and launcher.reason is not None else None


@dataclass(frozen=True)
class ProjectCatalog:
    definitions: dict[str, ProjectDefinition]
    errors: dict[str, str]  # project directory name -> why its definition could not be loaded


@dataclass(eq=False)
class HookSubscription:
    """A live hook-event stream. Iterate it; it ends if the consumer falls ``HOOK_SUBSCRIBER_BUFFER`` behind."""

    sandbox: str | None
    _queue: asyncio.Queue[RecordedHookEvent | None] = field(default_factory=asyncio.Queue)
    _owner: set[HookSubscription] | None = None
    dropped: bool = False

    def offer(self, event: RecordedHookEvent) -> None:
        if self.sandbox is not None and event.sandbox != self.sandbox:
            return
        if self._queue.qsize() >= HOOK_SUBSCRIBER_BUFFER:
            self.dropped = True
            self.close()
            return
        self._queue.put_nowait(event)

    def close(self) -> None:
        if self._owner is not None:
            self._owner.discard(self)
            self._owner = None
            self._queue.put_nowait(None)

    def __aiter__(self) -> AsyncIterator[RecordedHookEvent]:
        return self._iterate()

    async def _iterate(self) -> AsyncIterator[RecordedHookEvent]:
        while True:
            event = await self._queue.get()
            if event is None:
                return
            yield event


class SessionSupervisor:
    def __init__(
        self,
        config: ControlPlaneConfig,
        *,
        store: AsyncStore,
        launcher: LauncherClient,
        events: SecurityEventPipeline,
        http: aiohttp.ClientSession,
        registry: ConnectionRegistry | None = None,
        runner_url: Callable[[str], str] | None = None,
        runner_ready_timeout: float = RUNNER_READY_TIMEOUT,
        stop_store: AsyncStore | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.launcher = launcher
        self.events = events
        self.registry = registry or ConnectionRegistry()
        self._http = http
        self._runner_url = runner_url or config.runner_url
        self._ready_timeout = runner_ready_timeout
        self.recorder = RunRecorder(config.runs_dir, store)
        if events.recorder is None:
            events.recorder = self.recorder
        self.alarms = SystemAlarms()
        self.runs = RunManager(config, store, self.recorder, self.alarms)
        self.stopper = SecurityStopper(
            store=store, launcher=launcher, events=events, registry=self.registry, recorder=self.recorder,
            cutoff_store=stop_store, alarms=self.alarms,
        )
        self._locks: dict[str, asyncio.Lock] = {}
        self._watchers: dict[str, asyncio.Task[None]] = {}
        self._stop_store = stop_store
        self._freezes: dict[str, asyncio.Task[StopResult]] = {}  # at most one background freeze per sandbox
        self._outcomes: dict[str, asyncio.Task[None]] = {}  # at most one outcome retry per sandbox
        self._shutdowns: dict[str, asyncio.Task[None]] = {}  # at most one run being ended after a shut down
        self._timeouts: dict[str, asyncio.Task[None]] = {}  # at most one freeze-timeout shut down per sandbox
        self._unreadable_timeouts: set[str] = set()  # frozen sandboxes whose stored deadline cannot be read
        self._subscriptions: set[HookSubscription] = set()
        self._starting: set[str] = set()  # sessions whose start the runner has not answered yet (never swept)
        self._tasks: list[asyncio.Task[None]] = []
        self._hook_limiter = SlidingWindowRateLimiter(limit=HOOK_STATUS_UPDATES_PER_MINUTE)
        self._held_hooks: dict[str, tuple[RecordedHookEvent, str | None]] = {}  # session -> latest, coalesced
        self._redactors: dict[str, tuple[str | None, Redactor]] = {}

    @classmethod
    async def create(cls, config: ControlPlaneConfig) -> SessionSupervisor:
        store = await AsyncStore.open(config.state_db, publish_to=config.access_db)
        # A second connection on its own thread for security stops, so a cutoff never queues behind
        # RPC-triggered writes on the main one (review H2).
        stop_store = await AsyncStore.open(config.state_db, publish_to=config.access_db)
        return cls(
            config,
            store=store,
            launcher=LauncherClient(config.launcher_socket),
            events=SecurityEventPipeline(store, config.activity_dir / "security-events.jsonl"),
            http=new_runner_http_session(config),
            stop_store=stop_store,
        )

    # -- lifecycle of the supervisor itself ---------------------------------

    async def start(self) -> None:
        interval = self.config.sandbox_facing.watch_interval_seconds
        watcher = AccessWatcher(StoreAccess(self.store, "operator"), self.registry, interval=interval)
        self._tasks.append(asyncio.create_task(watcher.run()))
        self._tasks.append(asyncio.create_task(self._sweep_approvals()))
        self._tasks.append(asyncio.create_task(self._sweep_sessions_forever()))
        self._tasks.append(asyncio.create_task(self._flush_held_hooks_forever()))
        self._tasks.append(asyncio.create_task(self.events.summarise_forever()))
        await self.reconcile()
        self._tasks.append(asyncio.create_task(self._enforce_outcomes_forever()))

    async def aclose(self, *, close_store: bool = True) -> None:
        for subscription in list(self._subscriptions):
            subscription.close()
        tasks = self._tasks + list(self._watchers.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, *self._freezes.values(), *self._outcomes.values(), *self._shutdowns.values(),
                             *self._timeouts.values(), return_exceptions=True)
        try:  # what was suppressed is said before the store and the recorder close (final review, note 3)
            await self.events.flush_suppressed(everything=True)
        except Exception:
            logger.exception("suppressed-event summaries could not be written at stop")
        self.registry.close_where(lambda _r: True)
        await self.runs.aclose()
        self.recorder.close()
        await self._http.close()
        if close_store:
            await self.store.close()
            if self._stop_store is not None:
                await self._stop_store.close()

    async def _sweep_approvals(self) -> None:
        while True:
            try:
                await approvals.expire_due(self.store, self.events)
            except Exception:
                logger.exception("approval sweep failed")
            await asyncio.sleep(SWEEP_INTERVAL)

    async def _sweep_sessions_forever(self) -> None:
        while True:
            await asyncio.sleep(SWEEP_INTERVAL)
            try:
                await self.sweep_sessions()
            except Exception:
                logger.exception("session sweep failed")

    async def sweep_sessions(self) -> int:
        """End live sessions the (proven) runner reports exited or no longer has; returns how many ended."""
        ended = 0
        for record in await self.store.run(lambda s: s.list_sandboxes()):
            if record.state is not SandboxState.RUNNING or record.access is not AccessState.ENABLED:
                continue
            name = record.name
            live = await self.store.run(lambda s: s.list_sessions(name, live_only=True))
            if not live:
                continue
            try:
                listing = await self.runner(name).list_sessions()
            except RunnerClientError:
                continue
            reported = {info.session_id: info for info in listing.sessions}
            for session in live:
                if session.session_id in self._starting:
                    continue  # the runner lists a session only once its launch is done (agy fetches its CA first)
                info = reported.get(session.session_id)
                if info is None:
                    await self._end_session(session.session_id, "the runner no longer has this session")
                elif info.state is RunnerSessionState.EXITED:
                    await self._end_session(session.session_id, "harness exited", exit_code=info.exit_code)
                else:
                    continue
                ended += 1
        return ended

    async def _enforce_outcomes_forever(self) -> None:
        while True:
            await asyncio.sleep(OUTCOME_RETRY_INTERVAL)
            try:
                await self.enforce_outcomes(wait=False)
            except Exception:
                logger.exception("the requested outcomes could not be enforced")
            try:
                await self.enforce_freeze_timeouts(wait=False)
            except Exception:
                logger.exception("the freeze timeouts could not be enforced")

    async def enforce_freeze_timeouts(self, *, wait: bool = True) -> None:
        """Shut down every frozen sandbox whose freeze timeout has passed (its stored deadline), each in a task of
        its own under the sandbox's lock, where the suspension is read again: a Resume that won the lock first
        leaves nothing to do."""
        started = []
        found = await self.store.run(lambda s: s.freeze_timeouts_due(utc_now()))
        for name in self._unreadable_timeouts - set(found.unreadable):
            self.alarms.clear(SystemAlarmKind.FREEZE_TIMEOUT_UNREADABLE, name)
        self._unreadable_timeouts = set(found.unreadable)
        for name in found.unreadable:  # each on its own: the other sandboxes' timeouts are still enforced
            self.alarms.raise_alarm(
                SystemAlarmKind.FREEZE_TIMEOUT_UNREADABLE, name,
                f"{name} is frozen, but its stored suspension (its freeze timeout's deadline) cannot be read, so "
                "Histarium cannot shut it down when the timeout passes. Resume it or shut it down; the operator's log "
                "has the details (python3 -m deploy logs operator).",
            )  # fmt: skip
        for name in found.due:
            task = self._timeouts.get(name)
            if task is None or task.done():
                task = asyncio.create_task(self._freeze_timed_out(name), name=f"freeze-timeout-{name}")
                self._timeouts[name] = task
            started.append(task)
        if wait:
            await asyncio.gather(*started, return_exceptions=True)
            await asyncio.gather(*self._shutdowns.values(), return_exceptions=True)

    async def _freeze_timed_out(self, name: str) -> None:
        try:
            async with self._lock(name):
                record = await self.store.run(lambda s: s.get_sandbox(name))
                suspension = record.suspension if record is not None else None
                if record is None or record.access is not AccessState.SUSPENDED or suspension is None or \
                        suspension.shutdown_at > utc_now():  # fmt: skip
                    return
                assert record.definition is not None  # a suspension is only ever made from a definition snapshot
                minutes = record.definition.security.freeze_timeout_minutes
                await self.events.emit(
                    sandbox=name, kind=SecurityEventKind.FREEZE_TIMED_OUT,
                    summary=f"{name} was {describe_suspension(suspension)}; not resumed within its freeze timeout "
                    f"({minutes} min), so Histarium shuts it down: the container is destroyed and its tokens revoked",
                )  # fmt: skip
                await self._stop_locked(name, confirmed=True, cause=ShutdownCause.FREEZE_TIMEOUT,
                                        reason=StopReason.FREEZE_TIMEOUT)  # fmt: skip
        except Exception:
            logger.exception("the freeze timeout of %s could not be enforced", name)

    async def enforce_outcomes(self, *, include_unattempted: bool = False, wait: bool = True) -> None:
        """Ask the launcher again for every freeze or shut down it has not confirmed, each sandbox in a task of its
        own (one already running for a sandbox is left to finish). With *wait*, return once they and the runs they
        end are done; the periodic retry does not wait, so a slow sandbox never holds up the next round.

        A request whose first attempt is still under way (no attempt recorded yet) is left to it for
        ``OUTCOME_FIRST_ATTEMPT_GRACE``, unless *include_unattempted* (after a restart nothing is under way).
        """
        now = utc_now()
        started: list[asyncio.Task[None]] = []
        for name, request in await self.store.run(lambda s: s.pending_outcomes()):
            if request.attempted_at is None and not include_unattempted and (
                (now - request.requested_at).total_seconds() < OUTCOME_FIRST_ATTEMPT_GRACE
            ):
                continue
            running = self._freezes.get(name)
            if running is not None and not running.done():
                continue
            task = self._outcomes.get(name)
            if task is None or task.done():
                task = asyncio.create_task(self._enforce_outcome(name), name=f"outcome-{name}")
                self._outcomes[name] = task
            started.append(task)
        if wait:
            await asyncio.gather(*started, return_exceptions=True)
            await asyncio.gather(*self._shutdowns.values(), return_exceptions=True)

    async def _enforce_outcome(self, name: str) -> None:
        try:
            async with self._lock(name):
                record = await self.store.run(lambda s: s.get_sandbox(name))  # the list may be stale by now
                current = record.outcome_request if record is not None else None
                if current is None:
                    return
                if current.outcome is RequestedOutcome.FROZEN:
                    await self.stopper.launcher_action(name, LauncherAction.FREEZE)
                    return
                process_stop = await self.stopper.launcher_action(name, LauncherAction.STOP)
            if process_stop is not None and process_stop.confirmed:
                self._finish_shutdown(name, self._cause(current))
        except Exception:
            logger.exception("the requested outcome of %s could not be enforced", name)

    @staticmethod
    def _cause(request: OutcomeRequest) -> ShutdownCause:
        if request.shutdown is None:
            raise RuntimeError("a requested shut down without its cause")  # the contract makes this impossible
        return request.shutdown

    def _finish_shutdown(self, name: str, cause: ShutdownCause) -> None:
        """End and seal the run of a sandbox the launcher confirmed shut down, in a task of its own (under the
        sandbox's lock, so no start overlaps it); its final scan never holds up another sandbox."""
        running = self._shutdowns.get(name)
        if running is not None and not running.done():
            return

        async def finish() -> None:
            async with self._lock(name):
                await self._complete_shutdown(name, cause=cause, cutoff_id=None)

        self._shutdowns[name] = asyncio.create_task(finish(), name=f"shutdown-{name}")

    async def _complete_shutdown(self, name: str, *, cause: ShutdownCause, cutoff_id: int | None) -> None:
        """The launcher confirmed a Shut down: stop watching the sandbox, then end and seal its run (the reason from
        the Shut down's cause)."""
        self._unwatch(name)
        reason = RUN_END_FOR[cause]
        try:
            await self.runs.end(name, reason, cutoff_id=cutoff_id)
        except Exception as exc:  # the stop happened; a recording failure must not hide that
            logger.exception("the run of %s could not be ended and sealed", name)
            self.alarms.raise_alarm(
                SystemAlarmKind.RUN_NOT_SEALED, name,
                f"{name} is shut down, but its run could not be ended and sealed ({type(exc).__name__}; the "
                "operator's log has the details). Restart the control plane: reconcile ends it.",
            )  # fmt: skip

    async def reconcile(self) -> None:
        """After a control-plane restart: refresh launcher state and resume watching running sandboxes."""
        for record in await self.store.run(lambda s: s.list_sandboxes()):
            try:
                state = await self.refresh_state(record.name)
            except SupervisorError:
                continue
            if state is SandboxState.RUNNING and record.access is AccessState.ENABLED and record.definition:
                self._watch(record.name)  # a suspended sandbox's events are watched again only after Resume
            if state is SandboxState.RUNNING and record.run_id is not None and record.definition is not None:
                self.runs.watch(record.name, record.run_id, record.definition.workspace,
                                await self.redactor(record.name), exclude=_excluded(record.definition))  # fmt: skip
            elif state in (SandboxState.STOPPED, SandboxState.ABSENT):
                await self._end_live_sessions(record.name, "sandbox not running")
                await self.runs.end(record.name, RunEndReason.SANDBOX_GONE)
        await self.enforce_outcomes(include_unattempted=True)
        await self.enforce_freeze_timeouts()  # a deadline that passed while the control plane was down

    def system_alarms(self) -> tuple[SystemAlarm, ...]:
        """Active faults of the control plane itself, from their real signals; each clears when its cause does."""
        alarms = []
        since = self.store.publish_pending_since
        if since is not None:
            alarms.append(SystemAlarm(
                kind=SystemAlarmKind.ACCESS_SNAPSHOT_UNPUBLISHED, since=since,
                message="The access snapshot could not be published: until it is, the proxy still accepts session "
                "tokens revoked or cut off since then. Histarium retries on every store call; see the operator's log "
                "(python3 -m deploy logs operator).",
            ))  # fmt: skip
        failure = self.recorder.failure
        if failure is not None:  # the lost entries stay lost: shown until the control plane restarts
            alarms.append(SystemAlarm(
                kind=SystemAlarmKind.RECORDING_FAILED, since=failure.since,
                message=f"{failure.count} recording failure(s): something is missing from a run. Last: "
                f"{failure.what} ({failure.sandbox}). Is /var/lib/histarium-runs full? Each failure is in the "
                "operator's log (python3 -m deploy logs operator).",
            ))  # fmt: skip
        return (*alarms, *self.alarms.active())

    def _lock(self, name: str) -> asyncio.Lock:
        return self._locks.setdefault(name, asyncio.Lock())

    def runner(self, sandbox: str) -> RunnerClient:
        return RunnerClient(
            sandbox=sandbox,
            base_url=self._runner_url(sandbox),
            secret_path=self.config.runner_secrets_dir / sandbox,
            http=self._http,
            on_channel_failure=lambda detail: self._runner_auth_failed(sandbox, None, detail),
        )

    # -- projects and views -------------------------------------------------

    async def list_projects(self) -> ProjectCatalog:
        def load() -> ProjectCatalog:
            definitions: dict[str, ProjectDefinition] = {}
            errors: dict[str, str] = {}
            try:
                entries = definition_dirs(self.config.definitions_root)
            except OSError as exc:
                return ProjectCatalog({}, {"*": f"cannot list definitions: {exc.strerror}"})
            for name in entries:
                try:
                    definitions[name] = load_project_definition(
                        name, definitions_root=self.config.definitions_root, workspace_root=self.config.workspace_root
                    )
                except ProjectDefinitionError as exc:
                    errors[name] = str(exc)
            return ProjectCatalog(definitions, errors)

        return await asyncio.to_thread(load)

    async def _load_definition(self, name: str) -> ProjectDefinition:
        try:
            return await asyncio.to_thread(
                load_project_definition,
                name,
                definitions_root=self.config.definitions_root,
                workspace_root=self.config.workspace_root,
            )
        except ProjectDefinitionError as exc:
            raise SupervisorError("invalid_definition", str(exc)) from None

    async def _summary(self, definition: ProjectDefinition, record: SandboxRecord | None) -> SandboxSummary:
        sessions = await self.store.run(lambda s: s.list_sessions(definition.name))
        pending = await self.store.run(lambda s: s.list_approvals(sandbox=definition.name))
        shown = sorted(sessions, key=lambda r: (r.live, r.started_at), reverse=True)[:64]
        return SandboxSummary(
            name=definition.name,
            workspace=definition.workspace,
            image=definition.image,
            harnesses=definition.harnesses,
            state=record.state if record else SandboxState.UNKNOWN,
            state_observed_at=record.state_observed_at if record else utc_now(),
            access=record.access if record else AccessState.ENABLED,
            suspension=record.suspension if record else None,
            outcome_request=record.outcome_request if record else None,
            policy=policy_summary(definition),
            sessions=tuple(session.view() for session in shown),
            pending_approvals=min(len(pending), 1000),
            usage=record.usage if record else None,
        )

    async def _observed(self, name: str, record: SandboxRecord | None) -> SandboxRecord | None:
        """Ask the launcher when the store has no state (never started) or only ``unknown``.

        Best effort: if the launcher can't be reached the state stays unknown (the
        failure is already recorded as a security event by ``refresh_state``).
        """
        if record is not None and record.state is not SandboxState.UNKNOWN:
            return record
        try:
            await self.refresh_state(name)
        except SupervisorError:
            return record
        return await self.store.run(lambda s: s.get_sandbox(name))

    async def list_sandboxes(self) -> list[SandboxSummary]:
        catalog = await self.list_projects()
        records = {r.name: r for r in await self.store.run(lambda s: s.list_sandboxes())}
        summaries = []
        for name, definition in catalog.definitions.items():
            record = await self._observed(name, records.get(name))
            # A running sandbox is shown with the definition it was started from.
            shown = record.definition if record and record.definition else definition
            summaries.append(await self._summary(shown, record))
        return summaries

    async def get_sandbox(self, name: str) -> SandboxSummary:
        record = await self._observed(name, await self.store.run(lambda s: s.get_sandbox(name)))
        definition = record.definition if record and record.definition else await self._load_definition(name)
        return await self._summary(definition, record)

    async def refresh_state(self, name: str) -> SandboxState:
        sent_at = utc_now()
        try:
            response = await self.launcher.status(name)
        except LauncherUnavailable as exc:
            await self.events.emit(sandbox=name, kind=SecurityEventKind.LAUNCHER_FAILED, summary=f"status: {exc}")
            raise SupervisorError("launcher_unavailable", str(exc)) from None
        observed_at = utc_now()
        await self.store.run(lambda s: s.record_sandbox_state(name, response.state, observed_at))
        before, after = await self.store.run(lambda s: s.outcome_attempted(
            name, sent_at=sent_at, at=observed_at, observed=response.state, reason=response.reason,
            message=response.message))  # fmt: skip
        if before is not None and after is None and before.outcome is RequestedOutcome.STOPPED:
            await self._end_live_sessions(name, "sandbox shut down")
            await self._complete_shutdown(name, cause=self._cause(before), cutoff_id=None)
        return response.state

    # -- sandbox lifecycle --------------------------------------------------

    async def start_needs_confirmation(self, name: str) -> bool:
        """Whether Start needs the operator's step-up: access cut off after a security stop, or a container the
        launcher reports frozen (a freeze whose suspension could not be stored: Start would replace it)."""
        record = await self.store.run(lambda s: s.get_sandbox(name))
        if record is not None and record.access is AccessState.SUSPENDED:
            return False  # refused anyway (access_suspended): Resume or Shut down it
        if record is not None and record.access is AccessState.CUT_OFF:
            return True
        return await self._launcher_reports_frozen(name)

    async def _launcher_reports_frozen(self, name: str) -> bool:
        try:
            status = await self.launcher.status(name)
        except LauncherUnavailable as exc:
            await self.events.emit(sandbox=name, kind=SecurityEventKind.LAUNCHER_FAILED, summary=f"status: {exc}")
            raise SupervisorError("launcher_unavailable", str(exc)) from None
        return status.state is SandboxState.FROZEN

    async def start_sandbox(self, name: str, *, confirmed_cut_off: bool = False) -> SandboxSummary:
        """Start. A frozen sandbox is refused (``access_suspended``: Resume or Shut down it). A cut-off one (its
        freeze ended in a shut down) needs *confirmed_cut_off*, the operator's step-up: access is enabled again
        only once the launcher confirmed the start, and not if another cutoff arrived meanwhile. So does a container
        the launcher reports frozen whatever the store says (a freeze whose suspension could not be stored), since
        Start would replace it (``frozen_container``)."""
        async with self._lock(name):
            definition = await self._load_definition(name)
            record = await self.store.run(lambda s: s.get_sandbox(name))
            lift_cut_off: int | None = None
            if record is not None and record.access is AccessState.SUSPENDED:
                raise SupervisorError("access_suspended", f"{name!r} is frozen: resume it or shut it down first")
            if record is not None and record.access is AccessState.CUT_OFF:
                if not confirmed_cut_off:
                    raise SupervisorError("access_cut_off", f"{name!r} is cut off after a security stop; starting "
                                          "it needs a confirmation")  # fmt: skip
                lift_cut_off = await self.store.run(lambda s: s.latest_cutoff(name))
            if record is not None and record.outcome_request is not None:
                raise SupervisorError("shut_down_unconfirmed", f"the launcher has not confirmed that {name!r} is "
                                      f"{record.outcome_request.outcome.value}; Histarium keeps asking")  # fmt: skip
            replaces_frozen = await self._launcher_reports_frozen(name)
            if replaces_frozen and not confirmed_cut_off:
                raise SupervisorError("frozen_container", f"the launcher reports {name!r} frozen: starting it replaces "
                                      "the frozen container and needs a confirmation")  # fmt: skip
            try:
                response = await self.launcher.start(name)
            except LauncherUnavailable as exc:
                await self.events.emit(sandbox=name, kind=SecurityEventKind.LAUNCHER_FAILED, summary=f"start: {exc}")
                raise SupervisorError("launcher_unavailable", str(exc)) from None
            now = utc_now()
            await self.events.emit(
                sandbox=name,
                kind=SecurityEventKind.SANDBOX_STATE_CHANGED,
                source=EventSource.LAUNCHER,
                severity=Severity.INFO if response.ok else Severity.WARNING,
                summary=f"Launcher start: observed {response.state.value}"
                + (f", {response.reason.value}: {response.message}" if response.reason else ""),
            )
            if not response.ok or response.state is not SandboxState.RUNNING:
                await self.store.run(lambda s: s.record_sandbox_state(name, response.state, now))
                why = response.message or f"observed {response.state.value}"
                raise SupervisorError("launcher_refused", f"launcher could not start {name}: {why}", launcher=response)
            if record is not None and record.run_id is not None:  # a run left live: the sandbox was not shut down
                await self.runs.end(name, RunEndReason.SANDBOX_GONE)
            run_id = new_opaque_id()
            await self.runs.begin(name, run_id)
            try:
                await self.store.run(
                    lambda s: s.record_sandbox_started(
                        name, definition, definition_sha256=definition_digest(definition), state=response.state, at=now,
                        run_id=run_id, lift_cut_off=lift_cut_off,
                    )
                )
            except AccessCutOffError:
                raise SupervisorError("access_cut_off", "access was cut off while starting") from None
            except AccessSuspendedError:
                raise SupervisorError("access_suspended", "the sandbox was frozen while starting") from None
            if lift_cut_off is not None or replaces_frozen:
                await self.events.emit(
                    sandbox=name, kind=SecurityEventKind.STARTED_AFTER_SECURITY_STOP,
                    summary=f"{name} started again after a security stop, confirmed by the operator with a passkey; "
                    "the earlier tokens stay revoked and new sessions get new ones",
                )  # fmt: skip
            self.runs.watch(name, run_id, definition.workspace, await self.redactor(name),
                            exclude=_excluded(definition))  # fmt: skip
            listing = await self._wait_for_runner(name)
            live = await self.store.run(lambda s: s.list_sessions(name, live_only=True))
            running = {i.session_id for i in listing.sessions if i.state is RunnerSessionState.RUNNING}
            for session in live:  # sessions of a previous start of this sandbox are gone
                if session.session_id not in running:
                    await self._end_session(session.session_id, "sandbox restarted")
            self._watch(name)
            return await self.get_sandbox(name)

    async def _wait_for_runner(self, name: str) -> RunnerSessionList:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._ready_timeout
        runner = self.runner(name)
        while True:
            try:
                return await runner.verify()
            except RunnerAuthError as exc:
                await self._runner_auth_failed(name, None, str(exc))
                raise SupervisorError("runner_auth_failed", str(exc)) from None
            except RunnerUnavailable as exc:
                if loop.time() >= deadline:
                    raise SupervisorError("runner_unavailable", str(exc)) from None
            await asyncio.sleep(0.5)

    async def stop_sandbox(self, name: str, *, confirmed_cut_off: bool = False) -> StopResult:
        """Graceful stop (shut down): revoke every token, then the launcher's ``stop``.

        A frozen (suspended) sandbox becomes cut off: its tokens are revoked for good and its next Start needs a
        step-up. Stopping a frozen or cut-off sandbox destroys its frozen container (the launcher removes a frozen
        container with SIGKILL, never thawing it), so it needs ``confirmed_cut_off`` (the operator's step-up).
        The store checks the access state in the same transaction that revokes, so a freeze that lands first is
        never undone by an unconfirmed stop (``access_suspended``); one that lands after the revocation is
        refused before the launcher is asked.
        """
        async with self._lock(name):
            return await self._stop_locked(name, confirmed=confirmed_cut_off, cause=None, reason=StopReason.OPERATOR)

    async def _stop_locked(
        self, name: str, *, confirmed: bool, cause: ShutdownCause | None, reason: StopReason
    ) -> StopResult:
        """``stop_sandbox`` under the sandbox's lock; also the freeze timeout's shut down (*cause* given)."""
        requested_at = utc_now()
        record = await self.store.run(lambda s: s.get_sandbox(name))
        if cause is None:
            frozen = record is not None and record.access is not AccessState.ENABLED
            cause = ShutdownCause.AFTER_FREEZE if frozen else ShutdownCause.OPERATOR
        try:
            revocation = await self.store.run(lambda s: s.revoke_sandbox_tokens(
                name, reason="sandbox stopped", at=requested_at, confirmed=confirmed))  # fmt: skip
        except AccessSuspendedError:
            raise SupervisorError("access_suspended", f"{name!r} is frozen; shutting it down needs a confirmation") \
                from None  # fmt: skip
        except AccessCutOffError:
            raise SupervisorError("access_cut_off", f"access for {name!r} is cut off; shutting it down needs a "
                                  "confirmation") from None  # fmt: skip
        counts = self.registry.close_sandbox(name)
        clean = not counts.failed_for(name)
        if clean and revocation.cutoff_id is not None:
            cutoff_id = revocation.cutoff_id
            closed_here = counts.closed_for(name)
            await self.store.run(
                lambda s: s.ack_cutoff(cutoff_id, side="operator", streams_closed=closed_here, at=utc_now())
            )
        # The sandbox-facing process must confirm its streams and tunnels are closed, as for a cutoff.
        acknowledged, closed_there = await self.stopper.wait_for_other_side(revocation.cutoff_id)
        completed = clean and acknowledged
        cutoff = AccessCutoff(
            completed=completed,
            completed_at=utc_now() if completed else None,
            sessions_suspended=0,
            sessions_revoked=revocation.sessions_revoked,
            streams_closed=counts.closed_for(name) + closed_there,
            approvals_canceled=revocation.approvals_canceled,
        )
        if not confirmed:
            record = await self.store.run(lambda s: s.get_sandbox(name))
            if record is not None and record.access is not AccessState.ENABLED:
                raise SupervisorError(
                    "access_suspended" if record.access is AccessState.SUSPENDED else "access_cut_off",
                    f"{name!r} was frozen meanwhile; shutting it down needs a confirmation",
                )
        kept = cause
        request = await self.store.run(lambda s: s.request_outcome(name, RequestedOutcome.STOPPED, at=requested_at,
                                                                   shutdown=kept))  # fmt: skip
        process_stop = await self.stopper.launcher_action(name, LauncherAction.STOP)
        result = StopResult(
            sandbox=name, reason=reason, requested_at=requested_at,
            access_cutoff=cutoff, process_stop=process_stop,
        )  # fmt: skip
        await self.store.run(lambda s: s.record_stop(result))
        if process_stop is not None and process_stop.confirmed:
            await self._complete_shutdown(name, cause=self._cause(request),
                                          cutoff_id=None if acknowledged else revocation.cutoff_id)  # fmt: skip
        # Otherwise the run stays open and recording; enforce_outcomes keeps asking the launcher.
        return result

    async def security_stop(self, name: str) -> StopResult:
        """Emergency freeze: suspend access, then freeze. Deliberately not serialized behind start/stop.

        Afterwards ``resume`` continues the same processes, and ``stop_sandbox(name, confirmed_cut_off=True)``
        destroys the frozen container.
        """
        self._unwatch(name)
        return await self.stopper.security_stop(name, reason=StopReason.OPERATOR, trigger=FreezeTrigger.OPERATOR)

    async def proxy_cut_off(self, name: str, *, rules: tuple[str, ...], session_id: str | None) -> int | None:
        """A ``stop_sandbox`` secret match reported by the proxy (the matched *rules*): suspend access now, freeze
        in the background.

        Returns the cutoff id (None if the store could not record it; the freeze runs anyway).
        """
        self._unwatch(name)
        running = self._freezes.get(name)
        requested_at = utc_now()  # before the freeze is sent
        freeze = None if running is not None and not running.done() else self.stopper.start_freeze(name)
        trigger, known = await self.stopper.proxy_cause(name, rules)
        pending = await self.stopper.cut_off(name, reason=StopReason.SECRET_RULE, trigger=trigger, rules=known,
                                             session_id=session_id, requested_at=requested_at)  # fmt: skip
        if freeze is not None:
            task = asyncio.create_task(self.stopper.stop_process(pending, freeze=freeze))
            self._freezes[name] = task
            task.add_done_callback(self._forget_freeze)
        return pending.cutoff_id

    def _forget_freeze(self, task: asyncio.Task[StopResult]) -> None:
        for name, running in list(self._freezes.items()):
            if running is task:
                del self._freezes[name]

    # -- run usage and budgets -------------------------------------------------------------------

    async def count_usage(self, sandbox: str, run_id: str, *, tokens: int, tool_calls: int) -> None:
        """Count a recorded exchange against the live run (the RPC's ``deliver``, from the provider's reported usage
        and the reply's tool calls). Reaching the budget is a ``budget_reached`` event; the proxy then holds the
        sandbox's model requests until ``continue_budget``."""
        if tokens == 0 and tool_calls == 0:
            return
        at = utc_now()
        result = await self.store.run(lambda s: s.add_usage(sandbox, run_id, tokens=tokens, tool_calls=tool_calls,
                                                            at=at))  # fmt: skip
        if result is None or not result[1]:
            return
        usage = result[0]
        await self.events.emit(sandbox=sandbox, kind=SecurityEventKind.BUDGET_REACHED,
                               summary=f"The run reached its budget ({describe_usage(usage)}); model requests wait "
                                       "until the operator continues it")  # fmt: skip

    async def continue_budget(self, name: str) -> SandboxSummary:
        """The operator's Continue past the budget (the route has verified a passkey step-up). Refused with
        ``not_over_budget`` when the live run is not waiting on its budget."""
        record = await self.store.run(lambda s: s.get_sandbox(name))
        budget = record.definition.budget if record is not None and record.definition is not None else None
        if record is None or budget is None or record.usage is None or record.usage.reached_at is None:
            raise SupervisorError("not_over_budget", f"sandbox {name!r} is not waiting on its budget")
        try:
            usage = await self.store.run(lambda s: s.continue_budget(name, budget))
        except StoreError as exc:
            raise SupervisorError("not_over_budget", str(exc)) from None
        await self.events.emit(sandbox=name, kind=SecurityEventKind.BUDGET_CONTINUED,
                               summary=f"The operator continued the run past its budget ({describe_usage(usage)})")
        return await self.get_sandbox(name)

    async def resume(self, name: str, *, expected_cutoff: int, frozen_at: datetime) -> SandboxSummary:
        """The operator's Resume of a frozen sandbox (the route has verified a passkey step-up bound to this freeze:
        *expected_cutoff*, its newest cutoff, and *frozen_at*, read before the step-up). Nothing else calls this: not
        the RPC, not a hook event, not a runner reply.

        Refused (``frozen_again``) when the freeze is no longer the one confirmed (a newer cause or cutoff arrived
        since), (``outcome_unconfirmed``) while a freeze or shut down is requested and not confirmed, and
        (``not_frozen``) unless access is suspended and the launcher last observed the container frozen (or running:
        a thaw whose suspension could not be lifted). Then, in this order: the launcher's ``thaw``; it must answer
        that the container runs (``launcher_refused`` otherwise, and the sandbox stays suspended); only then is
        the suspension lifted (``Store.lift_suspension``), which refuses if a freeze arrived meanwhile. If it cannot
        be lifted, for any reason, the container is frozen again at once (``_freeze_again``), so it never runs with
        suspended tokens. The same harness sessions continue with their tokens.
        """
        async with self._lock(name):
            record = await self.store.run(lambda s: s.get_sandbox(name))
            if record is None or record.access is not AccessState.SUSPENDED or record.suspension is None:
                raise SupervisorError("not_frozen", f"{name!r} is not frozen: there is nothing to resume")
            latest = await self.store.run(lambda s: s.latest_cutoff(name))
            if latest != expected_cutoff or record.suspension.frozen_at != frozen_at:
                raise SupervisorError("frozen_again", f"{name!r} was frozen again after the Resume was confirmed; "
                                      "confirm the Resume again (it names every cause)")  # fmt: skip
            if record.outcome_request is not None:
                raise self._unconfirmed(name, record.outcome_request)
            if record.state not in (SandboxState.FROZEN, SandboxState.RUNNING):
                raise SupervisorError("not_frozen", f"the launcher reports {name!r} {record.state.value}, not frozen")
            expected = expected_cutoff
            try:
                response = await self.launcher.request(LauncherAction.THAW, name)
            except LauncherUnavailable as exc:
                await self.events.emit(sandbox=name, kind=SecurityEventKind.LAUNCHER_FAILED, summary=f"thaw: {exc}")
                raise SupervisorError("launcher_unavailable", str(exc)) from None
            observed_at = utc_now()
            await self.store.run(lambda s: s.record_sandbox_state(name, response.state, observed_at))
            running = response.ok and response.state is SandboxState.RUNNING
            await self.events.emit(
                sandbox=name, kind=SecurityEventKind.SANDBOX_STATE_CHANGED, source=EventSource.LAUNCHER,
                severity=Severity.INFO if running else Severity.CRITICAL,
                summary=f"Launcher thaw: observed {response.state.value}"
                + (f", {response.reason.value}: {response.message}" if response.reason else ""),
            )  # fmt: skip
            if not running:
                raise SupervisorError("launcher_refused", f"the launcher did not confirm {name} running; it stays "
                                      "frozen and its tokens stay suspended", launcher=response)  # fmt: skip
            try:
                await self.store.run(lambda s: s.lift_suspension(name, expected_cutoff=expected, at=utc_now()))
            except OutcomeUnconfirmedError as exc:
                await self._freeze_again(name, "a freeze was requested while it was being resumed")
                raise self._unconfirmed(name, exc.request) from None
            except ResumeRefusedError as exc:
                await self._freeze_again(name, exc.why)
                code = "frozen_again" if exc.frozen_again else "not_frozen"
                raise SupervisorError(code, f"{exc.why}; its tokens stay suspended and it is frozen again") from None
            except Exception as exc:
                logger.exception("the suspension of %s could not be lifted after its thaw", name)
                await self._freeze_again(name, f"its suspension could not be lifted ({type(exc).__name__})")
                raise SupervisorError("resume_failed", f"the suspension of {name!r} could not be lifted "
                                      f"({type(exc).__name__}); it is frozen again") from None
            await self.store.run(lambda s: s.mark_live_sessions(name, SessionProcessState.RUNNING))
            sessions = len(await self.store.run(lambda s: s.list_sessions(name, live_only=True)))
            assert record.suspension is not None
            await self.events.emit(
                sandbox=name, kind=SecurityEventKind.SANDBOX_RESUMED,
                summary=f"Resumed by the operator (passkey confirmed); it was {describe_suspension(record.suspension)}."
                f" The launcher confirmed the container running; its {sessions} live session(s) continue with their "
                "tokens",
            )  # fmt: skip
            self._watch(name)
        return await self.get_sandbox(name)

    async def _freeze_again(self, name: str, why: str) -> None:
        """After a thaw whose suspension could not be lifted: freeze the container again at once (kept as the requested
        outcome, so it is retried until confirmed), whatever the reason, since freezing a frozen container changes
        nothing. A freeze the launcher does not confirm is a system alarm until one is."""
        confirmed = False
        try:
            await self.store.run(lambda s: s.request_outcome(name, RequestedOutcome.FROZEN, at=utc_now()))
        except Exception:
            logger.exception("the freeze of %s after a failed resume could not be stored as requested", name)
        try:
            stop = await self.stopper.launcher_action(name, LauncherAction.FREEZE)
            confirmed = stop is not None and stop.confirmed
        except Exception:
            logger.exception("the freeze of %s after a failed resume failed", name)
        if not confirmed:
            self.alarms.raise_alarm(
                SystemAlarmKind.REFREEZE_UNCONFIRMED, name,
                f"{name} was thawed for a Resume, but its suspension could not be lifted ({why}), and the launcher did "
                "not confirm freezing it again: it may be running while its tokens are refused. Histarium keeps "
                "asking; shut it down if this stays.",
            )  # fmt: skip

    @staticmethod
    def _unconfirmed(name: str, request: OutcomeRequest) -> SupervisorError:
        what = "freeze" if request.outcome is RequestedOutcome.FROZEN else "shut down"
        return SupervisorError(
            "outcome_unconfirmed",
            f"the {what} of {name!r} is not confirmed by the launcher; it cannot be resumed until it is"
            + (" (Shut down is the way out of an unconfirmed freeze)" if what == "freeze" else ""),
        )

    # -- harness sessions ---------------------------------------------------

    async def _running_record(self, sandbox: str) -> SandboxRecord:
        record = await self.store.run(lambda s: s.get_sandbox(sandbox))
        if record is None or record.definition is None:
            raise SupervisorError("not_running", f"sandbox {sandbox!r} has not been started")
        if record.access is AccessState.SUSPENDED:
            raise SupervisorError("access_suspended", f"{sandbox!r} is frozen")
        if record.access is AccessState.CUT_OFF:
            raise SupervisorError("access_cut_off", f"access for {sandbox!r} is cut off")
        if record.state is not SandboxState.RUNNING:
            raise SupervisorError("not_running", f"sandbox {sandbox!r} is {record.state.value}")
        if record.outcome_request is not None:
            raise SupervisorError("shut_down_unconfirmed", f"{sandbox!r} is being "
                                  f"{'shut down' if record.outcome_request.outcome.value == 'stopped' else 'frozen'}; "
                                  "the launcher has not confirmed it yet")  # fmt: skip
        return record

    async def open_session(
        self,
        sandbox: str,
        harness: Harness,
        *,
        cols: int = 120,
        rows: int = 40,
        env: SessionEnv | None = None,
        resume: bool = False,
    ) -> SessionView:
        record = await self._running_record(sandbox)
        assert record.definition is not None
        if harness not in record.definition.harnesses:
            raise SupervisorError("harness_not_allowed", f"{harness.value} is not configured for {sandbox!r}")
        session_id = new_opaque_id()
        self._starting.add(session_id)
        try:
            return await self._start_session(sandbox, session_id, harness, cols=cols, rows=rows, env=env,
                                             resume=resume)  # fmt: skip
        finally:
            self._starting.discard(session_id)

    async def _start_session(
        self,
        sandbox: str,
        session_id: str,
        harness: Harness,
        *,
        cols: int,
        rows: int,
        env: SessionEnv | None,
        resume: bool,
    ) -> SessionView:
        try:
            await self.store.run(
                lambda s: s.create_session(
                    session_id, sandbox, harness, has_hooks=harness in HARNESSES_WITH_HOOKS, at=utc_now()
                )
            )
            token = mint_session_token()
            binding = TokenBinding(sandbox, session_id, harness, PROVIDER_BY_HARNESS[harness])
            token_hash = hash_token(token)
            await self.store.run(lambda s: s.issue_token(token_hash, binding, at=utc_now()))
        except AccessCutOffError:
            raise SupervisorError("access_cut_off", f"access for {sandbox!r} is cut off") from None
        except AccessSuspendedError:
            raise SupervisorError("access_suspended", f"{sandbox!r} is frozen") from None
        await run_sessions.session_opened(self.recorder, sandbox, session_id, harness, resume=resume)
        command = StartSession(
            type="start_session", session_id=session_id, harness=harness, session_token=SecretStr(token),
            cols=cols, rows=rows, env=env or SessionEnv(), resume=resume,
        )  # fmt: skip
        try:
            reply = await self.runner(sandbox).start_session(command)
        except RunnerAuthError as exc:
            await self._end_session(session_id, "runner failed authentication")
            await self._runner_auth_failed(sandbox, session_id, str(exc))
            raise SupervisorError("runner_auth_failed", str(exc)) from None
        except RunnerClientError as exc:
            await self._end_session(session_id, "runner unavailable")
            raise SupervisorError("runner_unavailable", str(exc)) from None
        if not reply.ok:
            await self._end_session(session_id, f"runner refused: {reply.error}")
            if reply.error is RunnerError.LAUNCH_FAILED:
                await self.events.emit(
                    sandbox=sandbox, session_id=session_id, kind=SecurityEventKind.CAGE_LAUNCH_FAILED,
                    source=EventSource.SANDBOX_REPORTED, summary="Runner reports the cage could not be launched",
                )  # fmt: skip
            raise SupervisorError("runner_refused", f"runner refused to start the session: {reply.error}")
        await self.store.run(lambda s: s.set_session_process_state(session_id, SessionProcessState.RUNNING))
        session = await self.store.run(lambda s: s.get_session(session_id))
        assert session is not None
        return session.view()

    async def _live_session(self, sandbox: str, session_id: str) -> None:
        session = await self.store.run(lambda s: s.get_session(session_id))
        if session is None or session.sandbox != sandbox:
            raise SupervisorError("unknown_session", "no such session in this sandbox")
        if not session.live:
            raise SupervisorError("session_ended", "the session has ended")

    async def attach_terminal(self, sandbox: str, session_id: str) -> TerminalBridge:
        await self._running_record(sandbox)
        await self._live_session(sandbox, session_id)
        try:
            ws = await self.runner(sandbox).open_terminal(session_id)
        except RunnerAuthError as exc:
            await self._runner_auth_failed(sandbox, session_id, str(exc))
            raise SupervisorError("runner_auth_failed", str(exc)) from None
        except RunnerClientError as exc:
            raise SupervisorError("runner_unavailable", str(exc)) from None

        async def on_exit(frame: TerminalExited) -> None:
            await self._end_session(session_id, "harness exited", exit_code=frame.exit_code)

        return TerminalBridge(ws, sandbox=sandbox, session_id=session_id, registry=self.registry, on_exit=on_exit)

    async def interrupt_session(self, sandbox: str, session_id: str) -> RunnerReply:
        await self._live_session(sandbox, session_id)
        try:
            return await self.runner(sandbox).interrupt(session_id)
        except RunnerClientError as exc:
            raise SupervisorError("runner_unavailable", str(exc)) from None

    async def stop_session(self, sandbox: str, session_id: str) -> RunnerReply | None:
        """Revoke the session's token at once, then ask the runner to end its process group."""
        await self._live_session(sandbox, session_id)
        await self._end_session(session_id, "stopped by the operator")
        self.registry.close_session(session_id)
        try:
            return await self.runner(sandbox).stop_session(session_id)
        except RunnerClientError as exc:
            logger.warning("runner stop for %s failed: %s", session_id, exc)
            return None

    async def list_sessions(self, sandbox: str) -> list[SessionView]:
        return [s.view() for s in await self.store.run(lambda st: st.list_sessions(sandbox))]

    async def _end_session(self, session_id: str, reason: str, *, exit_code: int | None = None) -> None:
        await run_sessions.end_session_recorded(self.store, self.recorder, session_id, reason=reason,
                                                exit_code=exit_code)  # fmt: skip

    async def _end_live_sessions(self, sandbox: str, reason: str) -> None:
        for session in await self.store.run(lambda s: s.list_sessions(sandbox, live_only=True)):
            await self._end_session(session.session_id, reason)

    async def _runner_auth_failed(self, sandbox: str, session_id: str | None, detail: str) -> None:
        await self.events.emit(
            sandbox=sandbox,
            session_id=session_id,
            kind=SecurityEventKind.CREDENTIAL_REJECTED,
            severity=Severity.CRITICAL,
            summary=f"Session runner authentication failed: {detail}",
        )

    # -- hook events --------------------------------------------------------

    def _watch(self, sandbox: str) -> None:
        task = self._watchers.get(sandbox)
        if task is None or task.done():
            self._watchers[sandbox] = asyncio.create_task(self._watch_events(sandbox))

    def _unwatch(self, sandbox: str) -> None:
        task = self._watchers.pop(sandbox, None)
        if task is not None:
            task.cancel()

    async def _watch_events(self, sandbox: str) -> None:
        backoff = 0.5
        while True:
            record = await self.store.run(lambda s: s.get_sandbox(sandbox))
            if record is None or record.access is not AccessState.ENABLED or record.state is not SandboxState.RUNNING:
                return  # a frozen sandbox's events are watched again after Resume
            try:
                ws = await self.runner(sandbox).open_events()
            except RunnerAuthError as exc:
                await self._runner_auth_failed(sandbox, None, str(exc))
                ws = None
            except RunnerUnavailable:
                ws = None
            if ws is not None:
                backoff = 0.5
                await self._consume_events(sandbox, ws)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 10.0)

    async def _consume_events(self, sandbox: str, ws: SealedWebSocket) -> None:
        def close() -> None:
            asyncio.ensure_future(ws.close())

        registration = self.registry.register(ConnectionKind.EVENTS, sandbox, close)
        try:
            async for message in ws:
                if message.type is not aiohttp.WSMsgType.TEXT:
                    break
                try:
                    report = parse_runner_message(message.data)
                except ValueError:
                    report = None
                if not isinstance(report, HookEventReport):
                    logger.warning("runner of %s sent an invalid event; reconnecting", sandbox)
                    break
                await self._record_hook(sandbox, report)
        finally:
            self.registry.unregister(registration)
            if not ws.closed:
                await ws.close()

    async def _record_hook(self, sandbox: str, report: HookEventReport) -> None:
        """Every hook event of a session of *sandbox* goes into its run. The live status (the store's hook feed, the
        session's status and last prompt, subscribers) is updated at most ``HOOK_STATUS_UPDATES_PER_MINUTE`` times a
        minute per sandbox; beyond that each session's updates are coalesced to its latest and applied every
        ``HOOK_FLUSH_INTERVAL``. A session's exit is always applied at once (it ends the session's tokens)."""
        session_id = report.session_id
        session = await self.store.run(lambda s: s.get_session(session_id))
        if session is None or session.sandbox != sandbox:
            logger.warning("dropped a hook event for a session %s did not start", sandbox)
            return
        report, last_prompt = await self._take_prompt(sandbox, report)
        recorded = RecordedHookEvent(
            sandbox=sandbox, source=EventSource.SANDBOX_REPORTED, received_at=utc_now(), report=report
        )
        await run_sessions.hook_event(self.recorder, recorded, await self.redactor(sandbox), harness=session.harness)
        held = self._held_hooks.pop(session_id, None)
        if last_prompt is None and held is not None:
            last_prompt = held[1]  # the latest prompt survives coalescing
        if await self._hook_limiter.allow(sandbox):
            await self._apply_hook(recorded, last_prompt)
        else:
            self._held_hooks[session_id] = (recorded, last_prompt)

    async def _flush_held_hooks_forever(self) -> None:
        while True:
            await asyncio.sleep(HOOK_FLUSH_INTERVAL)
            try:
                await self.flush_held_hooks()
            except Exception:
                logger.exception("coalesced hook status updates could not be applied")

    async def flush_held_hooks(self) -> None:
        """Apply each session's latest coalesced status update, as far as the per-sandbox rate allows."""
        for session_id, (recorded, last_prompt) in list(self._held_hooks.items()):
            if self._held_hooks.get(session_id) != (recorded, last_prompt):
                continue  # replaced meanwhile
            if await self._hook_limiter.allow(recorded.sandbox):
                del self._held_hooks[session_id]
                await self._apply_hook(recorded, last_prompt)

    async def _apply_hook(self, recorded: RecordedHookEvent, last_prompt: str | None) -> None:
        report = recorded.report
        result = await self.store.run(lambda s: s.record_hook_event(recorded, last_prompt=last_prompt))
        if result.outcome is HookOutcome.UNKNOWN_SESSION:
            logger.warning("dropped a hook event for a session %s did not start", recorded.sandbox)
            return
        if result.outcome is HookOutcome.RECORDED:
            if result.gap:
                logger.info("hook events for %s: %d missing before seq %d", report.session_id, result.gap, report.seq)
            for subscription in list(self._subscriptions):
                subscription.offer(recorded)

    async def _take_prompt(self, sandbox: str, report: HookEventReport) -> tuple[HookEventReport, str | None]:
        """Remove ``payload["prompt"]`` from *report*; return it cleaned, redacted and bounded (or None)."""
        raw = report.payload.get("prompt")
        if "prompt" not in report.payload:
            return report, None
        payload = {key: value for key, value in report.payload.items() if key != "prompt"}
        report = report.model_copy(update={"payload": payload})
        if report.kind is not HookEventKind.PROMPT_SUBMITTED or not isinstance(raw, str):
            return report, None
        redact = await self.redactor(sandbox)
        # Clean before redacting (a rule must see the text as displayed), and again after (a replacement
        # never adds controls, but the cut must come last).
        text = clean_display_text(redact(clean_display_text(raw, len(raw))), SESSION_PROMPT_MAX_CHARS)
        return report, text or None

    async def redactor(self, sandbox: str) -> Redactor:
        """The sandbox's own secret rules and token shapes (the credential literals are the proxy's)."""
        record = await self.store.run(lambda s: s.get_sandbox(sandbox))
        digest = record.definition_sha256 if record is not None else None
        cached = self._redactors.get(sandbox)
        if cached is not None and cached[0] == digest:
            return cached[1]
        project = record.definition.secret_rules if record is not None and record.definition is not None else ()
        redactor = build_secret_policy(project=project).redactor
        self._redactors[sandbox] = (digest, redactor)
        return redactor

    def subscribe_hook_events(self, sandbox: str | None = None) -> HookSubscription:
        subscription = HookSubscription(sandbox, _owner=self._subscriptions)
        self._subscriptions.add(subscription)
        return subscription

    # -- security events and approvals ---------------------------------------

    def security_events(self, *, after_seq: int = 0, sandbox: str | None = None) -> AsyncIterator[
        tuple[int, SecurityEvent]
    ]:
        return self.events.tail(after_seq=after_seq, sandbox=sandbox)

    async def pending_approvals(self, sandbox: str | None = None) -> list[ApprovalRequest]:
        return await self.store.run(lambda s: s.list_approvals(sandbox=sandbox))

    async def decide_approval(self, decision: ApprovalDecision) -> ApprovalDecisionResult:
        return await approvals.record_decision(self.store, self.events, decision)

    async def set_approval_hold(self, kind: str, enabled: bool) -> None:
        await approvals.set_hold_enabled(self.store, kind, enabled)
