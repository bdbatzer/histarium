"""Operator API views: what the control plane sends to (and accepts from) the operator's browser.

These models never cross the sandbox boundary. They are built by the control
plane from its own state, from launcher observations and from sandbox reports,
and every field that came from the sandbox is labeled by ``EventSource`` or by
a field name that says so. Sandbox-originated text (file contents, paths,
diffs, oracle questions, terminal bytes) is untrusted: the UI renders it as
text, never as HTML, and never follows links in it.

(Named ``operator_api`` rather than ``operator`` so it can never shadow the
standard-library module.)

Contents
    - ``PolicySummary``, ``SandboxSummary``: project list with read-only policy
      display (providers, domains, secret-rule *names and actions* from sandbox.yaml; never rule matchers).
    - ``SessionView``, ``HarnessStatus``: per-session process state and
      hook-reported status, with ``unavailable`` for harnesses without hooks,
      and ``last_prompt``: the start of the last submitted prompt as the
      harness reported it (sandbox-reported, redacted, display only).
    - ``ApprovalRequest``, ``ApprovalDecision``, ``ApprovalDecisionResult``:
      exit-point approvals bound to sandbox, session and request, with expiry
      and a digest of the exact operation shown.
    - ``SecurityEvent``: with an ``EventSource`` that keeps control-plane
      observations, launcher observations and sandbox reports apart.
    - ``StopResult``: access cutoff and process stop reported separately; ``Suspension``: why a frozen
      sandbox was frozen and when it is shut down unless resumed.
    - ``AttachmentUploadResult``.
    - ``WorkspacePath``, ``FileChange`` and ``DiffHunk``: the building blocks of
      the recorded runs' file views and version diffs (``runs.py``).
    - Provider sign-in (the "New session" check): ``ProviderStatus`` (``ok``,
      ``needs_sign_in``, ``unreachable``), ``SignInStart``, ``SignInProgress``,
      ``SignInCode`` and ``CredentialNotice``. No credential value ever appears
      in any of them.
    - Operator API envelopes (step 4b): ``ProjectList``, ``SecurityEventPage``,
      ``AttachmentList``, ``ApprovalHoldSettings``, ``OperatorStatus``,
      ``OperatorDevice``, the live-update frames (``LiveUpdate``, including the
      credential notices) and the
      browser request bodies (``OpenSessionRequest``, ``ApprovalHoldUpdate``, ``EnrollmentStart``,
      ``DeviceStart``).
    - Notifications: ``PushSubscription``, ``PushUnsubscribe``, ``NotificationStatus`` and the encrypted
      payload ``PushNotice`` (a ``NotificationKind`` and where it happened, never what).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from .common import (
    ContractModel,
    EventId,
    EventSource,
    Harness,
    OpaqueId,
    Hostname,
    ModelId,
    ModelProvider,
    Name,
    NonNegativeInt,
    Port,
    RequestId,
    SessionId,
    Sha256Hex,
    Slug,
    Timestamp,
)
from .definitions import (
    FREEZE_TIMEOUT_MAX_MINUTES,
    MAX_SECRET_RULES,
    ImageRef,
    ProjectDefinition,
    RunBudget,
    SandboxLimits,
    SandboxMcpTool,
    SecretRuleAction,
    TrustedAction,
    WorkspaceFolder,
)
from .launcher import LauncherAction, LauncherMessage, LauncherReason, SandboxState
from .sessions import HookEventKind, RecordedHookEvent, TerminalCols, TerminalRows

# ---------------------------------------------------------------------------
# Projects, policy and sessions
# ---------------------------------------------------------------------------


class McpToolSummary(ContractModel):
    name: Name
    kind: Literal["sandbox", "trusted"]
    action: TrustedAction | None = None  # set for trusted tools only


class SecretRuleSummary(ContractModel):
    """A secret rule as shown to the operator: its name and action only (never the matcher or a literal)."""

    name: Name
    action: SecretRuleAction


class PolicySummary(ContractModel):
    """Read-only display of a sandbox's effective policy. Built by ``policy_summary``; contains no secrets."""

    providers: tuple[ModelProvider, ...] = Field(max_length=len(ModelProvider))
    extra_domains: tuple[Hostname, ...] = Field(max_length=64)
    secret_rules: tuple[SecretRuleSummary, ...] = Field(max_length=128)  # the sandbox.yaml rules only
    mcp_tools: tuple[McpToolSummary, ...] = Field(max_length=32)
    limits: SandboxLimits
    freeze_timeout_minutes: Annotated[int, Field(ge=1, le=FREEZE_TIMEOUT_MAX_MINUTES)]  # set only by sandbox.yaml
    budget: RunBudget | None = None
    recording_exclude: tuple[str, ...] = Field(default=(), max_length=32)  # paths the run recorder leaves out


def policy_summary(definition: ProjectDefinition) -> PolicySummary:
    """Summarize a definition for display. Secret-rule matchers are deliberately left out."""
    return PolicySummary(
        providers=tuple(sorted(definition.allowed_providers)),
        extra_domains=definition.extra_domains,
        secret_rules=tuple(SecretRuleSummary(name=r.name, action=r.action) for r in definition.secret_rules),
        mcp_tools=tuple(
            McpToolSummary(name=tool.name, kind="sandbox")
            if isinstance(tool, SandboxMcpTool)
            else McpToolSummary(name=tool.name, kind="trusted", action=tool.action)
            for tool in definition.mcp_tools
        ),
        limits=definition.limits,
        freeze_timeout_minutes=definition.security.freeze_timeout_minutes,
        budget=definition.budget,
        recording_exclude=definition.recording.exclude if definition.recording is not None else (),
    )


class HarnessStatus(StrEnum):
    """What the harness last reported through its hooks. Never inferred from terminal output."""

    UNAVAILABLE = "unavailable"  # this harness has no status hooks; nothing will be reported
    UNKNOWN = "unknown"  # hooks exist but nothing has been reported yet
    WORKING = "working"
    WAITING_FOR_INPUT = "waiting_for_input"
    WAITING_FOR_PERMISSION = "waiting_for_permission"
    TURN_FINISHED = "turn_finished"
    TURN_FAILED = "turn_failed"
    EXITED = "exited"


HARNESS_STATUS_AFTER_HOOK: Mapping[HookEventKind, HarnessStatus | None] = MappingProxyType(
    {
        HookEventKind.SESSION_STARTED: HarnessStatus.UNKNOWN,
        HookEventKind.PROMPT_SUBMITTED: HarnessStatus.WORKING,
        HookEventKind.WORKING: HarnessStatus.WORKING,
        HookEventKind.WAITING_FOR_INPUT: HarnessStatus.WAITING_FOR_INPUT,
        HookEventKind.WAITING_FOR_PERMISSION: HarnessStatus.WAITING_FOR_PERMISSION,
        HookEventKind.TURN_FINISHED: HarnessStatus.TURN_FINISHED,
        HookEventKind.TURN_FAILED: HarnessStatus.TURN_FAILED,
        HookEventKind.SUBAGENT_STARTED: None,
        HookEventKind.SUBAGENT_FINISHED: None,  # no change to the session's status
    }
)
"""Status shown after each hook kind. ``None`` keeps the previous status."""


class SessionProcessState(StrEnum):
    """The harness process as reported by the runner (sandbox-reported)."""

    STARTING = "starting"
    RUNNING = "running"
    EXITED = "exited"
    UNKNOWN = "unknown"  # runner unreachable or sandbox frozen/stopped


SESSION_PROMPT_MAX_CHARS = 200


class SessionView(ContractModel):
    """One harness session. ``last_prompt`` is sandbox-reported text (redacted, one line): display it, never trust it."""

    session_id: SessionId
    sandbox: Slug
    harness: Harness
    process_state: SessionProcessState
    harness_status: HarnessStatus
    status_reported_at: Timestamp | None = None  # control-plane receive time of the last hook event
    started_at: Timestamp
    ended_at: Timestamp | None = None
    exit_code: Annotated[int, Field(ge=0, le=255)] | None = None
    last_prompt: Annotated[str, StringConstraints(min_length=1, max_length=SESSION_PROMPT_MAX_CHARS)] | None = None


class AccessState(StrEnum):
    """Control-plane access for a sandbox: credentials, proxy routes and tunnels.

    ``suspended``: frozen (an Emergency freeze or a ``stop_sandbox`` match). Its sessions' tokens are kept but
    refused, and only the operator's Resume (a passkey step-up, after the launcher confirms the container
    running again) or a Shut down ends it. ``cut_off``: a freeze that ended in a shut down (by the operator or
    after the freeze timeout), or whose container is gone: every token revoked for good, and the next Start
    needs a passkey step-up.
    """

    ENABLED = "enabled"
    SUSPENDED = "suspended"
    CUT_OFF = "cut_off"


class FreezeTrigger(StrEnum):
    """What froze a sandbox. Histarium's own words; never text the sandbox chose."""

    OPERATOR = "operator"  # Emergency freeze
    SECRET_RULE = "secret_rule"  # a stop_sandbox rule of the sandbox's definition matched (``Suspension.rules``)
    CREDENTIAL = "credential"  # one of Histarium's own upstream credentials was in a request (the fixed tripwire)
    UNKNOWN_RULE = "unknown_rule"  # the proxy named a rule this sandbox's definition does not have (still frozen)


class FreezeCause(ContractModel):
    """One kind of cause of a freeze: its trigger, the definition's rules it named (``rules``, host-chosen names the
    operator process checked against the definition the sandbox runs under; every one seen for this trigger) and
    when this trigger first froze it."""

    trigger: FreezeTrigger
    rules: tuple[Name, ...] = Field(default=(), max_length=MAX_SECRET_RULES)
    at: Timestamp

    @model_validator(mode="after")
    def _consistent(self) -> FreezeCause:
        if self.trigger is FreezeTrigger.OPERATOR and self.rules:
            raise ValueError("an operator's freeze names no rule")
        if self.trigger is FreezeTrigger.SECRET_RULE and not self.rules:
            raise ValueError("a secret_rule freeze names the rules that matched")
        if len(set(self.rules)) != len(self.rules):
            raise ValueError("each rule is named once")
        return self


class Suspension(ContractModel):
    """Why and since when a sandbox is frozen with its tokens suspended, and when it is shut down unless resumed.

    ``causes``: every cause that froze it while it was frozen, one per trigger (a later match of another rule adds
    its name to that trigger's cause), oldest first, so the Resume confirmation names them all. ``frozen_at`` is the
    first freeze; ``shutdown_at`` is ``frozen_at`` plus the definition's ``security.freeze_timeout_minutes`` (a later
    freeze never extends it). Stored, so the deadline survives a control-plane restart.
    """

    causes: tuple[FreezeCause, ...] = Field(min_length=1, max_length=len(FreezeTrigger))
    frozen_at: Timestamp
    shutdown_at: Timestamp

    @model_validator(mode="after")
    def _consistent(self) -> Suspension:
        if self.shutdown_at <= self.frozen_at:
            raise ValueError("the shut down comes after the freeze")
        if len({cause.trigger for cause in self.causes}) != len(self.causes):
            raise ValueError("one cause per trigger")
        if self.causes[0].at != self.frozen_at or any(a.at > b.at for a, b in zip(self.causes, self.causes[1:])):
            raise ValueError("the causes are oldest first, the first one at frozen_at")
        return self

    def with_cause(self, trigger: FreezeTrigger, rules: tuple[str, ...], at: datetime) -> Suspension:
        """This suspension with one more freeze: its rules added to its trigger's cause, or a new cause."""
        causes = list(self.causes)
        for index, cause in enumerate(causes):
            if cause.trigger is trigger:
                merged = cause.rules + tuple(rule for rule in rules if rule not in cause.rules)
                causes[index] = cause.model_copy(update={"rules": merged})
                break
        else:
            causes.append(FreezeCause(trigger=trigger, rules=rules, at=max(at, causes[-1].at)))
        return self.model_copy(update={"causes": tuple(causes)})


class ShutdownCause(StrEnum):
    """Why a Shut down was asked for; it decides how the run is sealed."""

    OPERATOR = "operator"  # Shut down of a sandbox that was not frozen
    AFTER_FREEZE = "after_freeze"  # the operator's Shut down of a frozen sandbox (a passkey step-up)
    FREEZE_TIMEOUT = "freeze_timeout"  # frozen, and not resumed within its freeze_timeout_minutes


class RequestedOutcome(StrEnum):
    """What a freeze (Emergency freeze, a security stop) or a Shut down asked the launcher to reach."""

    FROZEN = "frozen"
    STOPPED = "stopped"


OUTCOME_STATES: Mapping[RequestedOutcome, frozenset[SandboxState]] = MappingProxyType(
    {
        RequestedOutcome.FROZEN: frozenset({SandboxState.FROZEN, SandboxState.STOPPED, SandboxState.ABSENT}),
        RequestedOutcome.STOPPED: frozenset({SandboxState.STOPPED, SandboxState.ABSENT}),
    }
)
"""The launcher-observed states that satisfy each request (a stopped or removed container is beyond frozen)."""


class OutcomeRequest(ContractModel):
    """A requested freeze or shut down the launcher has not confirmed yet: the control plane keeps asking.

    Everything after ``requested_at`` describes the last attempt, as the launcher reported it: the state it then
    observed (``None`` when it could not be reached) and its refusal reason and message, if any.
    """

    outcome: RequestedOutcome
    requested_at: Timestamp
    shutdown: ShutdownCause | None = None  # set exactly for a shut down
    attempted_at: Timestamp | None = None
    launcher_reached: bool = True
    observed_state: SandboxState | None = None
    reason: LauncherReason | None = None
    message: LauncherMessage | None = None

    @model_validator(mode="after")
    def _attempt_consistent(self) -> OutcomeRequest:
        if (self.shutdown is None) != (self.outcome is RequestedOutcome.FROZEN):
            raise ValueError("a shut down says why, a freeze does not")
        if self.attempted_at is None and (not self.launcher_reached or self.observed_state or self.reason):
            raise ValueError("an attempt's details need its time")
        if not self.launcher_reached and (self.observed_state is not None or self.reason is not None):
            raise ValueError("an unreached launcher observed nothing")
        if (self.reason is None) != (self.message is None):
            raise ValueError("reason and message come together")
        if self.observed_state is not None and self.observed_state in OUTCOME_STATES[self.outcome]:
            raise ValueError("a satisfied request is not pending")
        return self


class RunUsage(ContractModel):
    """What the live run has used (``definitions.RunBudget`` says what is counted) and, with a ``budget`` in
    sandbox.yaml, what it may use before its next model request waits. ``reached_at`` is set while it waits;
    each Continue allows one more budget from what has been used."""

    run_id: OpaqueId
    tokens: NonNegativeInt
    tool_calls: NonNegativeInt
    tokens_allowed: NonNegativeInt | None = None
    tool_calls_allowed: NonNegativeInt | None = None
    reached_at: Timestamp | None = None
    continued: NonNegativeInt = 0

    def over(self) -> bool:
        return (self.tokens_allowed is not None and self.tokens >= self.tokens_allowed) or (
            self.tool_calls_allowed is not None and self.tool_calls >= self.tool_calls_allowed
        )


class SandboxSummary(ContractModel):
    """One row of the project list, with its sessions nested."""

    name: Slug
    workspace: WorkspaceFolder
    image: ImageRef
    harnesses: tuple[Harness, ...] = Field(min_length=1, max_length=len(Harness))
    state: SandboxState  # observed by the launcher
    state_observed_at: Timestamp
    access: AccessState
    suspension: Suspension | None = None  # set exactly while access is suspended (frozen)
    outcome_request: OutcomeRequest | None = None  # a freeze or shut down not yet confirmed by the launcher
    policy: PolicySummary
    sessions: tuple[SessionView, ...] = Field(default=(), max_length=64)
    pending_approvals: Annotated[int, Field(ge=0, le=1000)] = 0
    usage: RunUsage | None = None  # the live run's

    @model_validator(mode="after")
    def _sessions_belong_here(self) -> SandboxSummary:
        if any(session.sandbox != self.name for session in self.sessions):
            raise ValueError("every nested session must belong to this sandbox")
        if (self.suspension is None) != (self.access is not AccessState.SUSPENDED):
            raise ValueError("a suspension is shown exactly while access is suspended")
        return self


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------

APPROVAL_MAX_TTL = timedelta(hours=1)
ORACLE_QUESTION_MAX_CHARS = 32 * 1024


class OracleOperation(ContractModel):
    """An oracle call held for approval: the exact question that would be sent, and where."""

    kind: Literal["oracle"]
    provider: ModelProvider
    model: ModelId
    question: Annotated[str, StringConstraints(min_length=1, max_length=ORACLE_QUESTION_MAX_CHARS)]


class EgressOperation(ContractModel):
    """An outbound connection held for approval at the forward proxy."""

    kind: Literal["egress"]
    host: Hostname
    port: Port


ApprovalOperation = Annotated[OracleOperation | EgressOperation, Field(discriminator="kind")]


def approval_operation_digest(operation: OracleOperation | EgressOperation) -> str:
    """SHA-256 over the operation's canonical JSON (sorted keys, no whitespace)."""
    canonical = json.dumps(operation.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalState(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELED = "canceled"  # session ended, sandbox stopped, or access cut off


class ApprovalRequest(ContractModel):
    """A pending exit-point operation shown to the operator.

    Bound to one sandbox, one session and one request id. ``operation_digest``
    must equal ``approval_operation_digest(operation)`` (checked here), so the
    operator's decision, which echoes the digest, approves exactly the text
    shown. An approval permits a single forward of that one held request; a
    retry by the sandbox is a new request with a new id.
    """

    request_id: RequestId
    sandbox: Slug
    session_id: SessionId
    operation: ApprovalOperation
    operation_digest: Sha256Hex
    created_at: Timestamp
    expires_at: Timestamp
    state: ApprovalState

    @model_validator(mode="after")
    def _consistent(self) -> ApprovalRequest:
        if self.operation_digest != approval_operation_digest(self.operation):
            raise ValueError("operation_digest does not match operation")
        if not self.created_at < self.expires_at <= self.created_at + APPROVAL_MAX_TTL:
            raise ValueError(f"expires_at must be after created_at and within {APPROVAL_MAX_TTL}")
        return self


class ApprovalVerdict(StrEnum):
    APPROVE = "approve"
    DENY = "deny"


class ApprovalDecision(ContractModel):
    """Browser -> control plane. Repeats every binding field so a decision cannot be replayed elsewhere."""

    request_id: RequestId
    sandbox: Slug
    session_id: SessionId
    operation_digest: Sha256Hex
    verdict: ApprovalVerdict


class ApprovalDecisionOutcome(StrEnum):
    APPLIED = "applied"
    UNKNOWN_REQUEST = "unknown_request"
    MISMATCH = "mismatch"  # sandbox, session or digest differs from the pending request
    EXPIRED = "expired"
    ALREADY_DECIDED = "already_decided"  # not pending: decided, expired or canceled before


def check_approval_decision(
    request: ApprovalRequest,
    decision: ApprovalDecision,
    *,
    now: datetime,
) -> ApprovalDecisionOutcome:
    """Check a decision against its pending request. Pure; returns ``APPLIED`` only if it may be applied.

    Single use is the caller's job: it must look the request up by id, run this
    check and move the request out of ``PENDING`` in one atomic step, so a
    second decision for the same id sees ``ALREADY_DECIDED``.
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if decision.request_id != request.request_id:
        return ApprovalDecisionOutcome.UNKNOWN_REQUEST
    if request.state is not ApprovalState.PENDING:
        return ApprovalDecisionOutcome.ALREADY_DECIDED
    if (decision.sandbox, decision.session_id, decision.operation_digest) != (
        request.sandbox,
        request.session_id,
        request.operation_digest,
    ):
        return ApprovalDecisionOutcome.MISMATCH
    if now >= request.expires_at:
        return ApprovalDecisionOutcome.EXPIRED
    return ApprovalDecisionOutcome.APPLIED


class ApprovalDecisionResult(ContractModel):
    request_id: RequestId
    outcome: ApprovalDecisionOutcome
    state: ApprovalState | None  # None for unknown_request


# ---------------------------------------------------------------------------
# Security events
# ---------------------------------------------------------------------------


class SecurityEventKind(StrEnum):
    SECRET_RULE_MATCH = "secret_rule_match"
    PROVIDER_DENIED = "provider_denied"  # provider/model/endpoint outside the sandbox's policy
    EGRESS_DENIED = "egress_denied"  # forward-proxy destination refused
    CREDENTIAL_REJECTED = "credential_rejected"  # bad, expired or revoked session token
    APPROVAL_EXPIRED = "approval_expired"
    ACCESS_CUT_OFF = "access_cut_off"  # a freeze suspended the sandbox's access (or cut it off)
    SANDBOX_RESUMED = "sandbox_resumed"  # the operator resumed a frozen sandbox (thaw confirmed, tokens restored)
    FREEZE_TIMED_OUT = "freeze_timed_out"  # a frozen sandbox was not resumed in time: Histarium shuts it down
    STARTED_AFTER_SECURITY_STOP = "started_after_security_stop"  # Start of a cut-off sandbox, with a step-up
    SANDBOX_STATE_CHANGED = "sandbox_state_changed"  # launcher-observed freeze/stop/start
    LAUNCHER_FAILED = "launcher_failed"  # the control plane could not reach the launcher or got no valid answer
    CAGE_LAUNCH_FAILED = "cage_launch_failed"  # runner says Landlock could not be applied
    ACCESS_DENIED_REPORTED = "access_denied_reported"  # runner/hook reports a denied path or call
    PROXY_MISBEHAVED = "proxy_misbehaved"  # the proxy sent the operator malformed RPC traffic (never when healthy)
    RECORDING_GAP = "recording_gap"  # a model exchange could not be recorded in the run (with the reason)
    HELD_REPLY_DISCARDED = "held_reply_discarded"  # a reply held during a freeze passed the proxy's memory limit
    BUDGET_REACHED = "budget_reached"  # the live run reached its budget: model requests wait for the operator
    BUDGET_CONTINUED = "budget_continued"  # the operator continued the run past its budget


EVENT_SOURCES_BY_KIND: Mapping[SecurityEventKind, frozenset[EventSource]] = MappingProxyType(
    {
        SecurityEventKind.SECRET_RULE_MATCH: frozenset({EventSource.PROXY}),
        SecurityEventKind.PROVIDER_DENIED: frozenset({EventSource.PROXY}),
        SecurityEventKind.EGRESS_DENIED: frozenset({EventSource.PROXY}),
        SecurityEventKind.CREDENTIAL_REJECTED: frozenset({EventSource.CONTROL_PLANE, EventSource.PROXY}),
        SecurityEventKind.APPROVAL_EXPIRED: frozenset({EventSource.CONTROL_PLANE}),
        SecurityEventKind.ACCESS_CUT_OFF: frozenset({EventSource.CONTROL_PLANE}),
        SecurityEventKind.SANDBOX_RESUMED: frozenset({EventSource.CONTROL_PLANE}),
        SecurityEventKind.FREEZE_TIMED_OUT: frozenset({EventSource.CONTROL_PLANE}),
        SecurityEventKind.STARTED_AFTER_SECURITY_STOP: frozenset({EventSource.CONTROL_PLANE}),
        SecurityEventKind.SANDBOX_STATE_CHANGED: frozenset({EventSource.LAUNCHER}),
        SecurityEventKind.LAUNCHER_FAILED: frozenset({EventSource.CONTROL_PLANE}),
        SecurityEventKind.CAGE_LAUNCH_FAILED: frozenset({EventSource.SANDBOX_REPORTED}),
        SecurityEventKind.ACCESS_DENIED_REPORTED: frozenset({EventSource.SANDBOX_REPORTED}),
        SecurityEventKind.PROXY_MISBEHAVED: frozenset({EventSource.CONTROL_PLANE}),
        SecurityEventKind.RECORDING_GAP: frozenset({EventSource.CONTROL_PLANE, EventSource.PROXY}),
        SecurityEventKind.HELD_REPLY_DISCARDED: frozenset({EventSource.PROXY}),
        SecurityEventKind.BUDGET_REACHED: frozenset({EventSource.CONTROL_PLANE}),
        SecurityEventKind.BUDGET_CONTINUED: frozenset({EventSource.CONTROL_PLANE}),
    }
)
"""Which observer may produce each kind. A sandbox report can never look like a control-plane decision."""


class Severity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class SecurityEvent(ContractModel):
    """One entry in the security-event feed. ``summary`` is redacted before it is built."""

    event_id: EventId
    sandbox: Slug
    session_id: SessionId | None = None
    source: EventSource
    kind: SecurityEventKind
    severity: Severity
    occurred_at: Timestamp  # when it was observed (the proxy's events: the proxy's time, at most the operator's now)
    summary: Annotated[str, StringConstraints(min_length=1, max_length=512)]
    rule_name: Name | None = None
    rule_action: SecretRuleAction | None = None

    @model_validator(mode="after")
    def _consistent(self) -> SecurityEvent:
        if self.source not in EVENT_SOURCES_BY_KIND[self.kind]:
            raise ValueError(f"{self.kind.value} events cannot come from {self.source.value}")
        is_rule = self.kind is SecurityEventKind.SECRET_RULE_MATCH
        if is_rule != (self.rule_name is not None) or is_rule != (self.rule_action is not None):
            raise ValueError("rule_name and rule_action are set exactly for secret_rule_match events")
        return self


# ---------------------------------------------------------------------------
# Stop
# ---------------------------------------------------------------------------


class StopReason(StrEnum):
    OPERATOR = "operator"
    SECRET_RULE = "secret_rule"
    POLICY = "policy"
    FREEZE_TIMEOUT = "freeze_timeout"  # the shut down of a frozen sandbox not resumed in time


class AccessCutoff(ContractModel):
    """Step 1 of a stop: everything the control plane does on its own, without the sandbox. A freeze suspends the
    sessions' tokens (``sessions_suspended``); a shut down revokes them (``sessions_revoked``)."""

    completed: bool
    completed_at: Timestamp | None
    sessions_suspended: NonNegativeInt
    sessions_revoked: NonNegativeInt
    streams_closed: NonNegativeInt
    approvals_canceled: NonNegativeInt

    @model_validator(mode="after")
    def _completed_has_time(self) -> AccessCutoff:
        if self.completed != (self.completed_at is not None):
            raise ValueError("completed_at is set exactly when completed")
        return self


_STOP_ACTIONS = frozenset({LauncherAction.FREEZE, LauncherAction.STOP})
_CONFIRMED_STATES: Mapping[LauncherAction, frozenset[SandboxState]] = MappingProxyType(
    {
        LauncherAction.FREEZE: frozenset({SandboxState.FROZEN}),
        LauncherAction.STOP: frozenset({SandboxState.STOPPED, SandboxState.ABSENT}),
    }
)


class ProcessStop(ContractModel):
    """Step 2 of a security stop: the launcher's freeze or stop and the state it then observed."""

    action: LauncherAction
    observed_state: SandboxState
    observed_at: Timestamp
    confirmed: bool  # true only if observed_state is the state the action should produce
    reason: LauncherReason | None = None  # the launcher's, when the action was refused or failed
    message: LauncherMessage | None = None

    @model_validator(mode="after")
    def _consistent(self) -> ProcessStop:
        if self.action not in _STOP_ACTIONS:
            raise ValueError("process stop action must be freeze or stop")
        if self.confirmed != (self.observed_state in _CONFIRMED_STATES[self.action]):
            raise ValueError("confirmed must reflect whether observed_state matches the action")
        return self


class StopResult(ContractModel):
    """Result of a whole-sandbox stop. Cutoff and process stop are reported separately, never merged."""

    sandbox: Slug
    reason: StopReason
    requested_at: Timestamp
    access_cutoff: AccessCutoff
    process_stop: ProcessStop | None  # None if the launcher could not be reached at all


# ---------------------------------------------------------------------------
# Attachments
# ---------------------------------------------------------------------------

ATTACHMENTS_MOUNT = "/attachments"
ATTACHMENT_MAX_BYTES = 50 * 1024 * 1024
ATTACHMENT_FILENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"


class AttachmentUploadResult(ContractModel):
    """An uploaded file stored for the sandbox; ``sandbox_path`` is what Histarium types into the terminal.

    ``filename`` is the name the control plane chose (sanitized and de-duplicated),
    not the browser's original name, and is safe to type into a shell unquoted.
    """

    sandbox: Slug
    filename: Annotated[str, StringConstraints(pattern=ATTACHMENT_FILENAME_PATTERN)]
    sandbox_path: str
    size_bytes: Annotated[int, Field(ge=0, le=ATTACHMENT_MAX_BYTES)]
    sha256: Sha256Hex
    uploaded_at: Timestamp

    @model_validator(mode="after")
    def _path_matches(self) -> AttachmentUploadResult:
        if self.sandbox_path != f"{ATTACHMENTS_MOUNT}/{self.filename}":
            raise ValueError(f"sandbox_path must be {ATTACHMENTS_MOUNT}/<filename>")
        return self


# ---------------------------------------------------------------------------
# Workspace paths and diffs (used by the recorded runs' views, ``runs.py``)
# ---------------------------------------------------------------------------

WORKSPACE_PATH_MAX_LENGTH = 4096
DIFF_LINE_MAX_CHARS = 4096
DIFF_MAX_HUNKS = 500
DIFF_MAX_LINES = 20_000


def validate_workspace_path(value: str) -> str:
    """A workspace-relative POSIX path: no leading '/', no '.', '..' or empty components, no NUL.

    Any other character is allowed because file names are chosen by the sandbox;
    rejecting them would let a file hide from the diff view. Render as text only.
    """
    if not value or len(value) > WORKSPACE_PATH_MAX_LENGTH:
        raise ValueError(f"path must be 1-{WORKSPACE_PATH_MAX_LENGTH} characters")
    if "\x00" in value:
        raise ValueError("path must not contain NUL")
    if value.startswith("/"):
        raise ValueError("path must be relative to the workspace")
    for part in value.split("/"):
        if part in {"", ".", ".."}:
            raise ValueError("path must not contain empty, '.' or '..' components")
        if len(part.encode("utf-8", errors="surrogateescape")) > 255:
            raise ValueError("path component exceeds 255 bytes")
    return value


WorkspacePath = Annotated[str, AfterValidator(validate_workspace_path)]
FileSize = Annotated[int, Field(ge=0, le=2**53 - 1)]


class FileChange(StrEnum):
    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"


class DiffLineOp(StrEnum):
    CONTEXT = "context"
    ADD = "add"
    REMOVE = "remove"


class DiffLine(ContractModel):
    op: DiffLineOp
    text: Annotated[str, StringConstraints(max_length=DIFF_LINE_MAX_CHARS)]  # without the newline


class DiffHunk(ContractModel):
    """One unified-diff hunk. Line counts must agree with the lines it carries."""

    old_start: NonNegativeInt
    old_lines: NonNegativeInt
    new_start: NonNegativeInt
    new_lines: NonNegativeInt
    lines: tuple[DiffLine, ...] = Field(min_length=1, max_length=DIFF_MAX_LINES)

    @model_validator(mode="after")
    def _counts_match(self) -> DiffHunk:
        old = sum(line.op is not DiffLineOp.ADD for line in self.lines)
        new = sum(line.op is not DiffLineOp.REMOVE for line in self.lines)
        if (old, new) != (self.old_lines, self.new_lines):
            raise ValueError("hunk line counts do not match its lines")
        return self


# ---------------------------------------------------------------------------
# Operator API envelopes and request bodies (browser <-> control plane)
# ---------------------------------------------------------------------------


class ProjectError(ContractModel):
    project: Annotated[str, StringConstraints(min_length=1, max_length=255)]  # a directory name, maybe not a slug
    error: Annotated[str, StringConstraints(max_length=2048)]


class ProjectList(ContractModel):
    sandboxes: tuple[SandboxSummary, ...] = Field(max_length=1000)
    errors: tuple[ProjectError, ...] = Field(default=(), max_length=1000)


EventSeq = Annotated[int, Field(ge=1, le=2**53 - 1)]


class SecurityEventEntry(ContractModel):
    seq: EventSeq  # the store's sequence number: the cursor for paging and for live-update resume
    event: SecurityEvent


class SecurityEventPage(ContractModel):
    """One page of the security-event feed, ordered by ``seq`` ascending."""

    events: tuple[SecurityEventEntry, ...] = Field(max_length=1000)
    has_more: bool  # more events exist beyond this page in the requested direction

    @model_validator(mode="after")
    def _ascending(self) -> SecurityEventPage:
        seqs = [entry.seq for entry in self.events]
        if seqs != sorted(set(seqs)):
            raise ValueError("events must be in strictly ascending seq order")
        return self


class AttachmentInfo(ContractModel):
    filename: Annotated[str, StringConstraints(pattern=ATTACHMENT_FILENAME_PATTERN)]
    sandbox_path: str
    size_bytes: FileSize
    uploaded_at: Timestamp

    @model_validator(mode="after")
    def _path_matches(self) -> AttachmentInfo:
        if self.sandbox_path != f"{ATTACHMENTS_MOUNT}/{self.filename}":
            raise ValueError(f"sandbox_path must be {ATTACHMENTS_MOUNT}/<filename>")
        return self


class AttachmentList(ContractModel):
    """Names and sizes only: attachment content is never read back through the API."""

    sandbox: Slug
    attachments: tuple[AttachmentInfo, ...] = Field(max_length=1000)
    truncated: bool


class ApprovalHoldSettings(ContractModel):
    """Whether outside-policy operations are held for approval (true) or denied outright (false)."""

    egress: bool
    oracle: bool


DeviceLabel = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._'()-]{0,63}$")]


class OperatorDevice(ContractModel):
    device_id: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{16,1366}$")]  # base64url credential id
    label: DeviceLabel
    created_at: Timestamp
    last_used_at: Timestamp | None


class OperatorStatus(ContractModel):
    """``GET /api/auth/status``: whether a device is enrolled and whether this browser is signed in."""

    enrolled: bool
    authenticated: bool
    session_expires_at: Timestamp | None = None
    # The most recently enrolled passkey (signed-in callers only), so the UI can point out a device the
    # operator did not add. Step-up is per action: there is no window to report.
    newest_device: OperatorDevice | None = None
    rp_id: Annotated[str, StringConstraints(min_length=1, max_length=253)]


class EnrollmentStart(ContractModel):
    """First-device (or recovery) enrollment with the one-time code printed on the server."""

    code: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    label: DeviceLabel


class DeviceStart(ContractModel):
    """Enroll another device from a signed-in browser (needs a step-up for this action)."""

    label: DeviceLabel


class OpenSessionRequest(ContractModel):
    harness: Harness
    cols: TerminalCols = 120
    rows: TerminalRows = 40
    resume: bool = False  # continue the most recent conversation kept in the sandbox's harness state


class ApprovalHoldUpdate(ContractModel):
    enabled: bool


# ---------------------------------------------------------------------------
# Notifications (Web Push)
# ---------------------------------------------------------------------------

PUSH_ENDPOINT_MAX_LENGTH = 2048
PushEndpoint = Annotated[str, StringConstraints(pattern=r"^https://[^\s]+$", max_length=PUSH_ENDPOINT_MAX_LENGTH)]
PushPublicKey = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{87}$")]  # base64url P-256 point, 65 bytes
PushAuthSecret = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{22}$")]  # base64url, 16 bytes


class PushKeys(ContractModel):
    p256dh: PushPublicKey
    auth: PushAuthSecret


class PushSubscription(ContractModel):
    """``PUT /api/notifications/subscription``: this browser's push subscription, as ``PushSubscription.toJSON()``
    gives it (``expirationTime`` left out). Bound to the signed-in passkey; removing the passkey removes it."""

    endpoint: PushEndpoint
    keys: PushKeys


class PushUnsubscribe(ContractModel):
    """``DELETE /api/notifications/subscription``: stop sending to this browser."""

    endpoint: PushEndpoint


class NotificationStatus(ContractModel):
    """``GET /api/notifications``: whether Web Push is configured (``[web_push]`` in the control-plane config) and
    the application server key a browser subscribes with (base64url, uncompressed P-256)."""

    web_push: bool
    public_key: PushPublicKey | None


class NotificationKind(StrEnum):
    APPROVAL_NEEDED = "approval_needed"  # a harness asks for permission, or an exit-point approval is pending
    TURN_FINISHED = "turn_finished"
    TURN_FAILED = "turn_failed"
    SECURITY_STOP = "security_stop"  # a sandbox's access was cut off (a freeze)
    BUDGET_REACHED = "budget_reached"  # a run reached its budget and waits for the operator
    TEST = "test"  # "Send a test notification" in Settings


class PushNotice(ContractModel):
    """The encrypted Web Push payload. The service worker shows only a fixed text for the kind (never a prompt,
    command, path or file content); the sandbox and session say what tapping it opens."""

    kind: NotificationKind
    sandbox: Slug | None = None
    session_id: SessionId | None = None
    at: Timestamp


# ---------------------------------------------------------------------------
# Provider sign-in (asked before "New session" starts a harness)
# ---------------------------------------------------------------------------


class ProviderState(StrEnum):
    OK = "ok"
    NEEDS_SIGN_IN = "needs_sign_in"  # no credential, or the provider refused it (or refused its renewal)
    UNREACHABLE = "unreachable"  # DNS, connect, TLS or a provider-side failure: a system problem, never security


class ProviderCredential(StrEnum):
    """Which kind of upstream credential the control plane holds for a provider (never its value)."""

    NONE = "none"
    API_KEY = "api_key"  # operator-installed (/etc/histarium/credentials/<provider>.env): no sign-in flow
    CLAUDE_SIGN_IN = "claude_sign_in"  # the control plane's own Claude sign-in (claude setup-token's OAuth flow)
    CHATGPT_LOGIN = "chatgpt_login"  # the control plane's own ChatGPT login (codex login --device-auth)
    GOOGLE_SIGN_IN = "google_sign_in"  # the control plane's own Google sign-in (agy's PKCE paste-code flow)


class SignInKind(StrEnum):
    DEVICE_CODE = "device_code"  # open the URL, enter the one-time code; the control plane polls (OpenAI)
    PASTE_CODE = "paste_code"  # open the URL, sign in, paste the code shown back into the dialog (Anthropic, Google)


ProviderReason = Annotated[str, StringConstraints(min_length=1, max_length=512)]


class ProviderStatus(ContractModel):
    """``GET /api/providers/{provider}/status``: can a new session of this provider's harness work now?"""

    provider: ModelProvider
    state: ProviderState
    credential: ProviderCredential
    sign_in: SignInKind | None  # the flow the dialog can run; None when no flow applies (an API key)
    reason: ProviderReason | None = None  # unreachable: what failed; needs_sign_in: why
    checked_at: Timestamp

    @model_validator(mode="after")
    def _consistent(self) -> ProviderStatus:
        if self.credential is ProviderCredential.API_KEY and self.sign_in is not None:
            raise ValueError("an API key is installed by the operator: there is no sign-in flow for it")
        if self.state is not ProviderState.OK and self.reason is None:
            raise ValueError("needs_sign_in and unreachable carry a reason")
        return self


class SignInStart(ContractModel):
    """The answer to starting a sign-in: what the dialog shows. The control plane keeps every secret."""

    flow_id: OpaqueId
    provider: ModelProvider
    kind: SignInKind
    url: Annotated[str, StringConstraints(pattern=r"^https?://\S{1,2040}$")]  # the provider's page (http only in tests)
    user_code: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9-]{4,32}$")] | None = None  # device code only
    expires_at: Timestamp

    @model_validator(mode="after")
    def _code_for_device_flow(self) -> SignInStart:
        if (self.kind is SignInKind.DEVICE_CODE) != (self.user_code is not None):
            raise ValueError("user_code is shown for the device-code flow only")
        return self


class SignInState(StrEnum):
    PENDING = "pending"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    EXPIRED = "expired"


class SignInProgress(ContractModel):
    flow_id: OpaqueId
    provider: ModelProvider
    state: SignInState
    error: ProviderReason | None = None  # why it failed (never a credential)


class SignInCode(ContractModel):
    """The code the provider's page shows after sign-in (Claude: ``<code>#<state>``; Google: the code, or the whole
    URL of the page it shows), pasted by the operator."""

    code: Annotated[str, StringConstraints(min_length=1, max_length=2048, strip_whitespace=True)]


class CredentialNotice(ContractModel):
    """A provider refused the control plane's credential during a session (or its renewal). Not a security event."""

    provider: ModelProvider
    credential: ProviderCredential
    reported_at: Timestamp


class SystemAlarmKind(StrEnum):
    """A fault of the control plane itself that the operator must see. System faults are never security events."""

    ACCESS_SNAPSHOT_UNPUBLISHED = "access_snapshot_unpublished"  # the proxy may still accept revoked tokens
    RECORDING_FAILED = "recording_failed"  # entries are missing from runs
    OUTCOME_NOT_RECORDED = "outcome_not_recorded"  # a freeze is not kept for retrying (one sandbox)
    SUSPENSION_NOT_RECORDED = "suspension_not_recorded"  # frozen, but its access could not be suspended in the store
    FREEZE_TIMEOUT_UNREADABLE = "freeze_timeout_unreadable"  # a frozen sandbox's stored deadline cannot be read
    REFREEZE_UNCONFIRMED = "refreeze_unconfirmed"  # thawed, the suspension not lifted, and not frozen again
    RUN_NOT_SEALED = "run_not_sealed"  # a shut-down sandbox's run could not be ended and sealed (one sandbox)
    COMMIT_LOG_UNAVAILABLE = "commit_log_unavailable"  # a sandbox's new commits cannot be read (not recorded yet)
    WORKSPACE_WATCH_INCOMPLETE = "workspace_watch_incomplete"  # inotify watches used up: the workspace is polled
    WORKSPACE_LISTING_INCOMPLETE = "workspace_listing_incomplete"  # parts of a workspace could not be listed


SystemAlarmText = Annotated[str, StringConstraints(min_length=1, max_length=512)]


class SystemAlarm(ContractModel):
    """An active system alarm: what is wrong, since when, and what it means for the operator."""

    kind: SystemAlarmKind
    sandbox: Slug | None = None  # the sandbox it concerns, when it concerns one
    since: Timestamp
    message: SystemAlarmText


# Live updates: one SSE stream. Each frame is ``event: <type>``, ``data: <the
# model's JSON>`` and ``id: <security seq>-<hook seq>``, the cursor a
# reconnecting browser sends back as ``Last-Event-ID``. Security and hook events
# after that cursor are replayed from the store; sandbox state and the pending
# approvals are sent as current state on every (re)connect and on change.


class LiveSecurityEvent(ContractModel):
    type: Literal["security_event"]
    seq: EventSeq
    event: SecurityEvent


class LiveHookEvent(ContractModel):
    """A sandbox-reported hook event and the session status the control plane derived from it."""

    type: Literal["hook_event"]
    seq: EventSeq
    event: RecordedHookEvent
    session: SessionView | None


class LiveSandbox(ContractModel):
    type: Literal["sandbox"]
    sandbox: SandboxSummary


class LiveApprovals(ContractModel):
    """The complete pending list, sent on connect and whenever it changes (replace, do not merge)."""

    type: Literal["approvals"]
    pending: tuple[ApprovalRequest, ...] = Field(max_length=1000)


class LiveCredentialNotices(ContractModel):
    """The complete list of credential notices, sent on connect and whenever it changes (replace, do not merge)."""

    type: Literal["credential_notices"]
    notices: tuple[CredentialNotice, ...] = Field(max_length=len(ModelProvider))


class LiveSystemAlarms(ContractModel):
    """The complete list of active system alarms, sent on connect and whenever it changes (replace, do not merge)."""

    type: Literal["system_alarms"]
    alarms: tuple[SystemAlarm, ...]  # no cap: at most one per kind and sandbox


LiveUpdate = Annotated[
    LiveSecurityEvent | LiveHookEvent | LiveSandbox | LiveApprovals | LiveCredentialNotices | LiveSystemAlarms,
    Field(discriminator="type"),
]
