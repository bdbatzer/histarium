"""Typed rows returned by the state store. Plain frozen dataclasses; the store does all SQL."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from shared_data.common import Harness, ModelProvider
from shared_data.definitions import ProjectDefinition
from shared_data.launcher import SandboxState
from shared_data.operator_api import (
    AccessState,
    HarnessStatus,
    OutcomeRequest,
    RunUsage,
    SessionProcessState,
    SessionView,
    Suspension,
)


@dataclass(frozen=True)
class SandboxRecord:
    name: str
    state: SandboxState  # last launcher observation
    state_observed_at: datetime
    access: AccessState
    access_changed_at: datetime | None
    access_reason: str | None
    definition: ProjectDefinition | None  # snapshot taken when the sandbox was started
    definition_sha256: str | None
    started_at: datetime | None
    run_id: str | None = None  # the live run (``runs``), recorded from Start to Shut down
    outcome_request: OutcomeRequest | None = None  # a freeze or shut down the launcher has not confirmed yet
    suspension: Suspension | None = None  # while access is suspended: why it was frozen, and its deadline
    usage: RunUsage | None = None  # the live run's tokens and tool calls, and its budget


@dataclass(frozen=True)
class SandboxPolicy:
    """What the sandbox-facing proxy may read about a sandbox (``access.db``): state, access, policy snapshot."""

    name: str
    state: SandboxState
    access: AccessState
    definition: ProjectDefinition | None
    definition_sha256: str | None


@dataclass(frozen=True)
class RunRecord:
    run_id: str
    sandbox: str
    started_at: datetime
    ended_at: datetime | None
    end_reason: str | None
    definition_sha256: str
    seal_digest: str | None


@dataclass(frozen=True)
class SessionRecord:
    session_id: str
    sandbox: str
    harness: Harness
    process_state: SessionProcessState
    harness_status: HarnessStatus
    status_reported_at: datetime | None
    started_at: datetime
    ended_at: datetime | None
    exit_code: int | None
    last_hook_seq: int | None
    last_prompt: str | None = None

    @property
    def live(self) -> bool:
        return self.ended_at is None

    def view(self) -> SessionView:
        return SessionView(
            session_id=self.session_id,
            sandbox=self.sandbox,
            harness=self.harness,
            process_state=self.process_state,
            harness_status=self.harness_status,
            status_reported_at=self.status_reported_at,
            started_at=self.started_at,
            ended_at=self.ended_at,
            exit_code=self.exit_code,
            last_prompt=self.last_prompt,
        )


class TokenStatus(StrEnum):
    VALID = "valid"
    UNKNOWN = "unknown"
    REVOKED = "revoked"  # also every token of an ended session (ending a session revokes its tokens)
    SUSPENDED = "suspended"  # the sandbox is frozen: refused until the operator resumes it (or a stop in flight)
    ACCESS_CUT_OFF = "access_cut_off"


@dataclass(frozen=True)
class TokenBinding:
    """What a session token is bound to. Decided by the supervisor at issue; never by the sandbox."""

    sandbox: str
    session_id: str
    harness: Harness
    provider: ModelProvider


@dataclass(frozen=True)
class TokenCheck:
    status: TokenStatus
    token_hash: str
    binding: TokenBinding | None  # set for every known token, valid or not (to attribute events)
    budget_reached: bool = False  # its sandbox's live run reached its budget: model requests wait

    @property
    def valid(self) -> bool:
        return self.status is TokenStatus.VALID


@dataclass(frozen=True)
class CutoffRecord:
    cutoff_id: int
    sandbox: str
    requested_at: datetime
    epoch: int
    sessions_suspended: int
    sessions_revoked: int
    approvals_canceled: int
    ack_at: datetime | None  # sandbox-facing process
    streams_closed: int | None
    operator_ack_at: datetime | None = None  # operator process
    operator_streams_closed: int | None = None

    def acked_by(self, side: str) -> bool:
        return (self.ack_at if side == "sandbox_facing" else self.operator_ack_at) is not None

    def closed_by(self, side: str) -> int:
        return (self.streams_closed if side == "sandbox_facing" else self.operator_streams_closed) or 0


@dataclass(frozen=True)
class AccessView:
    """What the access watcher decides by, read from one consistent state (``access.access_view``)."""

    live: frozenset[str]  # of the given token hashes: unrevoked, their sandbox's access enabled
    blocked: frozenset[str]  # sandboxes whose access is not enabled (suspended or cut off)
    suspended: frozenset[str]  # sandboxes whose access is suspended (frozen): their model streams are held
    paused: frozenset[str]  # of the holdable token hashes: unrevoked, their sandbox suspended


@dataclass(frozen=True)
class Revocation:
    """Result of revoking every token of a sandbox (graceful stop or cutoff)."""

    sessions_revoked: int
    approvals_canceled: int
    epoch: int
    cutoff_id: int | None = None  # the close-acknowledgement row (``cutoffs``)


class HookOutcome(StrEnum):
    RECORDED = "recorded"
    DUPLICATE = "duplicate"  # seq already seen (replayed backlog)
    UNKNOWN_SESSION = "unknown_session"  # not a session the control plane started in this sandbox


@dataclass(frozen=True)
class HookRecordResult:
    outcome: HookOutcome
    gap: int = 0  # events missing between the last recorded seq and this one
    status: HarnessStatus | None = None  # the session's status after this event


@dataclass(frozen=True)
class OperatorCredential:
    """An enrolled passkey (one per operator device)."""

    credential_id: str  # base64url of the WebAuthn credential id
    public_key: bytes  # COSE-encoded
    sign_count: int
    label: str
    created_at: datetime
    last_used_at: datetime | None = None


@dataclass(frozen=True)
class OperatorSessionRecord:
    """A signed-in browser. Only the SHA-256 of the cookie value is stored."""

    session_hash: str
    credential_id: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime  # absolute expiry


@dataclass(frozen=True)
class PushSubscriptionRecord:
    """A browser that gets Web Push notifications, bound to the passkey that subscribed it."""

    endpoint: str
    credential_id: str
    p256dh: str
    auth: str
    created_at: datetime


@dataclass(frozen=True)
class ChallengeRecord:
    purpose: str
    bound_to: str
