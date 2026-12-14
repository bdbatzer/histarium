"""The state store: the operator process's typed repository over ``state.db`` with ``access.db`` attached.

``Store`` is synchronous and owns one connection: ``state.db`` with ``access.db`` (the tables the
sandbox-facing proxy may read, ``access.py``) attached as ``access`` (``schema.py`` says which table lives
where and why). Both files are the operator's own (``/var/lib/histarium``, 0600). Writes are single
``BEGIN IMMEDIATE`` transactions, reads are autocommit statements, and ``busy_timeout`` makes a writer wait
briefly for another operator connection instead of failing. Both files use a rollback journal
(``TRUNCATE``), so a transaction that changes both is atomic.

**Snapshots for the proxy** (``publish_to``). The proxy never opens a file the operator writes: after every
transaction that changed ``access.*`` (and at start), the store writes a fresh, compact copy of the access
tables (``VACUUM access INTO``) next to ``publish_to`` and renames it into place (mode 0640; the shared
directory is setgid ``histarium-proxy``). The proxy opens the snapshot with ``immutable=1``, so it takes no lock
and cannot delay an operator write, and reopens when the file is replaced (``access.AccessReader``).
Publishes are serialized in the process (``_PUBLISH_LOCK``), so the last rename always carries every change
committed before it.

``AsyncStore`` runs a ``Store`` on one dedicated thread so the event loop never
blocks on SQLite: ``await store.run(lambda s: s.check_token(h))``.

Disk headroom: ``ensure_reserve`` (called by ``python -m src.operator_app`` at startup) keeps a
``reserve.bin`` ballast file of ``RESERVE_BYTES`` next to the database. When
a call fails with "database or disk is full", ``AsyncStore.run`` deletes the
ballast once and retries, so a security stop can still be recorded after a
sandbox managed to fill the disk. The logs stop writing well before that
(``observability/logfile.py``).

Security-relevant invariants kept here, in SQL, rather than by callers:

- tokens are stored only as SHA-256 hashes; ``issue_token`` refuses a suspended
  or cut-off sandbox or an ended session in the same transaction that inserts;
- a freeze suspends (``suspend_sandbox``): the tokens are kept and refused, the
  deadline of the definition's freeze timeout is stored with it (``Suspension``),
  and only ``lift_suspension`` (the operator's Resume, after the launcher
  confirmed the container running, with no freeze requested or arrived since)
  makes them valid again. Nothing the proxy can ask calls it;
- a suspended sandbox becomes cut off, with every token revoked for good, when
  it is shut down (``revoke_sandbox_tokens(confirmed=True)``) or its container is
  observed gone (``record_sandbox_state``); a cut-off sandbox starts again only
  with ``record_sandbox_started(lift_cut_off=...)`` (a Start the operator
  confirmed with a passkey);
- ending a session revokes its tokens in the same transaction, and
  ``check_token`` joins the token with its sandbox's access on every call, so
  revocation, session end and cutoff take effect on the next request;
- every revocation bumps ``revocation_epoch`` so open streams and tunnels in
  both containers are re-checked within one watch interval;
- approvals move out of ``pending`` exactly once (``decide_approval`` runs the
  check and the update in one transaction) and an approval is consumed at most
  once (``consume_approval``);
- ``security_events`` is append-only (SQL triggers);
- operator session cookies, enrollment codes and WebAuthn challenges are stored
  only as SHA-256 hashes; a code and a challenge are each consumed at most once
  (``enroll_with_code``, ``consume_challenge``), inside one transaction.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import sqlite3
import threading
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from shared_data.common import EventSource, Harness
from shared_data.definitions import ProjectDefinition, RunBudget
from shared_data.launcher import LauncherMessage, LauncherReason, SandboxState
from shared_data.operator_api import (
    HARNESS_STATUS_AFTER_HOOK,
    OUTCOME_STATES,
    AccessState,
    ApprovalDecision,
    ApprovalDecisionOutcome,
    ApprovalDecisionResult,
    ApprovalRequest,
    ApprovalState,
    ApprovalVerdict,
    FreezeCause,
    FreezeTrigger,
    HarnessStatus,
    OutcomeRequest,
    RequestedOutcome,
    RunUsage,
    SecurityEvent,
    SessionProcessState,
    ShutdownCause,
    StopResult,
    Suspension,
    check_approval_decision,
)
from shared_data.sessions import RecordedHookEvent

from ..clock import from_text, to_text
from . import access as access_queries
from .records import (
    AccessView,
    ChallengeRecord,
    CutoffRecord,
    HookOutcome,
    HookRecordResult,
    OperatorCredential,
    OperatorSessionRecord,
    PushSubscriptionRecord,
    Revocation,
    RunRecord,
    SandboxRecord,
    SessionRecord,
    TokenBinding,
    TokenCheck,
)
from .schema import ACCESS_SCHEMA, SCHEMA, SCHEMA_VERSION

logger = logging.getLogger(__name__)

DEFAULT_BUSY_TIMEOUT_MS = 5000
EPOCH_KEY = access_queries.EPOCH_KEY
GENERATION_KEY = access_queries.GENERATION_KEY
OPERATOR_USER_KEY = "operator_user_handle"
MAX_OPERATOR_SESSIONS = 32
MAX_OUTSTANDING_CHALLENGES = 64
HOOK_EVENTS_KEPT_PER_SANDBOX = 10_000  # older hook events of a sandbox are deleted
FINISHED_APPROVALS_KEPT_PER_SANDBOX = 500  # decided, expired or canceled approvals kept per sandbox
MAX_PENDING_APPROVALS_PER_SANDBOX = 64
PRUNE_EVERY = 256  # inserts between prunes
RESERVE_NAME = "reserve.bin"
RESERVE_BYTES = 32 * 1024 * 1024
SNAPSHOT_MODE = 0o640  # readable by the proxy's group (the shared directory's setgid group), written by nobody else
_PUBLISH_LOCK = threading.Lock()
_PENDING_LOCK = threading.Lock()  # guards _PENDING_PUBLISH only, never held during a publish (read on the loop)
_PENDING_PUBLISH: dict[str, datetime] = {}  # snapshot path -> since when its publish fails (every Store in the process)
RESET_STEPS = (
    "stored state is never migrated: stop the control plane, delete state.db* and access.db* in /var/lib/histarium, "
    "the runs in /var/lib/histarium-runs and access.db* in /var/lib/histarium-shared, start it again and re-enroll "
    "your passkeys "
    '(docs/admin-guide.md, "Resetting the state")'
)


CutoffSide = Literal["sandbox_facing", "operator"]
_ACK_COLUMNS: dict[str, tuple[str, str]] = {
    "sandbox_facing": ("ack_at", "streams_closed"),
    "operator": ("operator_ack_at", "operator_streams_closed"),
}


class StoreError(RuntimeError):
    """The store refused an operation (a conflict with current state)."""


class OutcomeUnconfirmedError(StoreError):
    """Access cannot be resumed while a freeze or shut down is requested and not confirmed by the launcher."""

    def __init__(self, request: OutcomeRequest) -> None:
        super().__init__(f"a requested {request.outcome.value} state is not confirmed by the launcher")
        self.request = request


class AccessCutOffError(StoreError):
    """The sandbox's access is cut off (a freeze ended in a shut down): only a confirmed Start lifts it."""


class AccessSuspendedError(StoreError):
    """The sandbox is frozen with its access suspended: only Resume or a confirmed Shut down may follow."""


class ResumeRefusedError(StoreError):
    """The suspension cannot be lifted. ``frozen_again``: a newer freeze arrived since the resume began (it stands);
    otherwise the sandbox is not suspended any more or not confirmed running. ``why`` is Histarium's own text."""

    def __init__(self, why: str, *, frozen_again: bool = False) -> None:
        super().__init__(why)
        self.why = why
        self.frozen_again = frozen_again


@dataclass(frozen=True)
class FreezeTimeouts:
    """``freeze_timeouts_due``: the suspended sandboxes past their deadline, and those whose stored suspension
    cannot be read (each one on its own: one bad row never holds up the others)."""

    due: list[str]
    unreadable: list[str]


GONE_STATES = frozenset({SandboxState.STOPPED, SandboxState.ABSENT})  # no process of the sandbox exists


def _live_usage(raw: str | None, run_id: str | None) -> RunUsage | None:
    """The stored usage when it is the live run's."""
    if raw is None or run_id is None:
        return None
    usage = RunUsage.model_validate_json(raw)
    return usage if usage.run_id == run_id else None


def _opt_time(value: str | None) -> datetime | None:
    return from_text(value) if value is not None else None


def _create_file(path: Path, mode: int) -> None:
    """Create *path* with exactly *mode* if it is missing (SQLite would apply the umask)."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists():
        return
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


class Store:
    def __init__(
        self,
        path: Path,
        access_path: Path | None = None,
        *,
        publish_to: Path | None = None,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> None:
        self.path = path
        self.access_path = access_path or path.with_name("access.db")
        self.publish_to = publish_to
        _create_file(path, 0o600)
        _create_file(self.access_path, 0o600)
        self._conn = sqlite3.connect(path, timeout=busy_timeout_ms / 1000, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        self._conn.execute("ATTACH DATABASE ? AS access", (str(self.access_path),))
        for schema in ("main", "access"):
            self._conn.execute(f"PRAGMA {schema}.journal_mode = TRUNCATE")
            self._conn.execute(f"PRAGMA {schema}.synchronous = FULL")
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._initialize()
        if publish_to is not None:
            for orphan in publish_to.parent.glob(f".{publish_to.name}.*.tmp"):  # left by a publish that died
                orphan.unlink(missing_ok=True)
        self.publish()

    def close(self) -> None:
        self._conn.close()

    # -- plumbing -----------------------------------------------------------

    @contextmanager
    def _write(self, *, publish: bool = False) -> Iterator[sqlite3.Cursor]:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            yield cur
        except BaseException:
            cur.execute("ROLLBACK")
            raise
        else:
            cur.execute("COMMIT")
        finally:
            cur.close()
        if publish:
            self.publish_committed()

    def publish_committed(self) -> bool:
        """Publish after a committed write. A failure never undoes or repeats the write (review N3): the publish
        alone is tried again (once at once, after freeing the disk reserve if the disk is full), then on every
        later call (``retry_publish``, from ``AsyncStore.run``). True if published."""
        for attempt in range(2):
            try:
                self.publish()
            except (OSError, sqlite3.Error) as exc:
                if attempt == 0:
                    if isinstance(exc, sqlite3.OperationalError) and _disk_full(exc):
                        release_reserve(self.path.parent)
                    continue
                self._set_pending(True)
                logger.error("the access snapshot could not be published (%s); trying again on the next call", exc)
                return False
            self._set_pending(False)
            return True
        return False  # not reached

    @property
    def publish_pending(self) -> bool:
        """A publish failed and has not succeeded since, through this Store or another on the same snapshot (the
        supervisor's stop lane is a second Store): either one's next call retries it (review L3)."""
        return self.publish_pending_since is not None

    @property
    def publish_pending_since(self) -> datetime | None:
        """When the pending publish first failed: the proxy may accept tokens revoked since (a system alarm)."""
        if self.publish_to is None:
            return None
        with _PENDING_LOCK:
            return _PENDING_PUBLISH.get(str(self.publish_to))

    def _set_pending(self, pending: bool) -> None:
        if self.publish_to is None:
            return
        with _PENDING_LOCK:
            if pending:
                _PENDING_PUBLISH.setdefault(str(self.publish_to), datetime.now(UTC))
            else:
                _PENDING_PUBLISH.pop(str(self.publish_to), None)

    def retry_publish(self) -> None:
        if self.publish_pending:
            self.publish_committed()

    def publish(self) -> None:
        """Write the proxy's snapshot of the access tables (no-op without ``publish_to``), with the next generation."""
        target = self.publish_to
        if target is None:
            return
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        with _PUBLISH_LOCK:
            tmp = target.with_name(f".{target.name}.{secrets.token_hex(8)}.tmp")
            try:
                self._conn.execute("INSERT OR IGNORE INTO access.meta (key, value) VALUES (?, '0')",
                                   (GENERATION_KEY,))  # fmt: skip
                self._conn.execute("UPDATE access.meta SET value = CAST(value AS INTEGER) + 1 WHERE key = ?",
                                   (GENERATION_KEY,))  # fmt: skip
                self._conn.execute("VACUUM access INTO ?", (str(tmp),))
                os.chmod(tmp, SNAPSHOT_MODE)
                fd = os.open(tmp, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.replace(tmp, target)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
            dir_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)

    def _one(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._conn.execute(sql, tuple(params)).fetchone()
        return row

    def _all(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        return list(self._conn.execute(sql, tuple(params)).fetchall())

    def _initialize(self) -> None:
        with self._write() as cur:
            found: dict[str, str | None] = {}
            for schema in ("main", "access"):
                tables = {r["name"] for r in cur.execute(
                    f"SELECT name FROM {schema}.sqlite_master WHERE type = 'table'").fetchall()}  # fmt: skip
                if not tables - {"sqlite_sequence"}:
                    found[schema] = None
                    continue
                row = None
                if "meta" in tables:
                    row = cur.execute(f"SELECT value FROM {schema}.meta WHERE key = 'schema_version'").fetchone()
                found[schema] = row["value"] if row is not None else "none"
            if found["main"] is None and found["access"] is None:
                for statement in _split_statements(SCHEMA) + _split_statements(ACCESS_SCHEMA):
                    cur.execute(statement)
                for schema in ("main", "access"):
                    cur.execute(f"INSERT INTO {schema}.meta (key, value) VALUES ('schema_version', ?)",
                                (str(SCHEMA_VERSION),))  # fmt: skip
                cur.execute("INSERT INTO access.meta (key, value) VALUES (?, '0')", (EPOCH_KEY,))
                return
            for schema, name in (("main", self.path), ("access", self.access_path)):
                if found[schema] != str(SCHEMA_VERSION):
                    raise StoreError(
                        f"state store {name} has schema version {found[schema] or 'none (empty)'}, this control "
                        f"plane needs {SCHEMA_VERSION}; {RESET_STEPS}"
                    )

    @staticmethod
    def _bump_epoch(cur: sqlite3.Cursor) -> int:
        cur.execute("UPDATE access.meta SET value = CAST(value AS INTEGER) + 1 WHERE key = ?", (EPOCH_KEY,))
        row = cur.execute("SELECT value FROM access.meta WHERE key = ?", (EPOCH_KEY,)).fetchone()
        return int(row["value"])

    def revocation_epoch(self) -> int:
        return access_queries.revocation_epoch(self._conn, "access.")

    # -- sandboxes ----------------------------------------------------------

    _SANDBOX_SELECT = (
        "SELECT s.name, a.state, s.state_observed_at, a.access, s.access_changed_at, s.access_reason, "
        "a.definition_json, a.definition_sha256, s.started_at, s.run_id, s.outcome_request_json, s.suspension_json, "
        "s.usage_json "
        "FROM sandboxes s JOIN access.sandboxes a ON a.name = s.name"
    )

    @staticmethod
    def _sandbox(row: sqlite3.Row) -> SandboxRecord:
        definition = row["definition_json"]
        return SandboxRecord(
            name=row["name"],
            state=SandboxState(row["state"]),
            state_observed_at=from_text(row["state_observed_at"]),
            access=AccessState(row["access"]),
            access_changed_at=_opt_time(row["access_changed_at"]),
            access_reason=row["access_reason"],
            definition=ProjectDefinition.model_validate_json(definition) if definition else None,
            definition_sha256=row["definition_sha256"],
            started_at=_opt_time(row["started_at"]),
            run_id=row["run_id"],
            outcome_request=OutcomeRequest.model_validate_json(row["outcome_request_json"])
            if row["outcome_request_json"]
            else None,
            suspension=Suspension.model_validate_json(row["suspension_json"]) if row["suspension_json"] else None,
            usage=_live_usage(row["usage_json"], row["run_id"]),
        )

    @staticmethod
    def _ensure_sandbox(cur: sqlite3.Cursor, name: str, at: datetime) -> None:
        cur.execute("INSERT OR IGNORE INTO sandboxes (name, state_observed_at) VALUES (?, ?)", (name, to_text(at)))
        cur.execute("INSERT OR IGNORE INTO access.sandboxes (name, state) VALUES (?, ?)",
                    (name, SandboxState.UNKNOWN.value))  # fmt: skip

    @staticmethod
    def _access(cur: sqlite3.Cursor, name: str) -> str | None:
        row = cur.execute("SELECT access FROM access.sandboxes WHERE name = ?", (name,)).fetchone()
        return row["access"] if row is not None else None

    @staticmethod
    def _require_enabled(access: str | None, name: str) -> None:
        if access == AccessState.SUSPENDED.value:
            raise AccessSuspendedError(f"sandbox {name!r} is frozen")
        if access != AccessState.ENABLED.value:
            raise AccessCutOffError(f"access for sandbox {name!r} is cut off")

    def get_sandbox(self, name: str) -> SandboxRecord | None:
        row = self._one(self._SANDBOX_SELECT + " WHERE s.name = ?", (name,))
        return self._sandbox(row) if row is not None else None

    def list_sandboxes(self) -> list[SandboxRecord]:
        return [self._sandbox(row) for row in self._all(self._SANDBOX_SELECT + " ORDER BY s.name")]

    def record_sandbox_state(self, name: str, state: SandboxState, observed_at: datetime) -> None:
        """Record a launcher observation. A suspended sandbox observed stopped or absent is cut off in the same
        transaction: the processes whose tokens were kept are gone, so nothing is left to resume."""
        with self._write(publish=True) as cur:
            self._ensure_sandbox(cur, name, observed_at)
            cur.execute("UPDATE sandboxes SET state_observed_at = ? WHERE name = ?", (to_text(observed_at), name))
            cur.execute("UPDATE access.sandboxes SET state = ? WHERE name = ?", (state.value, name))
            if state in GONE_STATES and self._access(cur, name) == AccessState.SUSPENDED.value:
                self._cut_off(cur, name, f"the frozen sandbox was observed {state.value}", observed_at)
                self._bump_epoch(cur)

    def record_sandbox_started(
        self,
        name: str,
        definition: ProjectDefinition,
        *,
        definition_sha256: str,
        state: SandboxState,
        at: datetime,
        run_id: str | None = None,
        lift_cut_off: int | None = None,
    ) -> None:
        """Store the definition snapshot the sandbox runs under. Refuses a suspended sandbox, and a cut-off one
        unless *lift_cut_off* is the sandbox's newest cutoff id as the caller read it before starting (a Start the
        operator confirmed with a passkey): then access is enabled again in the same transaction. A cutoff that
        arrived meanwhile refuses it.

        With *run_id*, a new run starts (``runs`` row, ``sandboxes.run_id``); the caller has ended any earlier one.
        """
        with self._write(publish=True) as cur:
            self._ensure_sandbox(cur, name, at)
            access = self._access(cur, name)
            if access == AccessState.SUSPENDED.value:
                raise AccessSuspendedError(f"sandbox {name!r} is frozen")
            if access == AccessState.CUT_OFF.value:
                if lift_cut_off is None or self._latest_cutoff_id(cur, name) != lift_cut_off:
                    raise AccessCutOffError(f"access for sandbox {name!r} is cut off")
                cur.execute("UPDATE access.sandboxes SET access = ? WHERE name = ?", (AccessState.ENABLED.value, name))
                cur.execute("UPDATE sandboxes SET access_changed_at = ?, access_reason = ? WHERE name = ?",
                            (to_text(at), "started after a security stop (confirmed)", name))  # fmt: skip
            cur.execute("UPDATE sandboxes SET state_observed_at = ?, started_at = ? WHERE name = ?",
                        (to_text(at), to_text(at), name))  # fmt: skip
            cur.execute(
                "UPDATE access.sandboxes SET state = ?, definition_json = ?, definition_sha256 = ? WHERE name = ?",
                (state.value, definition.model_dump_json(), definition_sha256, name),
            )
            if run_id is not None:
                cur.execute(
                    "INSERT INTO runs (run_id, sandbox, started_at, definition_sha256) VALUES (?, ?, ?, ?)",
                    (run_id, name, to_text(at), definition_sha256),
                )
                cur.execute("UPDATE sandboxes SET run_id = ? WHERE name = ?", (run_id, name))
                budget = definition.budget
                usage = RunUsage(run_id=run_id, tokens=0, tool_calls=0,
                                 tokens_allowed=budget.tokens if budget else None,
                                 tool_calls_allowed=budget.tool_calls if budget else None)  # fmt: skip
                cur.execute("UPDATE sandboxes SET usage_json = ? WHERE name = ?", (usage.model_dump_json(), name))
                cur.execute("UPDATE access.sandboxes SET budget_reached = 0 WHERE name = ?", (name,))

    # -- run usage and budgets -------------------------------------------------------------------

    def add_usage(self, name: str, run_id: str, *, tokens: int, tool_calls: int, at: datetime
                  ) -> tuple[RunUsage, bool] | None:  # fmt: skip
        """Count an exchange of *run_id* against the live run; None when that run is no longer the live one. True
        when this reached the budget: then the proxy holds the sandbox's model requests (published at once)."""
        with self._write() as cur:
            row = cur.execute("SELECT run_id, usage_json FROM sandboxes WHERE name = ?", (name,)).fetchone()
            usage = _live_usage(row["usage_json"], row["run_id"]) if row is not None else None
            if usage is None or usage.run_id != run_id:
                return None
            usage = usage.model_copy(update={"tokens": usage.tokens + tokens,
                                             "tool_calls": usage.tool_calls + tool_calls})  # fmt: skip
            reached = usage.reached_at is None and usage.over()
            if reached:
                usage = usage.model_copy(update={"reached_at": at})
                cur.execute("UPDATE access.sandboxes SET budget_reached = 1 WHERE name = ?", (name,))
            cur.execute("UPDATE sandboxes SET usage_json = ? WHERE name = ?", (usage.model_dump_json(), name))
        if reached:  # only then: counting alone changes nothing the proxy reads
            self.publish_committed()
        return usage, reached

    def continue_budget(self, name: str, budget: RunBudget) -> RunUsage:
        """Allow the live run one more *budget* from what it has used, and let its model requests through again.
        Raises ``StoreError`` when it is not waiting on its budget."""
        with self._write(publish=True) as cur:
            row = cur.execute("SELECT run_id, usage_json FROM sandboxes WHERE name = ?", (name,)).fetchone()
            usage = _live_usage(row["usage_json"], row["run_id"]) if row is not None else None
            if usage is None or usage.reached_at is None:
                raise StoreError(f"sandbox {name!r} is not waiting on its budget")
            usage = usage.model_copy(update={
                "tokens_allowed": usage.tokens + budget.tokens if budget.tokens is not None else None,
                "tool_calls_allowed": usage.tool_calls + budget.tool_calls if budget.tool_calls is not None else None,
                "reached_at": None,
                "continued": usage.continued + 1,
            })  # fmt: skip
            cur.execute("UPDATE sandboxes SET usage_json = ? WHERE name = ?", (usage.model_dump_json(), name))
            cur.execute("UPDATE access.sandboxes SET budget_reached = 0 WHERE name = ?", (name,))
            return usage

    # -- requested outcomes (a freeze or shut down kept until the launcher confirms it) --------------

    @staticmethod
    def _outcome_request(cur: sqlite3.Cursor, name: str) -> OutcomeRequest | None:
        row = cur.execute("SELECT outcome_request_json FROM sandboxes WHERE name = ?", (name,)).fetchone()
        return OutcomeRequest.model_validate_json(row[0]) if row is not None and row[0] else None

    @staticmethod
    def _set_outcome_request(cur: sqlite3.Cursor, name: str, request: OutcomeRequest | None) -> None:
        cur.execute("UPDATE sandboxes SET outcome_request_json = ? WHERE name = ?",
                    (request.model_dump_json() if request is not None else None, name))  # fmt: skip

    def request_outcome(
        self, name: str, outcome: RequestedOutcome, *, at: datetime, shutdown: ShutdownCause | None = None
    ) -> OutcomeRequest:
        """Keep *outcome* as requested until the launcher confirms it; a shut down says why (*shutdown*). A shut
        down is never lowered to a freeze, and one already requested keeps its cause. Returns the request kept."""
        with self._write() as cur:
            self._ensure_sandbox(cur, name, at)
            current = self._outcome_request(cur, name)
            if current is not None and (current.outcome is outcome or current.outcome is RequestedOutcome.STOPPED):
                return current
            request = OutcomeRequest(outcome=outcome, requested_at=at, shutdown=shutdown)
            self._set_outcome_request(cur, name, request)
            return request

    def outcome_attempted(
        self,
        name: str,
        *,
        sent_at: datetime,
        at: datetime,
        observed: SandboxState | None,
        reason: LauncherReason | None = None,
        message: LauncherMessage | None = None,
    ) -> tuple[OutcomeRequest | None, OutcomeRequest | None]:
        """Record what an attempt found (*observed* None: the launcher was not reached). Settles the request when
        the observed state satisfies it. Returns ``(before, after)``; *after* is None once settled. An answer to
        a launcher call *sent_at* before the request was made says nothing about it: ignored, ``(before,
        before)``."""
        with self._write() as cur:
            before = self._outcome_request(cur, name)
            if before is None:
                return None, None
            if sent_at < before.requested_at:
                return before, before
            if observed is not None and observed in OUTCOME_STATES[before.outcome]:
                self._set_outcome_request(cur, name, None)
                return before, None
            after = OutcomeRequest(outcome=before.outcome, requested_at=before.requested_at,
                                   shutdown=before.shutdown, attempted_at=at,
                                   launcher_reached=observed is not None, observed_state=observed,
                                   reason=reason, message=message)  # fmt: skip
            self._set_outcome_request(cur, name, after)
            return before, after

    def pending_outcomes(self) -> list[tuple[str, OutcomeRequest]]:
        rows = self._all("SELECT name, outcome_request_json FROM sandboxes WHERE outcome_request_json IS NOT NULL "
                         "ORDER BY name")  # fmt: skip
        return [(row["name"], OutcomeRequest.model_validate_json(row["outcome_request_json"])) for row in rows]

    def blocked_sandboxes(self) -> set[str]:
        return access_queries.blocked_sandboxes(self._conn, "access.")

    def access_view(self, token_hashes: Iterable[str], holdable: Iterable[str]) -> AccessView:
        """The access watcher's view in one read transaction (a write committing meanwhile is seen whole or not)."""
        self._conn.execute("BEGIN")
        try:
            return access_queries.access_view(self._conn, token_hashes, holdable, "access.")
        finally:
            self._conn.execute("COMMIT")

    def lift_suspension(self, name: str, *, expected_cutoff: int, at: datetime) -> None:
        """The operator's Resume, last step: make the frozen sandbox's tokens valid again. Called only after the
        launcher confirmed the container running again (thaw), and only by the operator API's resume (a passkey
        step-up); the proxy has no way to reach it.

        In one transaction it checks that access is still suspended, that no freeze or shut down is requested and
        unconfirmed (``OutcomeUnconfirmedError``), that the sandbox's newest cutoff is still *expected_cutoff* (no
        freeze arrived since the resume began), and that the recorded state is running; otherwise
        ``ResumeRefusedError`` and nothing changes.
        """
        with self._write(publish=True) as cur:
            row = cur.execute("SELECT access, state FROM access.sandboxes WHERE name = ?", (name,)).fetchone()
            if row is None or row["access"] != AccessState.SUSPENDED.value:
                raise ResumeRefusedError(f"{name} is not frozen any more")
            pending = self._outcome_request(cur, name)
            if pending is not None:
                raise OutcomeUnconfirmedError(pending)
            if self._latest_cutoff_id(cur, name) != expected_cutoff:
                raise ResumeRefusedError(f"{name} was frozen again while it was being resumed", frozen_again=True)
            if row["state"] != SandboxState.RUNNING.value:
                raise ResumeRefusedError(f"the launcher has not confirmed {name} running")
            cur.execute("UPDATE access.sandboxes SET access = ? WHERE name = ?", (AccessState.ENABLED.value, name))
            cur.execute("UPDATE sandboxes SET access_changed_at = ?, access_reason = ?, suspension_json = NULL "
                        "WHERE name = ?", (to_text(at), "resumed by the operator", name))  # fmt: skip

    def freeze_timeouts_due(self, now: datetime) -> FreezeTimeouts:
        """Suspended sandboxes whose freeze timeout has passed (their stored ``Suspension.shutdown_at``), and those
        whose suspension is missing or unreadable (reported, never skipped silently)."""
        rows = self._all(
            "SELECT s.name, s.suspension_json FROM sandboxes s JOIN access.sandboxes a ON a.name = s.name "
            "WHERE a.access = ? ORDER BY s.name", (AccessState.SUSPENDED.value,)
        )  # fmt: skip
        due, unreadable = [], []
        for row in rows:
            try:
                suspension = Suspension.model_validate_json(row["suspension_json"] or "")
            except ValueError:
                logger.error("the stored suspension of %s is missing or unreadable", row["name"])
                unreadable.append(row["name"])
                continue
            if suspension.shutdown_at <= now:
                due.append(row["name"])
        return FreezeTimeouts(due, unreadable)

    # -- runs ---------------------------------------------------------------

    @staticmethod
    def _run(row: sqlite3.Row) -> RunRecord:
        return RunRecord(
            run_id=row["run_id"],
            sandbox=row["sandbox"],
            started_at=from_text(row["started_at"]),
            ended_at=_opt_time(row["ended_at"]),
            end_reason=row["end_reason"],
            definition_sha256=row["definition_sha256"],
            seal_digest=row["seal_digest"],
        )

    def get_run(self, sandbox: str, run_id: str) -> RunRecord | None:
        row = self._one("SELECT * FROM runs WHERE sandbox = ? AND run_id = ?", (sandbox, run_id))
        return self._run(row) if row is not None else None

    def list_runs(self, sandbox: str) -> list[RunRecord]:
        """The live run first, then ended runs, newest first."""
        rows = self._all("SELECT * FROM runs WHERE sandbox = ? ORDER BY ended_at IS NOT NULL, started_at DESC",
                         (sandbox,))  # fmt: skip
        return [self._run(row) for row in rows]

    def end_run(self, sandbox: str, *, reason: str, at: datetime) -> RunRecord | None:
        """End the sandbox's live run, if it has one: returns it (now ended), else None."""
        with self._write() as cur:
            row = cur.execute("SELECT run_id FROM sandboxes WHERE name = ?", (sandbox,)).fetchone()
            run_id = row["run_id"] if row is not None else None
            if run_id is None:
                return None
            cur.execute("UPDATE sandboxes SET run_id = NULL WHERE name = ?", (sandbox,))
            cur.execute("UPDATE runs SET ended_at = ?, end_reason = ? WHERE run_id = ? AND ended_at IS NULL",
                        (to_text(at), reason, run_id))  # fmt: skip
            ended = cur.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            return self._run(ended) if ended is not None else None

    def record_run_seal(self, run_id: str, digest: str) -> None:
        with self._write() as cur:
            cur.execute("UPDATE runs SET seal_digest = ? WHERE run_id = ? AND ended_at IS NOT NULL", (digest, run_id))

    def delete_run(self, sandbox: str, run_id: str) -> bool:
        """Remove an ended run's index entry (the caller removes its directory). The live run is never deleted."""
        with self._write() as cur:
            cur.execute("DELETE FROM runs WHERE sandbox = ? AND run_id = ? AND ended_at IS NOT NULL", (sandbox, run_id))
            return cur.rowcount == 1

    # -- sessions -----------------------------------------------------------

    @staticmethod
    def _session(row: sqlite3.Row) -> SessionRecord:
        return SessionRecord(
            session_id=row["session_id"],
            sandbox=row["sandbox"],
            harness=Harness(row["harness"]),
            process_state=SessionProcessState(row["process_state"]),
            harness_status=HarnessStatus(row["harness_status"]),
            status_reported_at=_opt_time(row["status_reported_at"]),
            started_at=from_text(row["started_at"]),
            ended_at=_opt_time(row["ended_at"]),
            exit_code=row["exit_code"],
            last_hook_seq=row["last_hook_seq"],
            last_prompt=row["last_prompt"],
        )

    def create_session(
        self, session_id: str, sandbox: str, harness: Harness, *, has_hooks: bool, at: datetime
    ) -> SessionRecord:
        status = HarnessStatus.UNKNOWN if has_hooks else HarnessStatus.UNAVAILABLE
        with self._write() as cur:
            access = self._access(cur, sandbox)
            if access is None:
                raise StoreError(f"unknown sandbox {sandbox!r}")
            self._require_enabled(access, sandbox)
            cur.execute(
                "INSERT INTO sessions (session_id, sandbox, harness, process_state, harness_status, started_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, sandbox, harness.value, SessionProcessState.STARTING.value, status.value, to_text(at)),
            )
        record = self.get_session(session_id)
        assert record is not None
        return record

    def get_session(self, session_id: str) -> SessionRecord | None:
        row = self._one("SELECT * FROM sessions WHERE session_id = ?", (session_id,))
        return self._session(row) if row is not None else None

    def list_sessions(self, sandbox: str | None = None, *, live_only: bool = False) -> list[SessionRecord]:
        sql = "SELECT * FROM sessions"
        clauses, params = [], []
        if sandbox is not None:
            clauses.append("sandbox = ?")
            params.append(sandbox)
        if live_only:
            clauses.append("ended_at IS NULL")
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        return [self._session(row) for row in self._all(sql + " ORDER BY started_at", params)]

    def set_session_process_state(self, session_id: str, state: SessionProcessState) -> None:
        with self._write() as cur:
            cur.execute(
                "UPDATE sessions SET process_state = ? WHERE session_id = ? AND ended_at IS NULL",
                (state.value, session_id),
            )

    def end_session(
        self, session_id: str, *, at: datetime, reason: str, exit_code: int | None = None
    ) -> int:
        """Mark a session ended and revoke its tokens. Returns the number of tokens revoked."""
        with self._write(publish=True) as cur:
            cur.execute(
                "UPDATE sessions SET process_state = ?, ended_at = COALESCE(ended_at, ?), "
                "exit_code = COALESCE(exit_code, ?) WHERE session_id = ?",
                (SessionProcessState.EXITED.value, to_text(at), exit_code, session_id),
            )
            cur.execute(
                "UPDATE access.session_tokens SET revoked_at = ?, revoke_reason = ? "
                "WHERE session_id = ? AND revoked_at IS NULL",
                (to_text(at), reason, session_id),
            )
            revoked = cur.rowcount
            self._cancel_approvals(cur, "session_id = ?", (session_id,), at)
            self._bump_epoch(cur)
            return revoked

    def mark_live_sessions(self, sandbox: str, state: SessionProcessState) -> None:
        with self._write() as cur:
            cur.execute(
                "UPDATE sessions SET process_state = ? WHERE sandbox = ? AND ended_at IS NULL",
                (state.value, sandbox),
            )

    # -- session tokens -----------------------------------------------------

    def issue_token(self, token_hash: str, binding: TokenBinding, *, at: datetime) -> None:
        with self._write(publish=True) as cur:
            row = cur.execute(
                "SELECT s.ended_at, s.sandbox, s.harness FROM sessions s WHERE s.session_id = ?",
                (binding.session_id,),
            ).fetchone()
            if row is None or row["sandbox"] != binding.sandbox or row["harness"] != binding.harness.value:
                raise StoreError("token binding does not match a session of this sandbox")
            self._require_enabled(self._access(cur, binding.sandbox), binding.sandbox)
            if row["ended_at"] is not None:
                raise StoreError("session has ended")
            cur.execute(
                "INSERT INTO access.session_tokens (token_hash, sandbox, session_id, harness, provider, issued_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    token_hash,
                    binding.sandbox,
                    binding.session_id,
                    binding.harness.value,
                    binding.provider.value,
                    to_text(at),
                ),
            )

    def check_token(self, token_hash: str) -> TokenCheck:
        return access_queries.check_token(self._conn, token_hash, "access.")

    def live_token_hashes(self, token_hashes: Iterable[str]) -> set[str]:
        return access_queries.live_token_hashes(self._conn, token_hashes, "access.")

    def _revoke_sandbox(self, cur: sqlite3.Cursor, sandbox: str, reason: str, at: datetime) -> tuple[int, int]:
        row = cur.execute(
            "SELECT COUNT(DISTINCT session_id) AS n FROM access.session_tokens "
            "WHERE sandbox = ? AND revoked_at IS NULL",
            (sandbox,),
        ).fetchone()
        sessions = int(row["n"])
        cur.execute(
            "UPDATE access.session_tokens SET revoked_at = ?, revoke_reason = ? "
            "WHERE sandbox = ? AND revoked_at IS NULL",
            (to_text(at), reason, sandbox),
        )
        canceled = self._cancel_approvals(cur, "sandbox = ?", (sandbox,), at)
        return sessions, canceled

    def revoke_sandbox_tokens(self, sandbox: str, *, reason: str, at: datetime, confirmed: bool) -> Revocation:
        """Shut down, step 1: revoke every token of a sandbox and cancel its open approvals.

        A sandbox whose access is not enabled needs *confirmed* (the operator's step-up, or the freeze timeout):
        otherwise ``AccessSuspendedError`` or ``AccessCutOffError`` and nothing changes, checked in the same
        transaction, so a freeze that lands first is never undone by an unconfirmed Shut down. A suspended sandbox
        becomes cut off here (its tokens are revoked for good, its suspension ends). Also records a ``cutoffs``
        row so both sides (operator and proxy) acknowledge that they closed the sandbox's connections.
        """
        with self._write(publish=True) as cur:
            self._ensure_sandbox(cur, sandbox, at)
            access = self._access(cur, sandbox)
            if access != AccessState.ENABLED.value and not confirmed:
                if access == AccessState.SUSPENDED.value:
                    raise AccessSuspendedError(f"sandbox {sandbox!r} is frozen")
                raise AccessCutOffError(f"access for sandbox {sandbox!r} is cut off")
            if access == AccessState.SUSPENDED.value:
                sessions, canceled = self._cut_off(cur, sandbox, reason, at)
            else:
                sessions, canceled = self._revoke_sandbox(cur, sandbox, reason, at)
            epoch = self._bump_epoch(cur)
            cur.execute(
                "INSERT INTO access.cutoffs (sandbox, reason, requested_at, epoch, sessions_suspended, "
                "sessions_revoked, approvals_canceled) VALUES (?, ?, ?, ?, 0, ?, ?)",
                (sandbox, reason, to_text(at), epoch, sessions, canceled),
            )
            cutoff_id = int(cur.lastrowid or 0)
        return Revocation(sessions, canceled, epoch, cutoff_id)

    # -- suspension (step 1 of a freeze) ------------------------------------

    @staticmethod
    def _latest_cutoff_id(cur: sqlite3.Cursor, sandbox: str) -> int | None:
        row = cur.execute("SELECT MAX(cutoff_id) AS n FROM access.cutoffs WHERE sandbox = ?", (sandbox,)).fetchone()
        return int(row["n"]) if row is not None and row["n"] is not None else None

    @staticmethod
    def _token_sessions(cur: sqlite3.Cursor, sandbox: str) -> int:
        row = cur.execute("SELECT COUNT(DISTINCT session_id) AS n FROM access.session_tokens "
                          "WHERE sandbox = ? AND revoked_at IS NULL", (sandbox,)).fetchone()  # fmt: skip
        return int(row["n"])

    def _cut_off(self, cur: sqlite3.Cursor, sandbox: str, reason: str, at: datetime) -> tuple[int, int]:
        """Access cut off: every token revoked for good, open approvals canceled, the suspension ended. The
        caller bumps the epoch. Returns ``(sessions revoked, approvals canceled)``."""
        cur.execute("UPDATE access.sandboxes SET access = ? WHERE name = ?", (AccessState.CUT_OFF.value, sandbox))
        cur.execute("UPDATE sandboxes SET access_changed_at = ?, access_reason = ?, suspension_json = NULL "
                    "WHERE name = ?", (to_text(at), reason[:200], sandbox))  # fmt: skip
        return self._revoke_sandbox(cur, sandbox, reason, at)

    def suspend_sandbox(
        self, sandbox: str, *, trigger: FreezeTrigger, rules: tuple[str, ...] = (), reason: str, at: datetime
    ) -> CutoffRecord:
        """Step 1 of a freeze, in one transaction: access suspended (the tokens are kept and refused), open
        approvals canceled, the epoch bumped (both containers close the sandbox's streams and tunnels) and a
        ``cutoffs`` row for both sides to acknowledge (always a new one).

        The stored ``Suspension`` says what froze it (*trigger*, *rules*) and when it is shut down unless resumed:
        *at* plus the ``security.freeze_timeout_minutes`` of the definition the sandbox runs under. A sandbox
        already suspended keeps its deadline (never extended) and gets this cause added, so the next Resume
        confirmation names every cause. A sandbox with
        nothing to resume (never started, observed stopped or absent, or already cut off) is cut off instead:
        every token revoked.
        """
        with self._write(publish=True) as cur:
            self._ensure_sandbox(cur, sandbox, at)
            row = cur.execute("SELECT access, state, definition_json FROM access.sandboxes WHERE name = ?",
                              (sandbox,)).fetchone()  # fmt: skip
            access = row["access"]
            gone = row["definition_json"] is None or SandboxState(row["state"]) in GONE_STATES
            suspended = revoked = 0
            if access == AccessState.CUT_OFF.value or gone:
                revoked, canceled = self._cut_off(cur, sandbox, reason, at)
            else:
                if access == AccessState.ENABLED.value:
                    definition = ProjectDefinition.model_validate_json(row["definition_json"])
                    timeout = timedelta(minutes=definition.security.freeze_timeout_minutes)
                    cause = FreezeCause(trigger=trigger, rules=rules, at=at)
                    suspension = Suspension(causes=(cause,), frozen_at=at, shutdown_at=at + timeout)
                    cur.execute("UPDATE access.sandboxes SET access = ? WHERE name = ?",
                                (AccessState.SUSPENDED.value, sandbox))  # fmt: skip
                    cur.execute(
                        "UPDATE sandboxes SET access_changed_at = ?, access_reason = ?, suspension_json = ? "
                        "WHERE name = ?", (to_text(at), reason[:200], suspension.model_dump_json(), sandbox)
                    )  # fmt: skip
                else:  # frozen already: this cause is added (the deadline stays), and the new cutoff row below
                    # makes a Resume confirmed or under way for the earlier state fail (``lift_suspension``)
                    stored = cur.execute("SELECT suspension_json FROM sandboxes WHERE name = ?", (sandbox,)).fetchone()
                    merged = Suspension.model_validate_json(stored[0]).with_cause(trigger, rules, at)
                    cur.execute("UPDATE sandboxes SET suspension_json = ? WHERE name = ?",
                                (merged.model_dump_json(), sandbox))  # fmt: skip
                suspended = self._token_sessions(cur, sandbox)
                canceled = self._cancel_approvals(cur, "sandbox = ?", (sandbox,), at)
            epoch = self._bump_epoch(cur)
            cur.execute(
                "INSERT INTO access.cutoffs (sandbox, reason, requested_at, epoch, sessions_suspended, "
                "sessions_revoked, approvals_canceled) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sandbox, reason, to_text(at), epoch, suspended, revoked, canceled),
            )
            cutoff_id = cur.lastrowid
        cutoff = self.get_cutoff(int(cutoff_id or 0))
        assert cutoff is not None
        return cutoff

    def latest_cutoff_if_blocked(self, sandbox: str) -> int | None:
        """The newest cutoff id of *sandbox* while its access is suspended or cut off; None while it is enabled."""
        row = self._one(
            "SELECT c.cutoff_id FROM access.cutoffs c JOIN access.sandboxes b ON b.name = c.sandbox "
            "WHERE c.sandbox = ? AND b.access != ? ORDER BY c.cutoff_id DESC LIMIT 1",
            (sandbox, AccessState.ENABLED.value),
        )
        return int(row["cutoff_id"]) if row is not None else None

    def latest_cutoff(self, sandbox: str) -> int | None:
        """The newest cutoff id of *sandbox* (a freeze or a graceful stop), whatever its access."""
        row = self._one("SELECT MAX(cutoff_id) AS n FROM access.cutoffs WHERE sandbox = ?", (sandbox,))
        return int(row["n"]) if row is not None and row["n"] is not None else None

    def get_cutoff(self, cutoff_id: int) -> CutoffRecord | None:
        row = self._one("SELECT * FROM access.cutoffs WHERE cutoff_id = ?", (cutoff_id,))
        return access_queries.cutoff_from_row(row) if row is not None else None

    def unacked_cutoffs(self, side: CutoffSide = "sandbox_facing") -> list[CutoffRecord]:
        """Cutoffs that *side* has not acknowledged yet, oldest first."""
        return access_queries.unacked_cutoffs(self._conn, _ACK_COLUMNS[side][0], "access.")

    def ack_cutoff(self, cutoff_id: int, *, side: CutoffSide, streams_closed: int, at: datetime) -> bool:
        """*side* confirms it closed the connections it held for this cutoff's sandbox. False if already done.

        The proxy's acknowledgement arrives over the RPC and is written here by the operator process.
        """
        ack, count = _ACK_COLUMNS[side]
        with self._write() as cur:
            cur.execute(
                f"UPDATE access.cutoffs SET {ack} = ?, {count} = ? WHERE cutoff_id = ? AND {ack} IS NULL",
                (to_text(at), streams_closed, cutoff_id),
            )
            changed = cur.rowcount == 1
        if changed:  # nothing new to publish otherwise (review N4)
            self.publish_committed()
        return changed

    # -- approvals ----------------------------------------------------------

    @staticmethod
    def _cancel_approvals(cur: sqlite3.Cursor, where: str, params: tuple[Any, ...], at: datetime) -> int:
        cur.execute(
            "UPDATE approvals SET state = ?, decided_at = COALESCE(decided_at, ?) WHERE "
            f"({where}) AND (state = ? OR (state = ? AND consumed_at IS NULL))",
            (
                ApprovalState.CANCELED.value,
                to_text(at),
                *params,
                ApprovalState.PENDING.value,
                ApprovalState.APPROVED.value,
            ),
        )
        return cur.rowcount

    @staticmethod
    def _approval(row: sqlite3.Row) -> ApprovalRequest:
        return ApprovalRequest.model_validate_json(
            json.dumps(
                {
                    "request_id": row["request_id"],
                    "sandbox": row["sandbox"],
                    "session_id": row["session_id"],
                    "operation": json.loads(row["operation_json"]),
                    "operation_digest": row["operation_digest"],
                    "created_at": row["created_at"],
                    "expires_at": row["expires_at"],
                    "state": row["state"],
                }
            )
        )

    def create_approval(self, request: ApprovalRequest) -> None:
        if request.state is not ApprovalState.PENDING:
            raise StoreError("new approval requests must be pending")
        with self._write() as cur:
            if self._access(cur, request.sandbox) != AccessState.ENABLED.value:
                raise AccessCutOffError(f"access for sandbox {request.sandbox!r} is cut off")
            pending = cur.execute(
                "SELECT COUNT(*) AS n FROM approvals WHERE sandbox = ? AND state = ?",
                (request.sandbox, ApprovalState.PENDING.value),
            ).fetchone()
            if int(pending["n"]) >= MAX_PENDING_APPROVALS_PER_SANDBOX:
                raise StoreError(f"too many pending approvals for sandbox {request.sandbox!r}")
            cur.execute(
                "DELETE FROM approvals WHERE sandbox = ? AND request_id IN (SELECT request_id FROM approvals "
                "WHERE sandbox = ? AND state <> ? AND (state <> ? OR consumed_at IS NOT NULL) "
                "ORDER BY created_at DESC LIMIT -1 OFFSET ?)",
                (request.sandbox, request.sandbox, ApprovalState.PENDING.value, ApprovalState.APPROVED.value,
                 FINISHED_APPROVALS_KEPT_PER_SANDBOX),  # fmt: skip
            )
            cur.execute(
                "INSERT INTO approvals (request_id, sandbox, session_id, kind, operation_json, operation_digest, "
                "created_at, expires_at, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    request.request_id,
                    request.sandbox,
                    request.session_id,
                    request.operation.kind,
                    request.operation.model_dump_json(),
                    request.operation_digest,
                    to_text(request.created_at),
                    to_text(request.expires_at),
                    request.state.value,
                ),
            )

    def get_approval(self, request_id: str) -> ApprovalRequest | None:
        row = self._one("SELECT * FROM approvals WHERE request_id = ?", (request_id,))
        return self._approval(row) if row is not None else None

    def approval_consumed(self, request_id: str) -> bool:
        row = self._one("SELECT consumed_at FROM approvals WHERE request_id = ?", (request_id,))
        return row is not None and row["consumed_at"] is not None

    def list_approvals(
        self, *, state: ApprovalState | None = ApprovalState.PENDING, sandbox: str | None = None
    ) -> list[ApprovalRequest]:
        clauses, params = [], []
        if state is not None:
            clauses.append("state = ?")
            params.append(state.value)
        if sandbox is not None:
            clauses.append("sandbox = ?")
            params.append(sandbox)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return [self._approval(row) for row in self._all(f"SELECT * FROM approvals{where} ORDER BY created_at", params)]

    def decide_approval(
        self, decision: ApprovalDecision, *, now: datetime
    ) -> tuple[ApprovalDecisionResult, ApprovalRequest | None]:
        """Apply an operator decision atomically. Returns the result and, if this call expired it, the request."""
        with self._write() as cur:
            row = cur.execute("SELECT * FROM approvals WHERE request_id = ?", (decision.request_id,)).fetchone()
            if row is None:
                return (
                    ApprovalDecisionResult(
                        request_id=decision.request_id, outcome=ApprovalDecisionOutcome.UNKNOWN_REQUEST, state=None
                    ),
                    None,
                )
            request = self._approval(row)
            outcome = check_approval_decision(request, decision, now=now)
            state = request.state
            expired: ApprovalRequest | None = None
            if outcome is ApprovalDecisionOutcome.APPLIED:
                state = ApprovalState.APPROVED if decision.verdict is ApprovalVerdict.APPROVE else ApprovalState.DENIED
                cur.execute(
                    "UPDATE approvals SET state = ?, decided_at = ? WHERE request_id = ? AND state = ?",
                    (state.value, to_text(now), request.request_id, ApprovalState.PENDING.value),
                )
            elif outcome is ApprovalDecisionOutcome.EXPIRED:
                state = ApprovalState.EXPIRED
                cur.execute(
                    "UPDATE approvals SET state = ?, decided_at = ? WHERE request_id = ? AND state = ?",
                    (state.value, to_text(now), request.request_id, ApprovalState.PENDING.value),
                )
                if cur.rowcount == 1:
                    expired = request.model_copy(update={"state": ApprovalState.EXPIRED})
        return ApprovalDecisionResult(request_id=request.request_id, outcome=outcome, state=state), expired

    def consume_approval(self, request_id: str, *, now: datetime) -> bool:
        """Use an approval once. True only for the first caller, and only while it is approved."""
        with self._write() as cur:
            cur.execute(
                "UPDATE approvals SET consumed_at = ? WHERE request_id = ? AND state = ? AND consumed_at IS NULL",
                (to_text(now), request_id, ApprovalState.APPROVED.value),
            )
            return cur.rowcount == 1

    def expire_approval(self, request_id: str, *, now: datetime) -> ApprovalRequest | None:
        """Move a pending request past its expiry to ``expired``. Returns it if this call did so."""
        with self._write() as cur:
            cur.execute(
                "UPDATE approvals SET state = ?, decided_at = ? WHERE request_id = ? AND state = ? AND expires_at <= ?",
                (ApprovalState.EXPIRED.value, to_text(now), request_id, ApprovalState.PENDING.value, to_text(now)),
            )
            changed = cur.rowcount == 1
        return self.get_approval(request_id) if changed else None

    def expire_due_approvals(self, *, now: datetime) -> list[ApprovalRequest]:
        due = self._all(
            "SELECT request_id FROM approvals WHERE state = ? AND expires_at <= ?",
            (ApprovalState.PENDING.value, to_text(now)),
        )
        expired = []
        for row in due:
            request = self.expire_approval(row["request_id"], now=now)
            if request is not None:
                expired.append(request)
        return expired

    def cancel_approval(self, request_id: str, *, at: datetime) -> bool:
        with self._write() as cur:
            return self._cancel_approvals(cur, "request_id = ?", (request_id,), at) == 1

    def cancel_open_approvals(self, *, kind: str, at: datetime) -> int:
        """Cancel every open approval of one kind (the process holding them restarted)."""
        with self._write() as cur:
            return self._cancel_approvals(cur, "kind = ?", (kind,), at)

    # -- security events ----------------------------------------------------

    def append_security_event(self, event: SecurityEvent) -> int | None:
        """Append *event*; None if an event with its id is already stored (the proxy resends what it could not
        get confirmed, so the same event can arrive twice)."""
        with self._write() as cur:
            cur.execute(
                "INSERT INTO security_events (event_id, sandbox, session_id, source, kind, severity, occurred_at, "
                "event_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_id) DO NOTHING",
                (
                    event.event_id,
                    event.sandbox,
                    event.session_id,
                    event.source.value,
                    event.kind.value,
                    event.severity.value,
                    to_text(event.occurred_at),
                    event.model_dump_json(),
                ),
            )
            if cur.rowcount == 0:
                return None
            return int(cur.lastrowid or 0)

    def has_security_event(self, event_id: str) -> bool:
        return self._one("SELECT 1 FROM security_events WHERE event_id = ?", (event_id,)) is not None

    def security_events_after(
        self, after_seq: int = 0, *, limit: int = 100, sandbox: str | None = None
    ) -> list[tuple[int, SecurityEvent]]:
        sql = "SELECT seq, event_json FROM security_events WHERE seq > ?"
        params: list[Any] = [after_seq]
        if sandbox is not None:
            sql += " AND sandbox = ?"
            params.append(sandbox)
        sql += " ORDER BY seq LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        return [(row["seq"], SecurityEvent.model_validate_json(row["event_json"])) for row in self._all(sql, params)]

    # -- hook events ----------------------------------------------------------

    def record_hook_event(self, recorded: RecordedHookEvent, *, last_prompt: str | None = None) -> HookRecordResult:
        """Store a sandbox-reported hook event and update the session's harness status.

        Accepted only for a session the control plane started in that same
        sandbox; duplicates (by ``seq``) are dropped and gaps are counted.
        *last_prompt* (already redacted and bounded by the caller) replaces the
        session's ``last_prompt`` when given.
        """
        if recorded.source is not EventSource.SANDBOX_REPORTED:
            raise StoreError("hook events are always sandbox-reported")
        report = recorded.report
        with self._write() as cur:
            row = cur.execute(
                "SELECT sandbox, last_hook_seq, harness_status FROM sessions WHERE session_id = ?",
                (report.session_id,),
            ).fetchone()
            if row is None or row["sandbox"] != recorded.sandbox:
                return HookRecordResult(HookOutcome.UNKNOWN_SESSION)
            last = row["last_hook_seq"]
            if last is not None and report.seq <= last:
                return HookRecordResult(HookOutcome.DUPLICATE, status=HarnessStatus(row["harness_status"]))
            expected = 0 if last is None else last + 1
            gap = max(0, report.seq - expected)
            new_status = HARNESS_STATUS_AFTER_HOOK[report.kind]
            status = HarnessStatus(row["harness_status"])
            if new_status is not None and status is not HarnessStatus.UNAVAILABLE:
                status = new_status
            cur.execute(
                "INSERT OR IGNORE INTO hook_events (sandbox, session_id, report_seq, kind, received_at, record_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    recorded.sandbox,
                    report.session_id,
                    report.seq,
                    report.kind.value,
                    to_text(recorded.received_at),
                    recorded.model_dump_json(),
                ),
            )
            cur.execute(
                "UPDATE sessions SET last_hook_seq = ?, harness_status = ?, status_reported_at = ?, "
                "last_prompt = COALESCE(?, last_prompt) WHERE session_id = ?",
                (report.seq, status.value, to_text(recorded.received_at), last_prompt, report.session_id),
            )
            seq = cur.lastrowid or 0
            if seq % PRUNE_EVERY == 0:
                cur.execute(
                    "DELETE FROM hook_events WHERE sandbox = ? AND seq IN (SELECT seq FROM hook_events WHERE "
                    "sandbox = ? ORDER BY seq DESC LIMIT -1 OFFSET ?)",
                    (recorded.sandbox, recorded.sandbox, HOOK_EVENTS_KEPT_PER_SANDBOX),
                )
        return HookRecordResult(HookOutcome.RECORDED, gap=gap, status=status)

    def hook_events_after(
        self, after_seq: int = 0, *, limit: int = 100, sandbox: str | None = None
    ) -> list[tuple[int, RecordedHookEvent]]:
        sql = "SELECT seq, record_json FROM hook_events WHERE seq > ?"
        params: list[Any] = [after_seq]
        if sandbox is not None:
            sql += " AND sandbox = ?"
            params.append(sandbox)
        sql += " ORDER BY seq LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        return [
            (row["seq"], RecordedHookEvent.model_validate_json(row["record_json"])) for row in self._all(sql, params)
        ]

    # -- stops and settings ---------------------------------------------------

    def record_stop(self, result: StopResult) -> int:
        with self._write() as cur:
            cur.execute(
                "INSERT INTO stops (sandbox, requested_at, result_json) VALUES (?, ?, ?)",
                (result.sandbox, to_text(result.requested_at), result.model_dump_json()),
            )
            return int(cur.lastrowid or 0)

    def stops_for(self, sandbox: str, *, limit: int = 20) -> list[StopResult]:
        rows = self._all(
            "SELECT result_json FROM stops WHERE sandbox = ? ORDER BY stop_id DESC LIMIT ?", (sandbox, limit)
        )
        return [StopResult.model_validate_json(row["result_json"]) for row in rows]

    def get_setting(self, key: str) -> str | None:
        row = self._one("SELECT value FROM settings WHERE key = ?", (key,))
        return row["value"] if row is not None else None

    def set_setting(self, key: str, value: str) -> None:
        with self._write() as cur:
            cur.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def delete_setting(self, key: str) -> None:
        with self._write() as cur:
            cur.execute("DELETE FROM settings WHERE key = ?", (key,))

    def latest_seqs(self) -> tuple[int, int]:
        """The newest security-event and hook-event sequence numbers (0 if none)."""
        sec = self._one("SELECT COALESCE(MAX(seq), 0) AS seq FROM security_events")
        hook = self._one("SELECT COALESCE(MAX(seq), 0) AS seq FROM hook_events")
        return (int(sec["seq"]) if sec else 0, int(hook["seq"]) if hook else 0)

    def security_events_before(
        self, before_seq: int, *, limit: int = 100, sandbox: str | None = None
    ) -> list[tuple[int, SecurityEvent]]:
        """The *limit* events just before *before_seq*, returned in ascending order."""
        sql = "SELECT seq, event_json FROM security_events WHERE seq < ?"
        params: list[Any] = [before_seq]
        if sandbox is not None:
            sql += " AND sandbox = ?"
            params.append(sandbox)
        sql += " ORDER BY seq DESC LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        rows = self._all(sql, params)
        return [(row["seq"], SecurityEvent.model_validate_json(row["event_json"])) for row in reversed(rows)]

    # -- operator authentication (operator process only) ---------------------

    def operator_user_handle(self) -> bytes:
        """The WebAuthn user handle of the single operator (random, created once)."""
        row = self._one("SELECT value FROM meta WHERE key = ?", (OPERATOR_USER_KEY,))
        if row is None:
            with self._write() as cur:
                cur.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)", (OPERATOR_USER_KEY, os.urandom(32).hex())
                )
                row = cur.execute("SELECT value FROM meta WHERE key = ?", (OPERATOR_USER_KEY,)).fetchone()
        return bytes.fromhex(row["value"])

    @staticmethod
    def _credential(row: sqlite3.Row) -> OperatorCredential:
        return OperatorCredential(
            credential_id=row["credential_id"],
            public_key=bytes(row["public_key"]),
            sign_count=int(row["sign_count"]),
            label=row["label"],
            created_at=from_text(row["created_at"]),
            last_used_at=_opt_time(row["last_used_at"]),
        )

    def list_credentials(self) -> list[OperatorCredential]:
        return [self._credential(r) for r in self._all("SELECT * FROM operator_credentials ORDER BY created_at")]

    def get_credential(self, credential_id: str) -> OperatorCredential | None:
        row = self._one("SELECT * FROM operator_credentials WHERE credential_id = ?", (credential_id,))
        return self._credential(row) if row is not None else None

    @staticmethod
    def _insert_credential(cur: sqlite3.Cursor, credential: OperatorCredential) -> bool:
        cur.execute(
            "INSERT OR IGNORE INTO operator_credentials (credential_id, public_key, sign_count, label, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (credential.credential_id, credential.public_key, credential.sign_count, credential.label,
             to_text(credential.created_at)),
        )  # fmt: skip
        return cur.rowcount == 1

    def add_credential(self, credential: OperatorCredential) -> bool:
        """Store a new passkey. False if that credential id is already enrolled."""
        with self._write() as cur:
            return self._insert_credential(cur, credential)

    def record_credential_use(self, credential_id: str, *, sign_count: int, at: datetime) -> bool:
        """Store the sign count of a verified assertion. False if a concurrent use already moved it past this one."""
        with self._write() as cur:
            cur.execute(
                "UPDATE operator_credentials SET sign_count = ?, last_used_at = ? "
                "WHERE credential_id = ? AND (sign_count < ? OR (sign_count = 0 AND ? = 0))",
                (sign_count, to_text(at), credential_id, sign_count, sign_count),
            )
            return cur.rowcount == 1

    def remove_credential(self, credential_id: str) -> bool:
        """Remove a passkey and end every browser session it signed in."""
        with self._write() as cur:
            cur.execute("DELETE FROM operator_sessions WHERE credential_id = ?", (credential_id,))
            cur.execute("DELETE FROM push_subscriptions WHERE credential_id = ?", (credential_id,))
            cur.execute("DELETE FROM operator_credentials WHERE credential_id = ?", (credential_id,))
            return cur.rowcount == 1

    # -- push subscriptions -----------------------------------------------------

    def save_push_subscription(self, subscription: PushSubscriptionRecord, *, limit: int) -> bool:
        """Store (or move to *subscription*'s passkey) a browser's subscription. False if the passkey is gone or
        would have more than *limit*."""
        with self._write() as cur:
            known = cur.execute("SELECT 1 FROM operator_credentials WHERE credential_id = ?",
                                (subscription.credential_id,)).fetchone()  # fmt: skip
            others = cur.execute(
                "SELECT COUNT(*) FROM push_subscriptions WHERE credential_id = ? AND endpoint != ?",
                (subscription.credential_id, subscription.endpoint),
            ).fetchone()[0]
            if known is None or others >= limit:
                return False
            cur.execute(
                "INSERT INTO push_subscriptions (endpoint, credential_id, p256dh, auth, created_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(endpoint) DO UPDATE SET credential_id = excluded.credential_id, "
                "p256dh = excluded.p256dh, auth = excluded.auth, created_at = excluded.created_at",
                (subscription.endpoint, subscription.credential_id, subscription.p256dh, subscription.auth,
                 to_text(subscription.created_at)),
            )  # fmt: skip
            return True

    def remove_push_subscription(self, endpoint: str, *, credential_id: str | None = None) -> bool:
        """Forget a subscription (only the given passkey's, when *credential_id* is set)."""
        sql, params = "DELETE FROM push_subscriptions WHERE endpoint = ?", [endpoint]
        if credential_id is not None:
            sql += " AND credential_id = ?"
            params.append(credential_id)
        with self._write() as cur:
            cur.execute(sql, params)
            return cur.rowcount == 1

    def push_subscriptions(self) -> list[PushSubscriptionRecord]:
        return [
            PushSubscriptionRecord(endpoint=row["endpoint"], credential_id=row["credential_id"], p256dh=row["p256dh"],
                                   auth=row["auth"], created_at=from_text(row["created_at"]))  # fmt: skip
            for row in self._all("SELECT * FROM push_subscriptions ORDER BY created_at", ())
        ]

    def create_enrollment_code(self, code_hash: str, *, at: datetime, expires_at: datetime) -> None:
        """Store a new one-time code; every earlier code stops working."""
        with self._write() as cur:
            cur.execute("DELETE FROM enrollment_codes")
            cur.execute(
                "INSERT INTO enrollment_codes (code_hash, created_at, expires_at) VALUES (?, ?, ?)",
                (code_hash, to_text(at), to_text(expires_at)),
            )

    def enrollment_code_valid(self, code_hash: str, *, now: datetime) -> bool:
        row = self._one(
            "SELECT 1 FROM enrollment_codes WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?",
            (code_hash, to_text(now)),
        )
        return row is not None

    def create_challenge(
        self,
        challenge_hash: str,
        *,
        purpose: str,
        bound_to: str,
        at: datetime,
        expires_at: datetime,
        owner: str = "",
        keep: int = MAX_OUTSTANDING_CHALLENGES,
    ) -> None:
        """Store an outstanding challenge; expired ones are dropped and at most *keep* are kept per purpose
        and owner, so one kind of ceremony (anonymous logins) can never evict another's (a session's step-up)."""
        with self._write() as cur:
            cur.execute("DELETE FROM webauthn_challenges WHERE expires_at <= ?", (to_text(at),))
            cur.execute(
                "DELETE FROM webauthn_challenges WHERE challenge_hash IN (SELECT challenge_hash FROM "
                "webauthn_challenges WHERE purpose = ? AND owner = ? ORDER BY created_at DESC LIMIT -1 OFFSET ?)",
                (purpose, owner, max(0, keep - 1)),
            )
            cur.execute(
                "INSERT INTO webauthn_challenges (challenge_hash, purpose, bound_to, owner, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (challenge_hash, purpose, bound_to, owner, to_text(at), to_text(expires_at)),
            )

    def consume_challenge(self, challenge_hash: str, *, purpose: str, now: datetime) -> ChallengeRecord | None:
        """Take a challenge out of the table (single use). None if unknown, expired or for another purpose."""
        with self._write() as cur:
            row = cur.execute(
                "SELECT * FROM webauthn_challenges WHERE challenge_hash = ?", (challenge_hash,)
            ).fetchone()
            if row is None:
                return None
            cur.execute("DELETE FROM webauthn_challenges WHERE challenge_hash = ?", (challenge_hash,))
        if row["purpose"] != purpose or from_text(row["expires_at"]) <= now:
            return None
        return ChallengeRecord(purpose=row["purpose"], bound_to=row["bound_to"])

    def enroll_with_code(
        self, code_hash: str, credential: OperatorCredential, session: OperatorSessionRecord, *, now: datetime
    ) -> bool:
        """Use the one-time code, store the passkey and open a session in one transaction. False if spent."""
        with self._write() as cur:
            cur.execute(
                "UPDATE enrollment_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?",
                (to_text(now), code_hash, to_text(now)),
            )
            if cur.rowcount != 1:
                return False
            if not self._insert_credential(cur, credential):
                raise StoreError("credential already enrolled")
            self._insert_session(cur, session)
            return True

    @staticmethod
    def _insert_session(cur: sqlite3.Cursor, session: OperatorSessionRecord) -> None:
        cur.execute("DELETE FROM operator_sessions WHERE expires_at <= ?", (to_text(session.created_at),))
        cur.execute(
            "DELETE FROM operator_sessions WHERE session_hash IN (SELECT session_hash FROM operator_sessions "
            "ORDER BY created_at DESC LIMIT -1 OFFSET ?)",
            (MAX_OPERATOR_SESSIONS - 1,),
        )
        cur.execute(
            "INSERT INTO operator_sessions (session_hash, credential_id, created_at, last_seen_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (session.session_hash, session.credential_id, to_text(session.created_at),
             to_text(session.last_seen_at), to_text(session.expires_at)),
        )  # fmt: skip

    def create_operator_session(self, session: OperatorSessionRecord) -> None:
        with self._write() as cur:
            known = cur.execute(
                "SELECT 1 FROM operator_credentials WHERE credential_id = ?", (session.credential_id,)
            ).fetchone()
            if known is None:
                raise StoreError("unknown credential")
            self._insert_session(cur, session)

    @staticmethod
    def _operator_session(row: sqlite3.Row) -> OperatorSessionRecord:
        return OperatorSessionRecord(
            session_hash=row["session_hash"],
            credential_id=row["credential_id"],
            created_at=from_text(row["created_at"]),
            last_seen_at=from_text(row["last_seen_at"]),
            expires_at=from_text(row["expires_at"]),
        )

    def get_operator_session(self, session_hash: str) -> OperatorSessionRecord | None:
        row = self._one("SELECT * FROM operator_sessions WHERE session_hash = ?", (session_hash,))
        return self._operator_session(row) if row is not None else None

    def touch_operator_session(self, session_hash: str, *, at: datetime) -> None:
        with self._write() as cur:
            cur.execute(
                "UPDATE operator_sessions SET last_seen_at = ? WHERE session_hash = ?", (to_text(at), session_hash)
            )

    def delete_operator_session(self, session_hash: str) -> None:
        with self._write() as cur:
            cur.execute("DELETE FROM operator_sessions WHERE session_hash = ?", (session_hash,))


def ensure_reserve(state_dir: Path, size: int = RESERVE_BYTES) -> bool:
    """Create the ballast file if it is missing; False if there was no room for it."""
    path = state_dir / RESERVE_NAME
    try:
        if path.stat().st_size >= size:
            return True
    except FileNotFoundError:
        pass
    chunk = b"\0" * (1024 * 1024)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            written = 0
            while written < size:
                written += os.write(fd, chunk[: min(len(chunk), size - written)])
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        logger.error("cannot create the store's disk reserve %s: %s", path, exc.strerror)
        path.unlink(missing_ok=True)
        return False
    return True


def release_reserve(state_dir: Path) -> bool:
    """Delete the ballast file; True if there was one."""
    try:
        (state_dir / RESERVE_NAME).unlink()
    except FileNotFoundError:
        return False
    except OSError as exc:
        logger.error("cannot release the store's disk reserve: %s", exc.strerror)
        return False
    logger.critical("state disk full: released the store's %d MiB reserve", RESERVE_BYTES // (1024 * 1024))
    return True


def _disk_full(exc: sqlite3.OperationalError) -> bool:
    return "full" in str(exc).lower()


def _split_statements(script: str) -> list[str]:
    """Split the schema into statements, keeping trigger bodies (``BEGIN ... END;``) whole."""
    statements: list[str] = []
    buffer: list[str] = []
    for line in script.splitlines():
        if not line.strip():
            continue
        buffer.append(line)
        text = "\n".join(buffer)
        if text.rstrip().endswith(";") and sqlite3.complete_statement(text):
            statements.append(text)
            buffer = []
    if buffer:
        raise StoreError("incomplete statement in schema")
    return statements


class AsyncStore:
    """Runs one ``Store`` on a dedicated thread; every call is serialized there."""

    def __init__(self, store: Store, executor: ThreadPoolExecutor) -> None:
        self._store = store
        self._executor = executor
        self._closed = False

    @classmethod
    async def open(
        cls,
        path: Path,
        access_path: Path | None = None,
        *,
        publish_to: Path | None = None,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> AsyncStore:
        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="histarium-store")
        loop = asyncio.get_running_loop()
        store = await loop.run_in_executor(
            executor, lambda: Store(path, access_path, publish_to=publish_to, busy_timeout_ms=busy_timeout_ms)
        )
        return cls(store, executor)

    @property
    def path(self) -> Path:
        return self._store.path

    @property
    def publish_pending_since(self) -> datetime | None:
        return self._store.publish_pending_since

    async def run[T](self, fn: Callable[[Store], T]) -> T:
        if self._closed:
            raise StoreError("store is closed")
        loop = asyncio.get_running_loop()
        if self._store.publish_pending:
            await loop.run_in_executor(self._executor, self._store.retry_publish)
        try:
            return await loop.run_in_executor(self._executor, fn, self._store)
        except sqlite3.OperationalError as exc:
            if not _disk_full(exc) or not release_reserve(self._store.path.parent):
                raise
            return await loop.run_in_executor(self._executor, fn, self._store)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(self._executor, self._store.close)
        self._executor.shutdown(wait=True)
