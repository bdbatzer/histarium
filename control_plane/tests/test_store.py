from __future__ import annotations

import multiprocessing
import sqlite3
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import make_definition
from shared_data.common import EventSource, Harness, ModelProvider, new_opaque_id
from shared_data.launcher import SandboxState
from shared_data.operator_api import (
    AccessState,
    ApprovalDecision,
    ApprovalDecisionOutcome,
    ApprovalRequest,
    ApprovalState,
    ApprovalVerdict,
    EgressOperation,
    FreezeTrigger,
    HarnessStatus,
    RequestedOutcome,
    SecurityEvent,
    SecurityEventKind,
    Severity,
    ShutdownCause,
    approval_operation_digest,
)
from shared_data.sessions import HookEventKind, HookEventReport, RecordedHookEvent

from src.clock import utc_now
from src.store import (
    AccessCutOffError,
    AccessReader,
    AccessSuspendedError,
    AsyncAccess,
    CutoffRecord,
    HookOutcome,
    OutcomeUnconfirmedError,
    ResumeRefusedError,
    Store,
    StoreError,
    TokenBinding,
    TokenStatus,
)
from src.store.schema import SCHEMA_VERSION
from src.tokens import hash_token, mint_session_token

BINDING = TokenBinding(sandbox="alpha", session_id="session-0001", harness=Harness.CLAUDE_CODE,
                       provider=ModelProvider.ANTHROPIC)  # fmt: skip


@pytest.fixture
def db(tmp_path: Path) -> Store:
    store = Store(tmp_path / "state.db", publish_to=tmp_path / "snapshot.db")
    now = utc_now()
    store.record_sandbox_started("alpha", make_definition(), definition_sha256="0" * 64, state=SandboxState.RUNNING,
                                 at=now)  # fmt: skip
    store.create_session("session-0001", "alpha", Harness.CLAUDE_CODE, has_hooks=True, at=now)
    return store


def _suspend(db: Store) -> CutoffRecord:
    """An Emergency freeze's store step."""
    return db.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="test", at=utc_now())


def _issue(db: Store, binding: TokenBinding = BINDING) -> str:
    token = mint_session_token()
    db.issue_token(hash_token(token), binding, at=utc_now())
    return token


def test_files_are_private_and_journaled(tmp_path: Path, db: Store) -> None:
    assert (db.path.stat().st_mode & 0o777) == 0o600
    assert (db.access_path.stat().st_mode & 0o777) == 0o600  # the operator's own
    assert db.publish_to is not None and (db.publish_to.stat().st_mode & 0o777) == 0o640  # the proxy's snapshot
    for path in (db.path, db.access_path):
        # A rollback journal: a transaction over both files is atomic, and a reader needs no write access.
        assert sqlite3.connect(path).execute("PRAGMA journal_mode").fetchone()[0] != "wal"


def test_token_issue_verify_revoke(db: Store) -> None:
    token = _issue(db)
    check = db.check_token(hash_token(token))
    assert check.status is TokenStatus.VALID and check.binding == BINDING
    assert db.check_token(hash_token(mint_session_token())).status is TokenStatus.UNKNOWN
    epoch = db.revocation_epoch()
    assert db.end_session("session-0001", at=utc_now(), reason="stop") == 1
    assert db.revocation_epoch() == epoch + 1
    assert db.check_token(hash_token(token)).status is TokenStatus.REVOKED
    assert db.live_token_hashes([hash_token(token)]) == set()


def test_only_hashes_are_stored(db: Store) -> None:
    token = _issue(db)
    dump = "\n".join([*sqlite3.connect(db.path).iterdump(), *sqlite3.connect(db.access_path).iterdump(),
                      *sqlite3.connect(str(db.publish_to)).iterdump()])  # fmt: skip
    assert token not in dump and hash_token(token) in dump


def test_token_binding_must_match_the_session(db: Store) -> None:
    wrong = TokenBinding(sandbox="alpha", session_id="session-0001", harness=Harness.CODEX,
                         provider=ModelProvider.OPENAI)  # fmt: skip
    with pytest.raises(StoreError):
        _issue(db, wrong)


def test_a_freeze_suspends_the_tokens_and_blocks_new_ones_until_resume(db: Store) -> None:
    token = _issue(db)
    at = utc_now()
    cutoff = db.suspend_sandbox("alpha", trigger=FreezeTrigger.SECRET_RULE, rules=("prod-db",), reason="test", at=at)
    assert (cutoff.sessions_suspended, cutoff.sessions_revoked) == (1, 0)
    assert db.check_token(hash_token(token)).status is TokenStatus.SUSPENDED  # kept, refused
    assert db.live_token_hashes([hash_token(token)]) == set()  # so the watchers close its streams
    record = db.get_sandbox("alpha")
    assert record is not None and record.access is AccessState.SUSPENDED and record.suspension is not None
    [cause] = record.suspension.causes
    assert (cause.trigger, cause.rules, cause.at) == (FreezeTrigger.SECRET_RULE, ("prod-db",), at)
    assert record.suspension.shutdown_at == at + timedelta(minutes=60)  # the definition's freeze timeout
    with pytest.raises(AccessSuspendedError):
        _issue(db)
    with pytest.raises(AccessSuspendedError):
        db.create_session("session-0002", "alpha", Harness.CLAUDE_CODE, has_hooks=True, at=utc_now())
    with pytest.raises(AccessSuspendedError):  # never a new container over a frozen one
        db.record_sandbox_started("alpha", make_definition(), definition_sha256="1" * 64,
                                  state=SandboxState.RUNNING, at=utc_now(), lift_cut_off=cutoff.cutoff_id)  # fmt: skip
    assert db.blocked_sandboxes() == {"alpha"}
    db.lift_suspension("alpha", expected_cutoff=cutoff.cutoff_id, at=utc_now())  # the launcher reported running
    record = db.get_sandbox("alpha")
    assert record is not None and record.access is AccessState.ENABLED and record.suspension is None
    assert db.check_token(hash_token(token)).status is TokenStatus.VALID  # the same session continues
    assert db.blocked_sandboxes() == set()


def test_a_second_freeze_keeps_the_first_deadline(db: Store) -> None:
    first = utc_now()
    db.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="test", at=first)
    db.suspend_sandbox("alpha", trigger=FreezeTrigger.SECRET_RULE, rules=("x",), reason="test",
                       at=first + timedelta(minutes=30))  # fmt: skip
    suspension = db.get_sandbox("alpha").suspension  # type: ignore[union-attr]
    assert suspension is not None
    assert [(c.trigger, c.rules) for c in suspension.causes] == [(FreezeTrigger.OPERATOR, ()),
                                                                (FreezeTrigger.SECRET_RULE, ("x",))]  # both named
    assert suspension.shutdown_at == first + timedelta(minutes=60)  # never extended


def test_the_suspension_is_lifted_only_while_nothing_newer_happened(db: Store) -> None:
    token = _issue(db)
    cutoff = _suspend(db)
    db.request_outcome("alpha", RequestedOutcome.FROZEN, at=utc_now())
    with pytest.raises(OutcomeUnconfirmedError):  # the freeze is not confirmed yet
        db.lift_suspension("alpha", expected_cutoff=cutoff.cutoff_id, at=utc_now())
    db.outcome_attempted("alpha", sent_at=utc_now(), at=utc_now(), observed=SandboxState.FROZEN)
    db.record_sandbox_state("alpha", SandboxState.FROZEN, utc_now())
    with pytest.raises(ResumeRefusedError, match="not confirmed"):  # no thaw confirmed yet
        db.lift_suspension("alpha", expected_cutoff=cutoff.cutoff_id, at=utc_now())
    db.record_sandbox_state("alpha", SandboxState.RUNNING, utc_now())
    again = db.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="again", at=utc_now())
    with pytest.raises(ResumeRefusedError, match="frozen again"):  # a freeze arrived while resuming
        db.lift_suspension("alpha", expected_cutoff=cutoff.cutoff_id, at=utc_now())
    assert db.check_token(hash_token(token)).status is TokenStatus.SUSPENDED
    db.lift_suspension("alpha", expected_cutoff=again.cutoff_id, at=utc_now())
    with pytest.raises(ResumeRefusedError, match="not frozen"):
        db.lift_suspension("alpha", expected_cutoff=again.cutoff_id, at=utc_now())


def test_a_frozen_sandbox_whose_container_is_gone_is_cut_off(db: Store) -> None:
    token = _issue(db)
    _suspend(db)
    db.record_sandbox_state("alpha", SandboxState.ABSENT, utc_now())
    record = db.get_sandbox("alpha")
    assert record is not None and record.access is AccessState.CUT_OFF and record.suspension is None
    assert db.check_token(hash_token(token)).status is TokenStatus.REVOKED  # nothing left to resume
    # A freeze of a sandbox with nothing to resume cuts it off at once.
    other = db.suspend_sandbox("never-started", trigger=FreezeTrigger.OPERATOR, reason="test", at=utc_now())
    assert db.get_sandbox("never-started").access is AccessState.CUT_OFF  # type: ignore[union-attr]
    assert other.sessions_suspended == 0


def test_a_shut_down_of_a_frozen_sandbox_needs_confirmation_and_cuts_it_off(db: Store) -> None:
    token = _issue(db)
    _suspend(db)
    with pytest.raises(AccessSuspendedError):
        db.revoke_sandbox_tokens("alpha", reason="sandbox stopped", at=utc_now(), confirmed=False)
    assert db.check_token(hash_token(token)).status is TokenStatus.SUSPENDED  # nothing changed
    revocation = db.revoke_sandbox_tokens("alpha", reason="sandbox stopped", at=utc_now(), confirmed=True)
    assert revocation.sessions_revoked == 1
    record = db.get_sandbox("alpha")
    assert record is not None and record.access is AccessState.CUT_OFF and record.suspension is None
    assert db.check_token(hash_token(token)).status is TokenStatus.REVOKED
    assert db.freeze_timeouts_due(utc_now() + timedelta(days=30)).due == []
    request = db.request_outcome("alpha", RequestedOutcome.STOPPED, at=utc_now(), shutdown=ShutdownCause.AFTER_FREEZE)
    assert request.shutdown is ShutdownCause.AFTER_FREEZE
    later = db.request_outcome("alpha", RequestedOutcome.STOPPED, at=utc_now(), shutdown=ShutdownCause.FREEZE_TIMEOUT)
    assert later.shutdown is ShutdownCause.AFTER_FREEZE  # the first cause is kept


def test_a_cut_off_sandbox_starts_again_only_when_confirmed_against_its_latest_cutoff(db: Store) -> None:
    token = _issue(db)
    _suspend(db)
    db.revoke_sandbox_tokens("alpha", reason="sandbox stopped", at=utc_now(), confirmed=True)
    latest = db.latest_cutoff("alpha")
    assert latest is not None
    with pytest.raises(AccessCutOffError):
        db.record_sandbox_started("alpha", make_definition(), definition_sha256="1" * 64,
                                  state=SandboxState.RUNNING, at=utc_now())  # fmt: skip
    with pytest.raises(AccessCutOffError):  # another cutoff since the operator confirmed
        db.record_sandbox_started("alpha", make_definition(), definition_sha256="1" * 64,
                                  state=SandboxState.RUNNING, at=utc_now(), lift_cut_off=latest - 1)  # fmt: skip
    db.record_sandbox_started("alpha", make_definition(), definition_sha256="1" * 64,
                              state=SandboxState.RUNNING, at=utc_now(), lift_cut_off=latest)  # fmt: skip
    assert db.get_sandbox("alpha").access is AccessState.ENABLED  # type: ignore[union-attr]
    assert db.check_token(hash_token(token)).status is TokenStatus.REVOKED  # old tokens stay dead
    db.create_session("session-0002", "alpha", Harness.CLAUDE_CODE, has_hooks=True, at=utc_now())
    fresh = TokenBinding(sandbox="alpha", session_id="session-0002", harness=Harness.CLAUDE_CODE,
                         provider=ModelProvider.ANTHROPIC)  # fmt: skip
    assert db.check_token(hash_token(_issue(db, fresh))).status is TokenStatus.VALID


def test_the_freeze_timeout_deadline_is_stored_and_survives_a_reopen(tmp_path: Path, db: Store) -> None:
    at = utc_now()
    db.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="test", at=at)
    assert db.freeze_timeouts_due(at + timedelta(minutes=59)).due == []
    db.close()
    reopened = Store(tmp_path / "state.db", publish_to=tmp_path / "snapshot.db")
    assert reopened.freeze_timeouts_due(at + timedelta(minutes=60)).due == ["alpha"]


def test_cutoff_ack(db: Store) -> None:
    cutoff = _suspend(db)
    assert [c.cutoff_id for c in db.unacked_cutoffs("sandbox_facing")] == [cutoff.cutoff_id]
    assert [c.cutoff_id for c in db.unacked_cutoffs("operator")] == [cutoff.cutoff_id]
    assert db.ack_cutoff(cutoff.cutoff_id, side="sandbox_facing", streams_closed=3, at=utc_now())
    assert not db.ack_cutoff(cutoff.cutoff_id, side="sandbox_facing", streams_closed=9, at=utc_now())
    acked = db.get_cutoff(cutoff.cutoff_id)
    assert acked is not None and acked.streams_closed == 3 and acked.ack_at is not None
    assert acked.acked_by("sandbox_facing") and not acked.acked_by("operator")
    assert db.unacked_cutoffs("sandbox_facing") == [] and len(db.unacked_cutoffs("operator")) == 1


def test_graceful_revocation_records_a_close_request(db: Store) -> None:
    _issue(db)
    revocation = db.revoke_sandbox_tokens("alpha", reason="sandbox stopped", at=utc_now(), confirmed=False)
    assert revocation.cutoff_id is not None and revocation.sessions_revoked == 1
    assert db.get_sandbox("alpha").access is AccessState.ENABLED  # type: ignore[union-attr]
    assert [c.cutoff_id for c in db.unacked_cutoffs("sandbox_facing")] == [revocation.cutoff_id]


def _approval(ttl: timedelta = timedelta(minutes=5)) -> ApprovalRequest:
    now = utc_now()
    operation = EgressOperation(kind="egress", host="example.com", port=443)
    return ApprovalRequest(
        request_id=new_opaque_id(), sandbox="alpha", session_id="session-0001", operation=operation,
        operation_digest=approval_operation_digest(operation), created_at=now, expires_at=now + ttl,
        state=ApprovalState.PENDING,
    )  # fmt: skip


def _decision(request: ApprovalRequest, verdict: ApprovalVerdict = ApprovalVerdict.APPROVE, **changes: str):
    data = {
        "request_id": request.request_id, "sandbox": request.sandbox, "session_id": request.session_id,
        "operation_digest": request.operation_digest, "verdict": verdict,
    }  # fmt: skip
    data.update(changes)
    return ApprovalDecision(**data)  # type: ignore[arg-type]


def test_approval_is_single_use(db: Store) -> None:
    request = _approval()
    db.create_approval(request)
    result, _ = db.decide_approval(_decision(request), now=utc_now())
    assert result.outcome is ApprovalDecisionOutcome.APPLIED and result.state is ApprovalState.APPROVED
    again, _ = db.decide_approval(_decision(request, ApprovalVerdict.DENY), now=utc_now())
    assert again.outcome is ApprovalDecisionOutcome.ALREADY_DECIDED
    assert db.consume_approval(request.request_id, now=utc_now())
    assert not db.consume_approval(request.request_id, now=utc_now())


def test_approval_decision_binding_mismatch(db: Store) -> None:
    request = _approval()
    db.create_approval(request)
    result, _ = db.decide_approval(_decision(request, sandbox="beta"), now=utc_now())
    assert result.outcome is ApprovalDecisionOutcome.MISMATCH
    result, _ = db.decide_approval(_decision(request, operation_digest="f" * 64), now=utc_now())
    assert result.outcome is ApprovalDecisionOutcome.MISMATCH
    unknown, _ = db.decide_approval(_decision(_approval()), now=utc_now())
    assert unknown.outcome is ApprovalDecisionOutcome.UNKNOWN_REQUEST


def test_approval_expiry(db: Store) -> None:
    request = _approval(timedelta(seconds=1))
    db.create_approval(request)
    later = utc_now() + timedelta(seconds=2)
    result, expired = db.decide_approval(_decision(request), now=later)
    assert result.outcome is ApprovalDecisionOutcome.EXPIRED and expired is not None
    assert not db.consume_approval(request.request_id, now=later)
    other = _approval(timedelta(seconds=1))
    db.create_approval(other)
    assert [r.request_id for r in db.expire_due_approvals(now=later)] == [other.request_id]
    assert db.expire_due_approvals(now=later) == []


def test_cutoff_cancels_unused_approvals(db: Store) -> None:
    pending, approved = _approval(), _approval()
    db.create_approval(pending)
    db.create_approval(approved)
    db.decide_approval(_decision(approved), now=utc_now())
    cutoff = _suspend(db)
    assert cutoff.approvals_canceled == 2
    assert not db.consume_approval(approved.request_id, now=utc_now())


def _event(kind: SecurityEventKind = SecurityEventKind.EGRESS_DENIED) -> SecurityEvent:
    return SecurityEvent(event_id=new_opaque_id(), sandbox="alpha", source=EventSource.PROXY, kind=kind,
                         severity=Severity.WARNING, occurred_at=utc_now(), summary="x")  # fmt: skip


def test_security_events_are_append_only(db: Store) -> None:
    seq = db.append_security_event(_event())
    assert [s for s, _ in db.security_events_after(0)] == [seq]
    with pytest.raises(sqlite3.DatabaseError):
        db._conn.execute("UPDATE security_events SET summary = 'y'")  # noqa: SLF001
    with pytest.raises(sqlite3.DatabaseError):
        db._conn.execute("DELETE FROM security_events")  # noqa: SLF001


def _hook(seq: int, kind: HookEventKind, session_id: str = "session-0001", sandbox: str = "alpha"):
    report = HookEventReport(type="hook_event", session_id=session_id, seq=seq, kind=kind, reported_at=utc_now())
    return RecordedHookEvent(sandbox=sandbox, source=EventSource.SANDBOX_REPORTED, received_at=utc_now(), report=report)


def test_hook_events_update_status_with_dedup_and_gaps(db: Store) -> None:
    assert db.record_hook_event(_hook(0, HookEventKind.SESSION_STARTED)).outcome is HookOutcome.RECORDED
    result = db.record_hook_event(_hook(1, HookEventKind.PROMPT_SUBMITTED))
    assert result.status is HarnessStatus.WORKING
    assert db.record_hook_event(_hook(1, HookEventKind.PROMPT_SUBMITTED)).outcome is HookOutcome.DUPLICATE
    gap = db.record_hook_event(_hook(4, HookEventKind.WAITING_FOR_INPUT))
    assert gap.gap == 2 and gap.status is HarnessStatus.WAITING_FOR_INPUT
    assert db.record_hook_event(_hook(5, HookEventKind.SUBAGENT_FINISHED)).status is HarnessStatus.WAITING_FOR_INPUT
    # A report naming a session of another sandbox (or none) is refused.
    assert db.record_hook_event(_hook(9, HookEventKind.TURN_FINISHED, sandbox="beta")).outcome is (
        HookOutcome.UNKNOWN_SESSION
    )
    assert len(db.hook_events_after(0)) == 4


ACCESS_TABLES = {"meta", "sandboxes", "session_tokens", "cutoffs", "sqlite_sequence"}


def test_access_db_holds_only_what_the_proxy_may_read(db: Store) -> None:
    """The proxy-readable file has token checks, policy snapshots, the epoch and cutoffs; no operator state."""
    _issue(db)
    db.create_challenge("c" * 64, purpose="login", bound_to="", at=utc_now(), expires_at=utc_now() + timedelta(1))
    conn = sqlite3.connect(str(db.publish_to))
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert tables == ACCESS_TABLES
    dump = "\n".join(conn.iterdump())
    for operator_only in ("operator_sessions", "operator_credentials", "webauthn_challenges", "operation_json",
                          "enrollment_codes", "last_prompt", "c" * 64):  # fmt: skip
        assert operator_only not in dump


def test_the_proxy_reader_cannot_write_or_lock(db: Store) -> None:
    token = _issue(db)
    assert db.publish_to is not None
    reader = AccessReader(db.publish_to, schema_version=SCHEMA_VERSION)
    assert reader.check_token(hash_token(token)).status is TokenStatus.VALID
    assert reader.get_sandbox("alpha").definition is not None  # type: ignore[union-attr]
    assert reader.running_sandboxes() == ["alpha"]
    with pytest.raises(sqlite3.OperationalError):
        reader._conn.execute("UPDATE session_tokens SET revoked_at = NULL")  # noqa: SLF001
    with pytest.raises(sqlite3.OperationalError):
        reader._conn.execute("UPDATE sandboxes SET access = 'enabled'")  # noqa: SLF001
    # The reader holds a read transaction open (as a hostile proxy could): operator writes are not delayed.
    reader._conn.execute("BEGIN")  # noqa: SLF001
    reader._conn.execute("SELECT * FROM session_tokens").fetchall()  # noqa: SLF001
    started = time.monotonic()
    db.end_session("session-0001", at=utc_now(), reason="test")
    assert time.monotonic() - started < 1.0
    reader.close()
    fresh = AccessReader(db.publish_to, schema_version=SCHEMA_VERSION)  # the published snapshot has the change
    assert fresh.check_token(hash_token(token)).status is TokenStatus.REVOKED
    fresh.close()


async def test_the_proxy_reopens_a_replaced_snapshot(db: Store) -> None:
    token = _issue(db)
    assert db.publish_to is not None
    access = AsyncAccess(db.publish_to, schema_version=SCHEMA_VERSION)
    assert (await access.run(lambda a: a.check_token(hash_token(token)))).valid
    _suspend(db)
    assert (await access.run(lambda a: a.check_token(hash_token(token)))).status is TokenStatus.SUSPENDED
    await access.close()


async def test_the_reader_reads_exactly_the_file_it_identified(db: Store) -> None:
    """Review N2: identity and contents come from one descriptor; a later publish is a new file, seen as such."""
    import os

    from src.store.access import AccessReader

    token = _issue(db)
    assert db.publish_to is not None
    reader = AccessReader(db.publish_to, schema_version=SCHEMA_VERSION)
    try:
        first = reader.identity
        assert reader.check_token(hash_token(token)).valid
        _suspend(db)  # publishes a new snapshot
        info = os.stat(db.publish_to)
        assert (info.st_dev, info.st_ino) != first
        assert reader.check_token(hash_token(token)).valid  # still the old file, under the old identity
    finally:
        reader.close()


async def test_every_publish_has_a_newer_generation_and_older_ones_are_refused(db: Store) -> None:
    from src.store.access import AccessReader, AccessUnavailable

    assert db.publish_to is not None
    before = AccessReader(db.publish_to, schema_version=SCHEMA_VERSION)
    old_copy = db.publish_to.with_name("old.db")
    old_copy.write_bytes(db.publish_to.read_bytes())
    before.close()
    access = AsyncAccess(db.publish_to, schema_version=SCHEMA_VERSION)
    _suspend(db)
    await access.run(lambda a: a.revocation_epoch())
    newer = AccessReader(db.publish_to, schema_version=SCHEMA_VERSION)
    assert newer.generation > before.generation
    newer.close()
    old_copy.replace(db.publish_to)  # an older snapshot put back in place
    with pytest.raises(AccessUnavailable, match="older"):
        await access.run(lambda a: a.revocation_epoch())
    await access.close()


def test_a_failed_publish_never_repeats_the_write(db: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review N3: the cutoff is committed once; only the publish is tried again (now, then on the next call)."""
    real = Store.publish
    failures = {"left": 0}

    def flaky(self: Store) -> None:
        if failures["left"]:
            failures["left"] -= 1
            raise sqlite3.OperationalError("disk I/O error")
        real(self)

    monkeypatch.setattr(Store, "publish", flaky)
    db.record_sandbox_state("alpha", SandboxState.RUNNING, utc_now())
    failures["left"] = 2  # the publish and its immediate retry
    cutoff = _suspend(db)  # no exception: the write is committed
    assert cutoff is not None and db.publish_pending
    assert len(db._all("SELECT * FROM access.cutoffs")) == 1  # noqa: SLF001
    db.retry_publish()
    assert not db.publish_pending


def test_orphan_snapshot_temporaries_are_swept(tmp_path: Path, db: Store) -> None:
    assert db.publish_to is not None
    orphan = db.publish_to.with_name(f".{db.publish_to.name}.0123456789abcdef.tmp")
    orphan.write_bytes(b"half a snapshot")
    db.close()
    again = Store(db.path, publish_to=db.publish_to)
    assert not orphan.exists()
    again.close()


def test_a_repeated_ack_publishes_nothing(db: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    db.record_sandbox_state("alpha", SandboxState.RUNNING, utc_now())
    cutoff = _suspend(db)
    assert cutoff is not None
    published: list[int] = []
    real = Store.publish

    def counting(self: Store) -> None:
        published.append(1)
        real(self)

    monkeypatch.setattr(Store, "publish", counting)
    assert db.ack_cutoff(cutoff.cutoff_id, side="sandbox_facing", streams_closed=1, at=utc_now()) is True
    assert db.ack_cutoff(cutoff.cutoff_id, side="sandbox_facing", streams_closed=1, at=utc_now()) is False
    assert published == [1]  # review N4: only the change was published


async def test_a_publish_racing_the_open_is_unavailable(db: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review L1: SQLite may open the path (not the pinned descriptor); a snapshot replaced meanwhile, or a failed
    open, is AccessUnavailable (a 503), and the next call reads the new snapshot."""
    from src.store import access as access_mod
    from src.store.access import AccessReader, AccessUnavailable

    assert db.publish_to is not None
    real = access_mod.sqlite3.connect
    raced = {"done": False}

    def racing(*args: object, **kwargs: object) -> sqlite3.Connection:
        if not raced["done"]:
            raced["done"] = True
            db.publish()  # a new snapshot renamed into place between the descriptor's open and SQLite's
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(access_mod.sqlite3, "connect", racing)
    with pytest.raises(AccessUnavailable, match="replaced while it was opened"):
        AccessReader(db.publish_to, schema_version=SCHEMA_VERSION)
    AccessReader(db.publish_to, schema_version=SCHEMA_VERSION).close()  # the next open is fine

    def failing(*_args: object, **_kwargs: object) -> sqlite3.Connection:
        raise sqlite3.OperationalError("unable to open database file")

    monkeypatch.setattr(access_mod.sqlite3, "connect", failing)
    with pytest.raises(AccessUnavailable):
        AccessReader(db.publish_to, schema_version=SCHEMA_VERSION)


async def test_an_older_snapshot_is_logged_once_per_outage(db: Store, caplog: pytest.LogCaptureFixture) -> None:
    """Review L2."""
    import logging

    from src.store.access import AccessUnavailable

    assert db.publish_to is not None
    old_copy = db.publish_to.with_name("old.db")
    old_copy.write_bytes(db.publish_to.read_bytes())
    access = AsyncAccess(db.publish_to, schema_version=SCHEMA_VERSION)
    _suspend(db)
    await access.run(lambda a: a.revocation_epoch())
    caplog.set_level(logging.WARNING, logger="src.store.access")
    for _ in range(3):
        stale = db.publish_to.with_name(f"stale-{_}.db")
        stale.write_bytes(old_copy.read_bytes())
        stale.replace(db.publish_to)  # a new inode each time, still the older generation
        with pytest.raises(AccessUnavailable):
            await access.run(lambda a: a.revocation_epoch())
    assert len([r for r in caplog.records if "went back" in r.message]) == 1
    db.publish()
    await access.run(lambda a: a.revocation_epoch())  # current again
    assert any("current again" in r.message for r in caplog.records)
    await access.close()


def test_a_failed_publish_is_pending_for_every_store(db: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review L3: the supervisor's stop lane is a second Store; a publish that failed in either is retried by both."""
    stop_lane = Store(db.path, publish_to=db.publish_to)
    try:
        real = Store.publish
        failing = {"on": True}

        def flaky(self: Store) -> None:
            if failing["on"]:
                raise sqlite3.OperationalError("disk I/O error")
            real(self)

        monkeypatch.setattr(Store, "publish", flaky)
        stop_lane.record_sandbox_state("alpha", SandboxState.RUNNING, utc_now())
        assert stop_lane.publish_pending and db.publish_pending
        failing["on"] = False
        db.retry_publish()  # the main store's next call
        assert not stop_lane.publish_pending and not db.publish_pending
    finally:
        stop_lane.close()


def test_a_reset_of_only_one_file_is_refused(tmp_path: Path, db: Store) -> None:
    db.close()
    db.path.unlink()
    with pytest.raises(StoreError, match="access.db"):
        Store(db.path)


# ---------------------------------------------------------------------------
# Two processes at once
# ---------------------------------------------------------------------------


def _worker(path: str, sandbox: str, rounds: int, queue: multiprocessing.Queue) -> None:  # type: ignore[type-arg]
    try:
        store = Store(Path(path), busy_timeout_ms=10_000)
        now = utc_now()
        store.record_sandbox_started(sandbox, make_definition(sandbox), definition_sha256="0" * 64,
                                     state=SandboxState.RUNNING, at=now)  # fmt: skip
        for index in range(rounds):
            session = f"{sandbox}-session-{index:04d}"
            store.create_session(session, sandbox, Harness.CLAUDE_CODE, has_hooks=True, at=utc_now())
            token = mint_session_token()
            binding = TokenBinding(sandbox, session, Harness.CLAUDE_CODE, ModelProvider.ANTHROPIC)
            store.issue_token(hash_token(token), binding, at=utc_now())
            assert store.check_token(hash_token(token)).valid
            store.append_security_event(
                SecurityEvent(event_id=new_opaque_id(), sandbox=sandbox, source=EventSource.CONTROL_PLANE,
                              kind=SecurityEventKind.CREDENTIAL_REJECTED, severity=Severity.WARNING,
                              occurred_at=utc_now(), summary=f"round {index}")
            )  # fmt: skip
            if index % 2:
                store.end_session(session, at=utc_now(), reason="test")
        store.close()
        queue.put(("ok", sandbox))
    except Exception as exc:  # pragma: no cover - reported to the parent
        queue.put(("error", repr(exc)))


def test_concurrent_access_from_two_processes(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    Store(path).close()
    ctx = multiprocessing.get_context("spawn")
    queue = ctx.Queue()
    workers = [ctx.Process(target=_worker, args=(str(path), name, 60, queue)) for name in ("alpha", "beta")]
    for worker in workers:
        worker.start()
    results = [queue.get(timeout=60) for _ in workers]
    for worker in workers:
        worker.join(timeout=30)
    assert sorted(results) == [("ok", "alpha"), ("ok", "beta")]
    store = Store(path)
    assert len(store.security_events_after(0, limit=1000)) == 120
    assert len(store.list_sessions(live_only=True)) == 60
    assert store.revocation_epoch() == 60


def test_reading_a_pending_publish_never_waits_for_a_publish_in_progress(db: Store) -> None:
    """The event loop reads it for the system alarm; a publish (VACUUM, fsync) can take long."""
    from src.store import store as store_module

    with store_module._PUBLISH_LOCK:  # noqa: SLF001 - a publish under way on another thread
        done = threading.Event()
        threading.Thread(target=lambda: (db.publish_pending_since, done.set())).start()
        assert done.wait(1.0)
