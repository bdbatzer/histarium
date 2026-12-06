"""Emergency freeze suspends, Resume continues the same processes, and the freeze timeout shuts a frozen sandbox down.

The owner's condition: nothing in a sandbox and nothing the proxy can do resumes a frozen sandbox or lifts a
suspension; only the operator's Resume (the operator API, with a passkey step-up; the route tests cover the
step-up) does, after the launcher confirmed the container running. The RPC contract has no such method
(``shared_data/tests/test_control_plane_rpc.py``) and the launcher refuses ``thaw`` from any other peer
(``launcher/tests/test_server.py``).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from conftest import make_definition, resume
from shared_data.common import Harness
from shared_data.launcher import LauncherAction, LauncherReason, SandboxState
from shared_data.operator_api import (
    AccessState,
    FreezeTrigger,
    SecurityEventKind,
    SessionProcessState,
    ShutdownCause,
    StopReason,
    Suspension,
)
from shared_data.runs import RunEndReason
from shared_data.sessions import HookEventKind, HookEventReport
from test_supervisor import _supervisor, runner, secret  # noqa: F401 - fixtures

from src.clock import utc_now
from src.security_stop import describe_freeze, freeze_cause
from src.store import AsyncStore, TokenStatus
from src.supervisor import SessionSupervisor, SupervisorError
from src.tokens import hash_token


@pytest.fixture
async def sup(tmp_path, store, launcher, runner) -> AsyncIterator[SessionSupervisor]:  # noqa: F811
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    supervisor.stopper._ack_timeout = 0.1  # noqa: SLF001 - no sandbox-facing process here
    yield supervisor
    await supervisor.aclose(close_store=False)


async def _kinds(store: AsyncStore) -> list[SecurityEventKind]:
    return [e.kind for _, e in await store.run(lambda s: s.security_events_after(0))]


async def _token_status(store: AsyncStore, token: str) -> TokenStatus:
    return (await store.run(lambda s: s.check_token(hash_token(token)))).status


async def _age_freeze(store: AsyncStore, name: str = "alpha") -> None:
    """Move the stored freeze back so its deadline (frozen_at + the definition's 60 minutes) has passed."""
    record = await store.run(lambda s: s.get_sandbox(name))
    assert record is not None and record.suspension is not None
    old = record.suspension
    hour = timedelta(minutes=61)
    aged = Suspension(causes=tuple(c.model_copy(update={"at": c.at - hour}) for c in old.causes),
                      frozen_at=old.frozen_at - hour, shutdown_at=old.shutdown_at - hour)  # fmt: skip

    def write(s) -> None:  # type: ignore[no-untyped-def]
        with s._write() as cur:  # noqa: SLF001 - test-only: what an hour of waiting would do
            cur.execute("UPDATE sandboxes SET suspension_json = ? WHERE name = ?", (aged.model_dump_json(), name))

    await store.run(write)


async def _frozen_with_a_session(sup: SessionSupervisor, runner) -> tuple[str, str]:  # type: ignore[no-untyped-def]  # noqa: F811
    await sup.start_sandbox("alpha")
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE)
    [token] = runner.received_tokens
    await sup.security_stop("alpha")
    return view.session_id, token


# -- Resume -----------------------------------------------------------------------------------------------------


async def test_resume_thaws_first_and_then_the_same_sessions_continue(sup, store, launcher, runner):  # noqa: F811
    session_id, token = await _frozen_with_a_session(sup, runner)
    assert await _token_status(store, token) is TokenStatus.SUSPENDED
    session = await store.run(lambda s: s.get_session(session_id))
    assert session is not None and session.live and session.process_state is SessionProcessState.UNKNOWN
    order: list[str] = []

    async def on_action(action: LauncherAction, _sandbox: str) -> None:
        if action is LauncherAction.THAW:  # never restore tokens before the launcher confirmed the container running
            order.append(f"thaw while {(await _token_status(store, token)).value}")

    launcher.on_action = on_action
    summary = await resume(sup)
    assert order == ["thaw while suspended"]
    assert summary.access is AccessState.ENABLED and summary.state is SandboxState.RUNNING
    assert summary.suspension is None
    assert await _token_status(store, token) is TokenStatus.VALID
    session = await store.run(lambda s: s.get_session(session_id))
    assert session is not None and session.live and session.process_state is SessionProcessState.RUNNING
    assert [a for a, _ in launcher.calls].count(LauncherAction.START) == 1  # the same container
    events = [e for _, e in await store.run(lambda s: s.security_events_after(0))]
    [resumed] = [e for e in events if e.kind is SecurityEventKind.SANDBOX_RESUMED]
    assert "Emergency freeze by the operator" in resumed.summary and "1 live session(s) continue" in resumed.summary
    assert "alpha" in sup._watchers  # noqa: SLF001 - its hook events are watched again


async def test_a_thaw_the_launcher_does_not_confirm_keeps_the_suspension(sup, store, launcher, runner):  # noqa: F811
    _, token = await _frozen_with_a_session(sup, runner)
    launcher.fail[LauncherAction.THAW] = LauncherReason.STATE_NOT_REACHED
    with pytest.raises(SupervisorError) as refused:
        await resume(sup)
    assert refused.value.code == "launcher_refused" and refused.value.launcher is not None
    assert await _token_status(store, token) is TokenStatus.SUSPENDED
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.SUSPENDED and record.suspension is not None
    launcher.garble.add(LauncherAction.THAW)  # an unusable answer: the launcher was not reached
    del launcher.fail[LauncherAction.THAW]
    with pytest.raises(SupervisorError) as unreachable:
        await resume(sup)
    assert unreachable.value.code == "launcher_unavailable"
    assert await _token_status(store, token) is TokenStatus.SUSPENDED
    launcher.garble.clear()
    await resume(sup)
    assert await _token_status(store, token) is TokenStatus.VALID


async def test_a_freeze_that_arrives_while_resuming_wins(sup, store, launcher, runner):  # noqa: F811
    _, token = await _frozen_with_a_session(sup, runner)

    async def on_action(action: LauncherAction, sandbox: str) -> None:
        if action is LauncherAction.THAW:  # a stop_sandbox match reported by the proxy, mid-resume
            launcher.on_action = None
            await sup.proxy_cut_off(sandbox, rules=("x",), session_id=None)

    launcher.on_action = on_action
    with pytest.raises(SupervisorError) as refused:
        await resume(sup)
    # Refused in the same transaction that would lift it: the new freeze is requested and not yet confirmed, or
    # (confirmed already) it is a newer cutoff than the one the resume began with.
    assert refused.value.code in ("outcome_unconfirmed", "frozen_again")
    assert await _token_status(store, token) is TokenStatus.SUSPENDED
    assert SecurityEventKind.SANDBOX_RESUMED not in await _kinds(store)


async def test_hook_events_and_runner_reports_never_resume(sup, store, launcher, runner):  # noqa: F811
    session_id, token = await _frozen_with_a_session(sup, runner)
    for seq, kind in enumerate(HookEventKind, 1):
        report = HookEventReport(type="hook_event", session_id=session_id, seq=seq, kind=kind,
                                 reported_at=utc_now())  # fmt: skip
        await sup._record_hook("alpha", report)  # noqa: SLF001 - what the runner's event stream feeds
    await sup.sweep_sessions()
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.SUSPENDED
    assert LauncherAction.THAW not in [a for a, _ in launcher.calls]
    assert await _token_status(store, token) in (TokenStatus.SUSPENDED, TokenStatus.REVOKED)  # exited: revoked


async def test_resume_is_refused_unless_the_sandbox_is_frozen(sup, store, launcher, runner):  # noqa: F811
    await sup.start_sandbox("alpha")
    with pytest.raises(SupervisorError) as refused:
        await resume(sup)
    assert refused.value.code == "not_frozen"
    assert LauncherAction.THAW not in [a for a, _ in launcher.calls]


# -- what froze it ----------------------------------------------------------------------------------------------


def test_the_freeze_cause_names_only_rules_the_definition_has() -> None:
    definition = make_definition(secret_rules=[
        {"name": "prod-db", "action": "stop_sandbox", "contains": "hunter2-prod"},
        {"name": "aws-key", "action": "block", "regex": "AKIA[0-9A-Z]{16}"},
    ])  # fmt: skip
    assert freeze_cause(definition, ("prod-db",)) == (FreezeTrigger.SECRET_RULE, ("prod-db",))
    assert freeze_cause(definition, ("cp-credential-anthropic",)) == (FreezeTrigger.CREDENTIAL, ())
    assert freeze_cause(definition, ("prod-db", "cp-credential-openai")) == (FreezeTrigger.CREDENTIAL, ("prod-db",))
    assert freeze_cause(definition, ("aws-key",)) == (FreezeTrigger.UNKNOWN_RULE, ())  # not a stop_sandbox rule
    assert freeze_cause(definition, ("made-up", "prod-db")) == (FreezeTrigger.UNKNOWN_RULE, ("prod-db",))
    assert freeze_cause(None, ("prod-db",)) == (FreezeTrigger.UNKNOWN_RULE, ())
    assert describe_freeze(FreezeTrigger.SECRET_RULE, ("prod-db",)) == "secret rule prod-db matched"
    assert "made-up" not in describe_freeze(*freeze_cause(definition, ("made-up",)))


async def test_a_proxy_freeze_records_its_rule_and_time(tmp_path, store, launcher, runner):  # noqa: F811
    from test_supervisor import write_project

    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    try:  # (_supervisor writes the default definition)
        write_project(tmp_path, "alpha", "name: alpha\nworkspace: alpha\nharnesses: [claude-code]\nimage: a:b\n"
                      "security: {freeze_timeout_minutes: 15}\nsecret_rules:\n"
                      "  - {name: prod-db, action: stop_sandbox, contains: hunter2-prod}\n")  # fmt: skip
        await supervisor.start_sandbox("alpha")
        before = utc_now()
        await supervisor.proxy_cut_off("alpha", rules=("prod-db",), session_id=None)
        record = await store.run(lambda s: s.get_sandbox("alpha"))
        assert record is not None and record.suspension is not None
        [cause] = record.suspension.causes
        assert (cause.trigger, cause.rules) == (FreezeTrigger.SECRET_RULE, ("prod-db",))
        assert before <= record.suspension.frozen_at <= utc_now()
        assert record.suspension.shutdown_at == record.suspension.frozen_at + timedelta(minutes=15)
    finally:
        await supervisor.aclose(close_store=False)


# -- the freeze timeout -----------------------------------------------------------------------------------------


async def test_a_frozen_sandbox_not_resumed_in_time_is_shut_down(sup, store, launcher, runner):  # noqa: F811
    _, token = await _frozen_with_a_session(sup, runner)
    run_id = (await store.run(lambda s: s.get_sandbox("alpha"))).run_id  # type: ignore[union-attr]
    await sup.enforce_freeze_timeouts()  # not due yet
    assert LauncherAction.STOP not in [a for a, _ in launcher.calls]
    await _age_freeze(store)
    await sup.enforce_freeze_timeouts()
    assert (LauncherAction.STOP, "alpha") in launcher.calls
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.CUT_OFF and record.state is SandboxState.STOPPED
    assert record.suspension is None and record.outcome_request is None
    assert await _token_status(store, token) is TokenStatus.REVOKED  # for good
    run = await store.run(lambda s: s.get_run("alpha", run_id))
    assert run is not None and run.end_reason == RunEndReason.FROZEN_THEN_TIMED_OUT.value and run.seal_digest
    [stop] = [s for s in await store.run(lambda s: s.stops_for("alpha")) if s.reason is StopReason.FREEZE_TIMEOUT]
    assert stop.process_stop is not None and stop.process_stop.confirmed
    events = [e for _, e in await store.run(lambda s: s.security_events_after(0))]
    [timed_out] = [e for e in events if e.kind is SecurityEventKind.FREEZE_TIMED_OUT]
    assert "not resumed within its freeze timeout (60 min)" in timed_out.summary
    with pytest.raises(SupervisorError) as refused:  # the next Start needs the operator's step-up
        await sup.start_sandbox("alpha")
    assert refused.value.code == "access_cut_off"


async def test_the_freeze_timeout_survives_a_restart(tmp_path, store, launcher, runner):  # noqa: F811
    first = await _supervisor(tmp_path, store, launcher, runner)
    await first.start_sandbox("alpha")
    await first.security_stop("alpha")
    await first.aclose(close_store=False)
    await _age_freeze(store)  # the deadline passed while the control plane was down
    again = await _supervisor(tmp_path, store, launcher, runner)  # reconcile enforces it
    try:
        record = await store.run(lambda s: s.get_sandbox("alpha"))
        assert record is not None and record.access is AccessState.CUT_OFF
        assert (LauncherAction.STOP, "alpha") in launcher.calls
        assert SecurityEventKind.FREEZE_TIMED_OUT in await _kinds(store)
    finally:
        await again.aclose(close_store=False)


async def test_a_resumed_sandbox_is_never_shut_down_by_an_old_timeout(sup, store, launcher, runner):  # noqa: F811
    _, token = await _frozen_with_a_session(sup, runner)
    await _age_freeze(store)
    resuming = asyncio.create_task(resume(sup))
    await asyncio.sleep(0.05)  # the Resume holds the sandbox's lock
    await sup._freeze_timed_out("alpha")  # noqa: SLF001 - a timeout task that queued behind the Resume
    await resuming
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.ENABLED
    assert LauncherAction.STOP not in [a for a, _ in launcher.calls]
    assert await _token_status(store, token) is TokenStatus.VALID


async def test_the_timeout_also_ends_an_unconfirmed_freeze(sup, store, launcher, runner):  # noqa: F811
    await sup.start_sandbox("alpha")
    launcher.fail[LauncherAction.FREEZE] = LauncherReason.STATE_NOT_REACHED
    await sup.security_stop("alpha")
    await _age_freeze(store)
    await sup.enforce_freeze_timeouts()
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.CUT_OFF and record.outcome_request is None
    runs = await store.run(lambda s: s.list_runs("alpha"))
    assert runs[0].end_reason == RunEndReason.FROZEN_THEN_TIMED_OUT.value


async def test_a_manual_shut_down_keeps_its_own_cause(sup, store, launcher, runner):  # noqa: F811
    await _frozen_with_a_session(sup, runner)
    launcher.fail[LauncherAction.STOP] = LauncherReason.STATE_NOT_REACHED
    await sup.stop_sandbox("alpha", confirmed_cut_off=True)  # not confirmed by the launcher: kept and retried
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.outcome_request is not None
    assert record.outcome_request.shutdown is ShutdownCause.AFTER_FREEZE
    assert (await store.run(lambda s: s.freeze_timeouts_due(utc_now() + timedelta(days=1)))).due == []  # cut off
    del launcher.fail[LauncherAction.STOP]
    await sup.enforce_outcomes()
    runs = await store.run(lambda s: s.list_runs("alpha"))
    assert runs[0].end_reason == RunEndReason.FROZEN_THEN_SHUT_DOWN.value


async def test_a_frozen_sandbox_whose_container_is_gone_is_cut_off(sup, store, launcher, runner):  # noqa: F811
    _, token = await _frozen_with_a_session(sup, runner)
    launcher.states["alpha"] = SandboxState.ABSENT  # the host rebooted
    await sup.refresh_state("alpha")
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.CUT_OFF and record.suspension is None
    assert await _token_status(store, token) is TokenStatus.REVOKED
    with pytest.raises(SupervisorError) as refused:
        await resume(sup)
    assert refused.value.code == "not_frozen"
    await sup.start_sandbox("alpha", confirmed_cut_off=True)


# -- the Fable review of freeze and resume (F1, F2, F4, F5) ------------------------------------------------------


async def test_a_match_while_frozen_adds_its_cause_and_fails_a_resume_confirmed_before(sup, store, launcher, runner):  # noqa: F811
    """F1: a stop_sandbox match (or the proxy's retry) while frozen is never absorbed: its cause is added and a new
    cutoff is recorded, so a Resume confirmed for the earlier freeze fails and the next confirmation names both."""
    from src.security_stop import describe_suspension

    _, token = await _frozen_with_a_session(sup, runner)
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.suspension is not None
    confirmed_for = (await store.run(lambda s: s.latest_cutoff("alpha")), record.suspension.frozen_at)
    await sup.proxy_cut_off("alpha", rules=("cp-credential-anthropic",), session_id=None)
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.suspension is not None
    assert [c.trigger for c in record.suspension.causes] == [FreezeTrigger.OPERATOR, FreezeTrigger.CREDENTIAL]
    assert record.suspension.frozen_at == confirmed_for[1]  # the deadline stays
    assert await store.run(lambda s: s.latest_cutoff("alpha")) != confirmed_for[0]
    text = describe_suspension(record.suspension)
    assert "Emergency freeze by the operator" in text and "one of Histarium's own credentials" in text
    with pytest.raises(SupervisorError) as refused:
        await sup.resume("alpha", expected_cutoff=confirmed_for[0] or 0, frozen_at=confirmed_for[1])
    assert refused.value.code == "frozen_again"
    assert LauncherAction.THAW not in [a for a, _ in launcher.calls]
    assert await _token_status(store, token) is TokenStatus.SUSPENDED


async def test_a_resume_confirmed_for_one_freeze_never_undoes_a_later_one(sup, store, launcher, runner):  # noqa: F811
    """F2: the cutoff and frozen_at the confirmation was bound to are compared under the lock."""
    _, token = await _frozen_with_a_session(sup, runner)
    cutoff = await store.run(lambda s: s.latest_cutoff("alpha"))
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert cutoff is not None and record is not None and record.suspension is not None
    await sup.security_stop("alpha")  # freeze B, after the operator confirmed the Resume of freeze A
    with pytest.raises(SupervisorError) as refused:
        await sup.resume("alpha", expected_cutoff=cutoff, frozen_at=record.suspension.frozen_at)
    assert refused.value.code == "frozen_again"
    assert LauncherAction.THAW not in [a for a, _ in launcher.calls]
    assert await _token_status(store, token) is TokenStatus.SUSPENDED


@pytest.mark.parametrize("launcher_confirms", [True, False])
async def test_a_thaw_whose_suspension_cannot_be_lifted_is_frozen_again(sup, store, launcher, runner, monkeypatch,  # noqa: F811
                                                                        launcher_confirms):  # fmt: skip
    """F4: the container never runs with suspended tokens: it is frozen again, and an unconfirmed re-freeze is a
    system alarm (kept as the requested outcome, so it is retried)."""
    import sqlite3

    from shared_data.operator_api import SystemAlarmKind

    from src.store import Store

    _, token = await _frozen_with_a_session(sup, runner)

    def broken(*_a: object, **_k: object) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(Store, "lift_suspension", broken)
    if not launcher_confirms:
        async def refuse_freeze(action: LauncherAction, _sandbox: str) -> None:
            if action is LauncherAction.THAW:
                launcher.fail[LauncherAction.FREEZE] = LauncherReason.STATE_NOT_REACHED

        launcher.on_action = refuse_freeze
    with pytest.raises(SupervisorError) as refused:
        await resume(sup)
    assert refused.value.code == "resume_failed"
    actions = [a for a, _ in launcher.calls]
    assert actions[actions.index(LauncherAction.THAW) + 1] is LauncherAction.FREEZE  # at once
    assert await _token_status(store, token) is TokenStatus.SUSPENDED
    alarms = {a.kind for a in sup.system_alarms()}
    if launcher_confirms:
        assert launcher.states["alpha"] is SandboxState.FROZEN
        assert SystemAlarmKind.REFREEZE_UNCONFIRMED not in alarms
    else:
        assert SystemAlarmKind.REFREEZE_UNCONFIRMED in alarms
        record = await store.run(lambda s: s.get_sandbox("alpha"))
        assert record is not None and record.outcome_request is not None  # retried by enforce_outcomes
        del launcher.fail[LauncherAction.FREEZE]
        await sup.enforce_outcomes()
        assert SystemAlarmKind.REFREEZE_UNCONFIRMED not in {a.kind for a in sup.system_alarms()}


async def test_an_unreadable_deadline_is_an_alarm_and_never_stops_the_others(tmp_path, store, launcher, runner):  # noqa: F811
    """F5: one bad stored suspension never holds up the freeze timeouts of the other sandboxes."""
    from shared_data.operator_api import SystemAlarmKind
    from test_supervisor import write_project

    from src.clock import utc_now as now

    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    try:
        write_project(tmp_path, "beta")
        for name in ("alpha", "beta"):
            await store.run(lambda s, n=name: s.record_sandbox_started(  # type: ignore[misc]
                n, make_definition(n), definition_sha256="0" * 64, state=SandboxState.RUNNING, at=now()))
            await store.run(lambda s, n=name: s.suspend_sandbox(n, trigger=FreezeTrigger.OPERATOR, reason="t",  # type: ignore[misc]
                                                                at=now()))  # fmt: skip
        await _age_freeze(store, "beta")

        def corrupt(s) -> None:  # type: ignore[no-untyped-def]
            with s._write() as cur:  # noqa: SLF001
                cur.execute("UPDATE sandboxes SET suspension_json = ? WHERE name = 'alpha'", ("{not json",))

        await store.run(corrupt)
        await supervisor.enforce_freeze_timeouts()
        assert (LauncherAction.STOP, "beta") in launcher.calls  # still enforced
        alarms = [(a.kind, a.sandbox) for a in supervisor.system_alarms()]
        assert (SystemAlarmKind.FREEZE_TIMEOUT_UNREADABLE, "alpha") in alarms
    finally:
        await supervisor.aclose(close_store=False)


async def test_a_freeze_whose_suspension_was_not_stored_is_an_alarm_and_start_needs_the_step_up(
    sup, store, launcher, runner, monkeypatch  # noqa: F811
) -> None:
    """F5: frozen by the launcher while the store still says access is enabled: a system alarm, and Start would
    replace the frozen container, so it needs the operator's confirmation."""
    import sqlite3

    from shared_data.operator_api import SystemAlarmKind

    from src.store import Store

    await sup.start_sandbox("alpha")

    def broken(*_a: object, **_k: object) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(Store, "suspend_sandbox", broken)
    await sup.security_stop("alpha")
    assert launcher.states["alpha"] is SandboxState.FROZEN
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.ENABLED  # what the store could not change
    assert SystemAlarmKind.SUSPENSION_NOT_RECORDED in {a.kind for a in sup.system_alarms()}
    await sup.enforce_outcomes()  # the freeze itself is confirmed
    assert await sup.start_needs_confirmation("alpha")
    starts = [a for a, _ in launcher.calls].count(LauncherAction.START)
    with pytest.raises(SupervisorError) as refused:
        await sup.start_sandbox("alpha")
    assert refused.value.code == "frozen_container"
    assert [a for a, _ in launcher.calls].count(LauncherAction.START) == starts  # the frozen container is kept
    monkeypatch.undo()
    await sup.start_sandbox("alpha", confirmed_cut_off=True)  # the operator confirmed with a passkey
    assert SecurityEventKind.STARTED_AFTER_SECURITY_STOP in await _kinds(store)
