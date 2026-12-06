"""A freeze or shut down is kept, retried and shown as not confirmed until the launcher reports it done."""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import AsyncIterator

import pytest
from conftest import make_definition, resume
from shared_data.common import Harness
from shared_data.launcher import LauncherAction, LauncherReason, SandboxState
from shared_data.operator_api import (
    AccessState,
    RequestedOutcome,
    SecurityEventKind,
    ShutdownCause,
    SystemAlarmKind,
)
from shared_data.runs import RunEndReason
from test_supervisor import _supervisor, runner, secret  # noqa: F401 - fixtures

from src.clock import utc_now
from src.store import AsyncStore, Store
from src.supervisor import SessionSupervisor, SupervisorError


@pytest.fixture
async def sup(tmp_path, store, launcher, runner) -> AsyncIterator[SessionSupervisor]:  # noqa: F811
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    supervisor.stopper._ack_timeout = 0.1  # noqa: SLF001 - no sandbox-facing process here
    yield supervisor
    await supervisor.aclose(close_store=False)


async def _events(store: AsyncStore) -> list[str]:
    return [e.summary for _, e in await store.run(lambda s: s.security_events_after(0))
            if e.kind in (SecurityEventKind.SANDBOX_STATE_CHANGED, SecurityEventKind.LAUNCHER_FAILED)]  # fmt: skip


async def test_an_unconfirmed_freeze_is_kept_shown_and_retried_until_the_launcher_confirms(sup, store, launcher):
    await sup.start_sandbox("alpha")
    launcher.fail[LauncherAction.FREEZE] = LauncherReason.STATE_NOT_REACHED
    result = await sup.security_stop("alpha")
    assert result.process_stop is not None and not result.process_stop.confirmed
    summary = await sup.get_sandbox("alpha")
    request = summary.outcome_request
    assert summary.state is SandboxState.RUNNING and summary.access is AccessState.SUSPENDED
    assert request is not None and request.outcome is RequestedOutcome.FROZEN and request.launcher_reached
    assert request.observed_state is SandboxState.RUNNING and request.reason is LauncherReason.STATE_NOT_REACHED
    events = await _events(store)

    await sup.enforce_outcomes()  # the launcher still refuses, the same way: retried, no new event
    assert [a for a, _ in launcher.calls].count(LauncherAction.FREEZE) == 2
    assert await _events(store) == events

    del launcher.fail[LauncherAction.FREEZE]
    await sup.enforce_outcomes()
    summary = await sup.get_sandbox("alpha")
    assert summary.outcome_request is None and summary.state is SandboxState.FROZEN
    assert (await _events(store))[-1] == "Launcher freeze: observed frozen (confirmed)"


async def test_an_unreachable_launcher_is_retried_and_shown(sup, store, launcher):
    await sup.start_sandbox("alpha")
    launcher.garble.add(LauncherAction.FREEZE)  # an unusable answer: the launcher was not reached
    await sup.security_stop("alpha")
    request = (await sup.get_sandbox("alpha")).outcome_request
    assert request is not None and not request.launcher_reached and request.observed_state is None
    launcher.garble.clear()
    await sup.enforce_outcomes()
    assert (await sup.get_sandbox("alpha")).outcome_request is None


async def test_an_unconfirmed_shut_down_keeps_the_run_open_and_recording(sup, store, launcher):
    await sup.start_sandbox("alpha")
    await sup.open_session("alpha", Harness.CLAUDE_CODE)
    run_id = (await store.run(lambda s: s.get_sandbox("alpha"))).run_id  # type: ignore[union-attr]
    launcher.fail[LauncherAction.STOP] = LauncherReason.STATE_NOT_REACHED
    result = await sup.stop_sandbox("alpha")
    assert result.process_stop is not None and not result.process_stop.confirmed
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.run_id == run_id  # still the live run
    assert record.outcome_request is not None and record.outcome_request.outcome is RequestedOutcome.STOPPED
    assert "alpha" in sup.runs.watchers  # the workspace is still recorded
    run = await store.run(lambda s: s.get_run("alpha", run_id))
    assert run is not None and run.ended_at is None and run.seal_digest is None
    with pytest.raises(SupervisorError) as refused:
        await sup.start_sandbox("alpha")
    assert refused.value.code == "shut_down_unconfirmed"

    del launcher.fail[LauncherAction.STOP]
    await sup.enforce_outcomes()
    run = await store.run(lambda s: s.get_run("alpha", run_id))
    assert run is not None and run.end_reason == RunEndReason.SHUT_DOWN.value and run.seal_digest is not None
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.outcome_request is None and record.run_id is None
    assert await store.run(lambda s: s.list_sessions("alpha", live_only=True)) == []


async def test_a_pending_freeze_is_enforced_after_a_restart(tmp_path, store, launcher, runner):  # noqa: F811
    first = await _supervisor(tmp_path, store, launcher, runner)
    first.stopper._ack_timeout = 0.1  # noqa: SLF001
    await first.start_sandbox("alpha")
    launcher.fail[LauncherAction.FREEZE] = LauncherReason.STATE_NOT_REACHED
    await first.security_stop("alpha")
    await first.aclose(close_store=False)
    del launcher.fail[LauncherAction.FREEZE]
    again = await _supervisor(tmp_path, store, launcher, runner)  # reconcile picks the request up
    try:
        record = await store.run(lambda s: s.get_sandbox("alpha"))
        assert record is not None and record.outcome_request is None and launcher.states["alpha"] is SandboxState.FROZEN
    finally:
        await again.aclose(close_store=False)


async def test_resume_is_refused_until_the_freeze_is_confirmed_or_the_sandbox_shut_down(sup, store, launcher):
    await sup.start_sandbox("alpha")
    launcher.fail[LauncherAction.FREEZE] = LauncherReason.STATE_NOT_REACHED
    await sup.security_stop("alpha")
    with pytest.raises(SupervisorError) as refused:
        await resume(sup)
    assert refused.value.code == "outcome_unconfirmed" and "Shut down is the way out" in str(refused.value)
    assert LauncherAction.THAW not in [a for a, _ in launcher.calls]  # the launcher is never asked
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.SUSPENDED and record.outcome_request is not None
    # Shut down (with its step-up) is the way out; it cuts the sandbox off, and Start then needs a step-up.
    result = await sup.stop_sandbox("alpha", confirmed_cut_off=True)
    assert result.process_stop is not None and result.process_stop.confirmed
    with pytest.raises(SupervisorError) as refused:
        await resume(sup)
    assert refused.value.code == "not_frozen"
    await sup.start_sandbox("alpha", confirmed_cut_off=True)


async def test_resume_works_once_the_freeze_is_confirmed(sup, store, launcher):
    await sup.start_sandbox("alpha")
    launcher.fail[LauncherAction.FREEZE] = LauncherReason.STATE_NOT_REACHED
    await sup.security_stop("alpha")
    del launcher.fail[LauncherAction.FREEZE]
    await sup.enforce_outcomes()
    summary = await resume(sup)
    assert summary.access is AccessState.ENABLED and summary.state is SandboxState.RUNNING


async def test_a_shut_down_is_never_lowered_to_a_freeze(store):
    await store.run(lambda s: s.record_sandbox_started("alpha", make_definition(), definition_sha256="0" * 64,
                                                       state=SandboxState.RUNNING, at=utc_now()))  # fmt: skip
    await store.run(lambda s: s.request_outcome("alpha", RequestedOutcome.STOPPED, at=utc_now(),
                                                shutdown=ShutdownCause.OPERATOR))  # fmt: skip
    kept = await store.run(lambda s: s.request_outcome("alpha", RequestedOutcome.FROZEN, at=utc_now()))
    assert kept.outcome is RequestedOutcome.STOPPED
    before, after = await store.run(lambda s: s.outcome_attempted("alpha", sent_at=utc_now(), at=utc_now(),
                                                                  observed=SandboxState.FROZEN))  # fmt: skip
    assert before is not None and after is not None and after.observed_state is SandboxState.FROZEN  # not stopped
    before, after = await store.run(lambda s: s.outcome_attempted("alpha", sent_at=utc_now(), at=utc_now(),
                                                                  observed=SandboxState.ABSENT))  # fmt: skip
    assert before is not None and after is None  # settled
    assert await store.run(lambda s: s.pending_outcomes()) == []



async def test_an_answer_to_a_call_sent_before_the_request_never_settles_it(store):
    await store.run(lambda s: s.record_sandbox_started("alpha", make_definition(), definition_sha256="0" * 64,
                                                       state=SandboxState.RUNNING, at=utc_now()))  # fmt: skip
    sent = utc_now()  # a status call already under way
    request = await store.run(lambda s: s.request_outcome("alpha", RequestedOutcome.STOPPED, at=utc_now(),
                                                          shutdown=ShutdownCause.OPERATOR))  # fmt: skip
    before, after = await store.run(lambda s: s.outcome_attempted("alpha", sent_at=sent, at=utc_now(),
                                                                  observed=SandboxState.ABSENT))  # fmt: skip
    assert before == after == request  # ignored: it says nothing about the request
    assert [r for _, r in await store.run(lambda s: s.pending_outcomes())] == [request]


async def test_retries_act_on_the_request_as_it_is_under_the_lock(sup, store, launcher):
    await sup.start_sandbox("alpha")
    launcher.fail[LauncherAction.FREEZE] = LauncherReason.STATE_NOT_REACHED
    await sup.security_stop("alpha")
    freezes = [a for a, _ in launcher.calls].count(LauncherAction.FREEZE)
    async with sup._lock("alpha"):  # noqa: SLF001 - the freeze is observed while the retry waits for the lock
        retry = asyncio.create_task(sup.enforce_outcomes())
        await asyncio.sleep(0.1)
        launcher.states["alpha"] = SandboxState.FROZEN  # frozen after all (seen by a status call)
        await sup.refresh_state("alpha")
    await retry
    assert [a for a, _ in launcher.calls].count(LauncherAction.FREEZE) == freezes  # the stale request is not acted on


async def test_no_session_opens_while_a_shut_down_is_unconfirmed(sup, store, launcher):
    await sup.start_sandbox("alpha")
    launcher.fail[LauncherAction.STOP] = LauncherReason.STATE_NOT_REACHED
    await sup.stop_sandbox("alpha")
    with pytest.raises(SupervisorError) as refused:
        await sup.open_session("alpha", Harness.CLAUDE_CODE)
    assert refused.value.code == "shut_down_unconfirmed"


async def test_a_freeze_that_cannot_be_kept_for_retrying_is_a_system_alarm(sup, store, launcher, monkeypatch):
    await sup.start_sandbox("alpha")

    def broken(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(Store, "request_outcome", broken)
    result = await sup.security_stop("alpha")
    assert result.process_stop is not None and result.process_stop.confirmed  # the freeze itself happened
    [alarm] = [a for a in sup.system_alarms() if a.kind is SystemAlarmKind.OUTCOME_NOT_RECORDED]
    assert alarm.sandbox == "alpha" and "not retried" in alarm.message


async def test_a_run_that_cannot_be_sealed_after_a_shut_down_is_a_system_alarm(sup, store, launcher, monkeypatch):
    await sup.start_sandbox("alpha")

    async def broken(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(sup.runs, "end", broken)
    result = await sup.stop_sandbox("alpha")
    assert result.process_stop is not None and result.process_stop.confirmed
    [alarm] = [a for a in sup.system_alarms() if a.kind is SystemAlarmKind.RUN_NOT_SEALED]
    assert alarm.sandbox == "alpha" and "OSError" in alarm.message and "No space left" not in alarm.message


async def test_a_slow_shut_down_never_holds_up_another_sandboxs_freeze(tmp_path, sup, store, launcher):
    """Review N8: outcomes are enforced per sandbox in tasks of their own and a confirmed shut down's run is ended
    in another, so alpha's long final scan cannot delay beta's freeze, nor the next retry round."""
    from test_supervisor import write_project

    write_project(tmp_path, "beta")
    secrets = tmp_path / "runner-secrets"
    (secrets / "beta").write_text((secrets / "alpha").read_text())  # the one fake runner answers for both
    await sup.start_sandbox("alpha")
    await sup.start_sandbox("beta")
    launcher.fail[LauncherAction.STOP] = LauncherReason.STATE_NOT_REACHED
    launcher.fail[LauncherAction.FREEZE] = LauncherReason.STATE_NOT_REACHED
    await sup.stop_sandbox("alpha")  # not confirmed: retried
    await sup.security_stop("beta")  # not confirmed: retried
    del launcher.fail[LauncherAction.STOP], launcher.fail[LauncherAction.FREEZE]
    release = asyncio.Event()
    real_end = sup.runs.end

    async def slow_end(name, *args, **kwargs):  # type: ignore[no-untyped-def]
        if name == "alpha":
            await release.wait()  # alpha's final scan takes as long as it takes
        return await real_end(name, *args, **kwargs)

    sup.runs.end = slow_end  # type: ignore[method-assign]
    await asyncio.wait_for(sup.enforce_outcomes(wait=False), 2.0)  # the periodic round: never waits for alpha
    for _ in range(100):
        if (await sup.get_sandbox("beta")).state is SandboxState.FROZEN:
            break
        await asyncio.sleep(0.02)
    assert (await sup.get_sandbox("beta")).state is SandboxState.FROZEN  # while alpha's run is still being ended
    assert not sup._shutdowns["alpha"].done()  # noqa: SLF001
    await asyncio.wait_for(sup.enforce_outcomes(wait=False), 2.0)  # the next round is not held up either
    release.set()
    await asyncio.wait_for(sup._shutdowns["alpha"], 5.0)  # noqa: SLF001
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.run_id is None  # its run was ended and sealed
