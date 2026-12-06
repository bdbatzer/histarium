from __future__ import annotations

import asyncio
import secrets
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import make_config, resume
from fakes import FakeLauncher, FakeRunner
from shared_data.common import Harness, ModelProvider
from shared_data.launcher import LauncherAction, SandboxState
from shared_data.operator_api import (
    SESSION_PROMPT_MAX_CHARS,
    AccessState,
    HarnessStatus,
    SecurityEventKind,
    SessionProcessState,
    StopReason,
)
from shared_data.sessions import HookEventKind, HookEventReport, TerminalExited

from src.clients.launcher import LauncherClient
from src.clients.runner import new_runner_http_session
from src.clock import utc_now
from src.events import SecurityEventPipeline
from src.store import AsyncStore, TokenStatus
from src.supervisor import SessionSupervisor, SupervisorError
from src.tokens import hash_token, mint_session_token

DEFINITION = """\
name: {name}
workspace: {name}
harnesses: [claude-code]
image: histarium-sandbox-{name}:test
extra_domains: [pypi.org]
security: {{freeze_timeout_minutes: 60}}
"""


def write_project(root: Path, name: str, text: str | None = None) -> None:
    (root / "sandboxes" / name).mkdir(parents=True, exist_ok=True)
    (root / "workspaces" / name).mkdir(parents=True, exist_ok=True)
    (root / "sandboxes" / name / "sandbox.yaml").write_text(text or DEFINITION.format(name=name))


@pytest.fixture
def secret(tmp_path: Path) -> str:
    value = secrets.token_urlsafe(32)
    (tmp_path / "runner-secrets").mkdir()
    (tmp_path / "runner-secrets" / "alpha").write_text(value)
    return value


@pytest.fixture
async def runner(secret: str) -> AsyncIterator[FakeRunner]:
    fake = await FakeRunner(secret).start()
    yield fake
    await fake.close()


async def _supervisor(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher, runner: FakeRunner,
                      **config: object) -> SessionSupervisor:  # fmt: skip
    write_project(tmp_path, "alpha")
    cfg = make_config(tmp_path, **config)
    supervisor = SessionSupervisor(
        cfg,
        store=store,
        launcher=LauncherClient(launcher.socket_path),
        events=SecurityEventPipeline(store, tmp_path / "events.jsonl"),
        http=new_runner_http_session(),
        runner_url=lambda _name: runner.url,
        runner_ready_timeout=2.0,
    )
    supervisor.runs.ack_wait = 0.0  # no sandbox-facing process acknowledges here
    supervisor.runs.poll_interval = 0.05
    await supervisor.start()
    return supervisor


@pytest.fixture
async def sup(tmp_path, store, launcher, runner) -> AsyncIterator[SessionSupervisor]:
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    yield supervisor
    await supervisor.aclose(close_store=False)


async def _kinds(store: AsyncStore) -> list[SecurityEventKind]:
    return [e.kind for _, e in await store.run(lambda s: s.security_events_after(0))]


async def test_list_projects_reports_invalid_definitions(sup, tmp_path):
    write_project(tmp_path, "broken", "name: broken\nworkspace: broken\nharnesses: []\nimage: x:y\n")
    catalog = await sup.list_projects()
    assert set(catalog.definitions) == {"alpha"} and "broken" in catalog.errors
    [summary] = await sup.list_sandboxes()
    assert summary.name == "alpha" and summary.policy.providers == (ModelProvider.ANTHROPIC,)


async def test_start_sandbox_and_open_session(sup, store, launcher, runner):
    summary = await sup.start_sandbox("alpha")
    assert summary.state is SandboxState.RUNNING
    assert launcher.calls[:2] == [(LauncherAction.STATUS, "alpha"), (LauncherAction.START, "alpha")]
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE, cols=100, rows=30)
    assert view.process_state is SessionProcessState.RUNNING and view.harness_status is HarnessStatus.UNKNOWN
    [token] = runner.received_tokens
    check = await store.run(lambda s: s.check_token(hash_token(token)))
    assert check.valid and check.binding.provider is ModelProvider.ANTHROPIC  # type: ignore[union-attr]
    assert check.binding.session_id == view.session_id  # type: ignore[union-attr]
    with pytest.raises(SupervisorError) as info:
        await sup.open_session("alpha", Harness.CODEX)
    assert info.value.code == "harness_not_allowed"
    await sup.open_session("alpha", Harness.CLAUDE_CODE, resume=True)
    assert runner.received_resume == [False, True]


async def test_open_session_requires_a_running_sandbox(sup):
    with pytest.raises(SupervisorError) as info:
        await sup.open_session("alpha", Harness.CLAUDE_CODE)
    assert info.value.code == "not_running"


async def test_runner_without_valid_proof_never_gets_a_token(sup, store, runner):
    await sup.start_sandbox("alpha")
    runner.proof = "missing"
    with pytest.raises(SupervisorError) as info:
        await sup.open_session("alpha", Harness.CLAUDE_CODE)
    assert info.value.code == "runner_auth_failed"
    assert runner.received_tokens == []
    assert "start_session" not in runner.commands
    [session] = await store.run(lambda s: s.list_sessions("alpha"))
    assert not session.live
    assert SecurityEventKind.CREDENTIAL_REJECTED in await _kinds(store)


async def test_token_is_revoked_if_the_reply_lacks_proof(sup, store, runner):
    await sup.start_sandbox("alpha")
    runner.proof = "wrong_after_get"
    with pytest.raises(SupervisorError):
        await sup.open_session("alpha", Harness.CLAUDE_CODE)
    [token] = runner.received_tokens
    check = await store.run(lambda s: s.check_token(hash_token(token)))
    assert check.status is TokenStatus.REVOKED


async def test_start_fails_when_the_runner_cannot_prove_itself(sup, runner):
    runner.proof = "wrong"
    with pytest.raises(SupervisorError) as info:
        await sup.start_sandbox("alpha")
    assert info.value.code == "runner_auth_failed"


async def test_launch_failed_is_a_sandbox_reported_event(sup, store, runner):
    await sup.start_sandbox("alpha")
    runner.start_error = "launch_failed"
    with pytest.raises(SupervisorError) as info:
        await sup.open_session("alpha", Harness.CLAUDE_CODE)
    assert info.value.code == "runner_refused"
    events = await store.run(lambda s: s.security_events_after(0))
    [launch] = [e for _, e in events if e.kind is SecurityEventKind.CAGE_LAUNCH_FAILED]
    assert launch.source.value == "sandbox_reported"


async def test_terminal_relay(sup, store, runner):
    await sup.start_sandbox("alpha")
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE)
    bridge = await sup.attach_terminal("alpha", view.session_id)
    frames = bridge.output()
    assert await asyncio.wait_for(anext(frames), 2) == b"welcome\r\n"
    await bridge.send_input(b"ls\r")
    assert await asyncio.wait_for(anext(frames), 2) == b"echo:ls\r"
    await bridge.forward_browser_frame('{"type": "resize", "cols": 90, "rows": 20}')
    from src.supervisor import TerminalProtocolError

    with pytest.raises(TerminalProtocolError):
        await bridge.forward_browser_frame('{"type": "exited", "exit_code": 0, "signal": null}')
    with pytest.raises(TerminalProtocolError):
        await bridge.forward_browser_frame(b"")
    await asyncio.sleep(0.1)
    assert runner.sessions[view.session_id].resizes == [(90, 20)]
    await runner.exit_session(view.session_id, 3)
    rest = [frame async for frame in frames]
    assert rest and isinstance(rest[-1], TerminalExited) and rest[-1].exit_code == 3
    session = await store.run(lambda s: s.get_session(view.session_id))
    assert session is not None and not session.live and session.exit_code == 3


async def test_terminal_closes_a_slow_consumer(sup, runner):
    await sup.start_sandbox("alpha")
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE)
    bridge = await sup.attach_terminal("alpha", view.session_id)
    bridge._limit = 64  # noqa: SLF001 - tiny buffer for the test
    for _ in range(10):
        await bridge.send_input(b"0123456789abcdef")
    for _ in range(50):
        if bridge.closed:
            break
        await asyncio.sleep(0.02)
    assert bridge.closed_reason == "slow consumer: output buffer overflow"


async def test_hook_events_are_recorded_with_provenance(sup, store, runner):
    await sup.start_sandbox("alpha")
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE)
    subscription = sup.subscribe_hook_events("alpha")

    def report(seq: int, kind: HookEventKind, session_id: str = view.session_id) -> HookEventReport:
        return HookEventReport(type="hook_event", session_id=session_id, seq=seq, kind=kind, reported_at=utc_now())

    runner.push_event(report(0, HookEventKind.SESSION_STARTED))
    runner.push_event(report(0, HookEventKind.SESSION_STARTED))  # replayed duplicate
    runner.push_event(report(0, HookEventKind.PROMPT_SUBMITTED, session_id="f" * 32))  # not ours
    runner.push_event(report(1, HookEventKind.WAITING_FOR_PERMISSION))
    received = []
    async for event in subscription:
        received.append(event)
        if len(received) == 2:
            break
    assert [e.report.kind for e in received] == [HookEventKind.SESSION_STARTED, HookEventKind.WAITING_FOR_PERMISSION]
    assert all(e.source.value == "sandbox_reported" and e.sandbox == "alpha" for e in received)
    session = await store.run(lambda s: s.get_session(view.session_id))
    assert session is not None and session.harness_status is HarnessStatus.WAITING_FOR_PERMISSION
    subscription.close()


async def _wait_for_prompt(store: AsyncStore, session_id: str, seq: int) -> str | None:
    for _ in range(100):
        session = await store.run(lambda s: s.get_session(session_id))
        if session is not None and session.last_hook_seq == seq:
            return session.last_prompt
        await asyncio.sleep(0.02)
    raise AssertionError("hook event not recorded")


async def test_last_prompt_is_cleaned_redacted_bounded_and_kept_out_of_the_hook_event(
    tmp_path, store, launcher, runner
):
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    try:
        project_secret = "project-literal-" + secrets.token_hex(8)
        write_project(tmp_path, "alpha", DEFINITION.format(name="alpha") + (
            f"secret_rules:\n  - name: project\n    action: warn\n    contains: {project_secret}\n"
            "  - name: aws-key\n    action: warn\n    regex: 'AKIA[0-9A-Z]{16}'\n"
        ))  # fmt: skip
        await supervisor.start_sandbox("alpha")
        view = await supervisor.open_session("alpha", Harness.CLAUDE_CODE)
        assert view.last_prompt is None
        token = mint_session_token()
        prompt = (f"use\nAKIA{'A' * 16} and {project_secret}\x1b[31m and {token}\x07‮ "
                  + "y" * 1000)  # fmt: skip

        def report(seq: int, kind: HookEventKind, payload: dict[str, object]) -> HookEventReport:
            return HookEventReport(type="hook_event", session_id=view.session_id, seq=seq, kind=kind,
                                   reported_at=utc_now(), payload=payload)  # fmt: skip

        runner.push_event(report(0, HookEventKind.PROMPT_SUBMITTED, {"prompt": prompt[:1024]}))
        stored = await _wait_for_prompt(store, view.session_id, 0)
        assert stored is not None and len(stored) == SESSION_PROMPT_MAX_CHARS
        assert stored.startswith("use [REDACTED] and [REDACTED] and [REDACTED] yyy")
        assert not any(ord(ch) < 32 or ch == "‮" for ch in stored)
        [(_, recorded)] = await store.run(lambda s: s.hook_events_after(0))
        assert "prompt" not in recorded.report.payload  # never stored with the event
        # A later event without a prompt keeps it; a prompt on another kind is dropped, not stored.
        runner.push_event(report(1, HookEventKind.TURN_FINISHED, {"prompt": "not a prompt event"}))
        assert await _wait_for_prompt(store, view.session_id, 1) == stored
        runner.push_event(report(2, HookEventKind.PROMPT_SUBMITTED, {"prompt": "second question"}))
        assert await _wait_for_prompt(store, view.session_id, 2) == "second question"
        [listed] = await supervisor.list_sessions("alpha")
        assert listed.last_prompt == "second question"
    finally:
        await supervisor.aclose(close_store=False)


async def test_invalid_event_frame_drops_the_connection_and_reconnects(sup, store, runner):
    await sup.start_sandbox("alpha")
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE)
    runner.push_event('{"type": "hook_event", "source": "control_plane"}')
    for _ in range(100):  # the supervisor drops the connection and reconnects
        if len(runner.events_sockets) >= 2:
            break
        await asyncio.sleep(0.05)
    assert len(runner.events_sockets) >= 2
    runner.push_event(
        HookEventReport(type="hook_event", session_id=view.session_id, seq=0, kind=HookEventKind.TURN_FINISHED,
                        reported_at=utc_now())
    )  # fmt: skip
    for _ in range(100):
        session = await store.run(lambda s: s.get_session(view.session_id))
        if session is not None and session.harness_status is HarnessStatus.TURN_FINISHED:
            break
        await asyncio.sleep(0.05)
    assert session is not None and session.harness_status is HarnessStatus.TURN_FINISHED


async def test_interrupt_and_stop_session(sup, store, runner):
    await sup.start_sandbox("alpha")
    view = await sup.open_session("alpha", Harness.CLAUDE_CODE)
    reply = await sup.interrupt_session("alpha", view.session_id)
    assert reply.ok and runner.sessions[view.session_id].interrupted == 1
    [token] = runner.received_tokens
    await sup.stop_session("alpha", view.session_id)
    assert (await store.run(lambda s: s.check_token(hash_token(token)))).status is TokenStatus.REVOKED
    with pytest.raises(SupervisorError):
        await sup.interrupt_session("alpha", view.session_id)


async def test_graceful_stop_revokes_tokens(sup, store, launcher, runner):
    await sup.start_sandbox("alpha")
    await sup.open_session("alpha", Harness.CLAUDE_CODE)
    result = await sup.stop_sandbox("alpha")
    assert result.access_cutoff.sessions_revoked == 1
    assert result.process_stop is not None and result.process_stop.action is LauncherAction.STOP
    assert result.process_stop.confirmed
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.ENABLED and record.state is SandboxState.STOPPED
    assert await store.run(lambda s: s.list_sessions("alpha", live_only=True)) == []


async def test_security_stop_order_and_report(sup, store, launcher, runner, sandbox_facing_watcher):
    await sup.start_sandbox("alpha")
    await sup.open_session("alpha", Harness.CLAUDE_CODE)
    [token] = runner.received_tokens
    observed: dict[str, object] = {}

    async def on_action(action: LauncherAction, sandbox: str) -> None:
        if action is LauncherAction.FREEZE:
            check = await store.run(lambda s: s.check_token(hash_token(token)))
            observed["token_at_freeze"] = check.status

    launcher.on_action = on_action
    closed = asyncio.Event()
    sandbox_facing_watcher.register(  # a tunnel open in the sandbox-facing process
        __import__("src.connections", fromlist=["ConnectionKind"]).ConnectionKind.TUNNEL, "alpha", closed.set
    )
    result = await sup.security_stop("alpha")
    assert observed["token_at_freeze"] is TokenStatus.SUSPENDED  # suspended before the freeze answered
    assert closed.is_set()
    assert [a for a, _ in launcher.calls][-1] is LauncherAction.FREEZE
    assert result.reason is StopReason.OPERATOR
    assert result.access_cutoff.completed and result.access_cutoff.sessions_suspended == 1
    assert result.access_cutoff.sessions_revoked == 0
    assert result.access_cutoff.streams_closed >= 1
    assert result.process_stop is not None and result.process_stop.action is LauncherAction.FREEZE
    assert result.process_stop.confirmed
    kinds = await _kinds(store)
    assert kinds.index(SecurityEventKind.ACCESS_CUT_OFF) < len(kinds) - 1
    # No restart (it would replace the frozen container) and no new sessions until Resume.
    with pytest.raises(SupervisorError) as info:
        await sup.start_sandbox("alpha")
    assert info.value.code == "access_suspended"
    with pytest.raises(SupervisorError) as info:
        await sup.open_session("alpha", Harness.CLAUDE_CODE)
    assert info.value.code == "access_suspended"
    assert [a for a, _ in launcher.calls].count(LauncherAction.START) == 1
    await resume(sup)
    assert (await store.run(lambda s: s.check_token(hash_token(token)))).status is TokenStatus.VALID
    assert [a for a, _ in launcher.calls].count(LauncherAction.START) == 1  # the same container


async def test_shut_down_after_emergency_freeze_keeps_the_cutoff(sup, store, launcher, runner, sandbox_facing_watcher):
    await sup.start_sandbox("alpha")
    await sup.open_session("alpha", Harness.CLAUDE_CODE)
    await sup.security_stop("alpha")
    assert launcher.states["alpha"] is SandboxState.FROZEN
    # Not confirmed (no step-up): refused before the launcher is asked; the frozen container is kept.
    with pytest.raises(SupervisorError) as info:
        await sup.stop_sandbox("alpha")
    assert info.value.code == "access_suspended"
    assert LauncherAction.STOP not in [a for a, _ in launcher.calls]
    assert launcher.states["alpha"] is SandboxState.FROZEN
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.SUSPENDED  # nothing changed
    result = await sup.stop_sandbox("alpha", confirmed_cut_off=True)
    assert result.reason is StopReason.OPERATOR
    assert result.access_cutoff.completed and result.access_cutoff.sessions_revoked == 1  # revoked for good now
    assert result.process_stop is not None and result.process_stop.action is LauncherAction.STOP
    assert result.process_stop.confirmed and result.process_stop.observed_state is SandboxState.STOPPED
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.CUT_OFF and record.state is SandboxState.STOPPED
    assert await store.run(lambda s: s.list_sessions("alpha", live_only=True)) == []
    with pytest.raises(SupervisorError) as info:
        await sup.start_sandbox("alpha")
    assert info.value.code == "access_cut_off"
    assert [a for a, _ in launcher.calls].count(LauncherAction.START) == 1


async def test_failed_shut_down_of_a_frozen_sandbox_is_reported(sup, store, launcher, sandbox_facing_watcher):
    await sup.start_sandbox("alpha")
    await sup.security_stop("alpha")
    launcher.garble.add(LauncherAction.STOP)
    result = await sup.stop_sandbox("alpha", confirmed_cut_off=True)
    assert result.process_stop is None  # the launcher's answer was unusable: nothing is claimed
    record = await store.run(lambda s: s.get_sandbox("alpha"))
    assert record is not None and record.access is AccessState.CUT_OFF and record.state is SandboxState.FROZEN


async def test_security_stop_without_launcher_or_ack_reports_both_facts(tmp_path, store, launcher, runner):
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    try:
        await supervisor.start_sandbox("alpha")
        await launcher.close()
        supervisor.stopper._ack_timeout = 0.2  # noqa: SLF001 - no sandbox-facing process in this test
        result = await supervisor.security_stop("alpha")
        assert result.process_stop is None
        assert not result.access_cutoff.completed and result.access_cutoff.completed_at is None
        assert SecurityEventKind.LAUNCHER_FAILED in await _kinds(store)
        record = await store.run(lambda s: s.get_sandbox("alpha"))
        assert record is not None and record.access is AccessState.SUSPENDED
    finally:
        await supervisor.aclose(close_store=False)


async def test_freeze_refused_by_launcher_is_not_confirmed(sup, store, launcher, sandbox_facing_watcher):
    from shared_data.launcher import REASON_MESSAGES, LauncherReason

    await sup.start_sandbox("alpha")
    launcher.fail[LauncherAction.FREEZE] = LauncherReason.STATE_NOT_REACHED
    result = await sup.security_stop("alpha")
    assert result.process_stop is not None and not result.process_stop.confirmed
    assert result.process_stop.observed_state is SandboxState.RUNNING
    assert result.process_stop.reason is LauncherReason.STATE_NOT_REACHED  # the operator sees why
    assert result.process_stop.message == REASON_MESSAGES[LauncherReason.STATE_NOT_REACHED]


async def test_a_refused_start_carries_the_launchers_reason(sup, launcher):
    from shared_data.launcher import LauncherReason

    launcher.fail[LauncherAction.START] = LauncherReason.OPERATOR_ON_SANDBOX_NETWORK
    with pytest.raises(SupervisorError) as caught:
        await sup.start_sandbox("alpha")
    assert caught.value.code == "launcher_refused"
    assert caught.value.launcher is not None
    assert caught.value.launcher.reason is LauncherReason.OPERATOR_ON_SANDBOX_NETWORK
    assert str(caught.value).endswith("the operator container is attached to a sandbox network")


async def test_reconcile_ends_sessions_of_a_stopped_sandbox(tmp_path, store, launcher, runner):
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    await supervisor.start_sandbox("alpha")
    await supervisor.open_session("alpha", Harness.CLAUDE_CODE)
    await supervisor.aclose(close_store=False)
    launcher.states["alpha"] = SandboxState.ABSENT
    again = await _supervisor(tmp_path, store, launcher, runner)
    try:
        assert await store.run(lambda s: s.list_sessions("alpha", live_only=True)) == []
    finally:
        await again.aclose(close_store=False)


def test_config_replace_keeps_paths(tmp_path):
    config = make_config(tmp_path)
    assert replace(config, network_binding=True).state_dir == config.state_dir


async def test_never_started_sandbox_reports_the_launchers_state(sup, launcher):
    # Regression: with no store record the summary said "unknown", so the UI offered no Start button.
    [summary] = await sup.list_sandboxes()
    assert summary.state is SandboxState.ABSENT
    assert (LauncherAction.STATUS, "alpha") in launcher.calls
    assert (await sup.get_sandbox("alpha")).state is SandboxState.ABSENT


async def test_unreachable_launcher_leaves_the_state_unknown(tmp_path, store, launcher, runner):
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    try:
        await launcher.close()
        [summary] = await supervisor.list_sandboxes()
        assert summary.state is SandboxState.UNKNOWN
    finally:
        await supervisor.aclose(close_store=False)


async def test_sandbox_summary_lists_the_sandboxs_own_rules_without_matchers(tmp_path, store, launcher, runner):
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    try:
        literal = "project-literal-" + secrets.token_hex(8)
        write_project(tmp_path, "alpha", DEFINITION.format(name="alpha") + (
            f"secret_rules:\n  - name: project-rule\n    action: warn\n    contains: {literal}\n"
            "  - name: aws-key\n    action: block\n    regex: 'AKIA[0-9A-Z]{16}'\n"
        ))  # fmt: skip
        write_project(tmp_path, "beta", DEFINITION.format(name="beta"))
        by_name = {s.name: s for s in await supervisor.list_sandboxes()}
        alpha = by_name["alpha"].policy.secret_rules
        assert [(r.name, r.action.value) for r in alpha] == [("project-rule", "warn"), ("aws-key", "block")]
        assert by_name["beta"].policy.secret_rules == ()
        dumped = by_name["alpha"].model_dump_json()
        assert "AKIA" not in dumped and literal not in dumped
    finally:
        await supervisor.aclose(close_store=False)


async def test_a_codex_session_gets_an_openai_token_and_hook_status(tmp_path, store, launcher, runner):
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    write_project(tmp_path, "alpha", DEFINITION.format(name="alpha").replace("[claude-code]", "[codex]"))
    try:
        await supervisor.start_sandbox("alpha")
        view = await supervisor.open_session("alpha", Harness.CODEX)
        assert view.harness_status is HarnessStatus.UNKNOWN  # Codex reports status through its hooks
        [token] = runner.received_tokens
        check = await store.run(lambda s: s.check_token(hash_token(token)))
        assert check.valid and check.binding.provider is ModelProvider.OPENAI  # type: ignore[union-attr]
    finally:
        await supervisor.aclose(close_store=False)
