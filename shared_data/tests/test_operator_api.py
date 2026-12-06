from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from shared_data.common import EventSource, Harness, ModelProvider
from shared_data.definitions import ProjectDefinition
from shared_data.launcher import LauncherAction, SandboxState
from shared_data.operator_api import (
    APPROVAL_MAX_TTL,
    HARNESS_STATUS_AFTER_HOOK,
    AccessCutoff,
    AccessState,
    ApprovalDecision,
    ApprovalDecisionOutcome,
    ApprovalRequest,
    ApprovalState,
    ApprovalVerdict,
    AttachmentUploadResult,
    DiffHunk,
    EgressOperation,
    FreezeCause,
    FreezeTrigger,
    HarnessStatus,
    OracleOperation,
    OutcomeRequest,
    ProcessStop,
    RequestedOutcome,
    SandboxSummary,
    SecurityEvent,
    SessionProcessState,
    SessionView,
    ShutdownCause,
    StopReason,
    StopResult,
    Suspension,
    approval_operation_digest,
    check_approval_decision,
    policy_summary,
    validate_workspace_path,
)
from shared_data.sessions import HookEventKind

T0 = datetime(2026, 11, 13, 12, 0, tzinfo=timezone.utc)
SESSION = "0123456789abcdef0123456789abcdef"
REQUEST = "fedcba9876543210fedcba9876543210"


def _definition() -> ProjectDefinition:
    return ProjectDefinition.model_validate_json(
        json.dumps(
            {
                "name": "fish-finder",
                "workspace": "fish-finder",
                "harnesses": ["claude-code", "codex"],
                "image": "histarium-sandbox-fish-finder:v1",
                "security": {"freeze_timeout_minutes": 30},
                "extra_domains": ["pypi.org"],
                "secret_rules": [{"name": "prod-db", "action": "stop_sandbox", "contains": "hunter2-prod"}],
                "mcp_tools": [
                    {"kind": "sandbox", "name": "lint", "command": ["lint-mcp"]},
                    {
                        "kind": "trusted",
                        "name": "ask",
                        "action": "oracle",
                        "params": {"provider": "google", "models": ["gemini-3-pro"]},
                    },
                ],
            }
        )
    )


# --- policy and sandbox summary ------------------------------------------


def test_policy_summary_shows_names_never_matchers() -> None:
    summary = policy_summary(_definition())
    assert summary.providers == (ModelProvider.ANTHROPIC, ModelProvider.OPENAI)
    assert summary.extra_domains == ("pypi.org",)
    assert [(r.name, r.action.value) for r in summary.secret_rules] == [("prod-db", "stop_sandbox")]
    assert [(t.name, t.kind) for t in summary.mcp_tools] == [("lint", "sandbox"), ("ask", "trusted")]
    assert "hunter2" not in summary.model_dump_json()
    assert summary.freeze_timeout_minutes == 30  # shown, set only by sandbox.yaml


def test_policy_summary_lists_rule_names_and_actions_without_matchers() -> None:
    definition = ProjectDefinition.model_validate_json(
        json.dumps(
            {
                **json.loads(_definition().model_dump_json()),
                "secret_rules": [
                    {"name": "aws-key", "action": "block", "regex": "AKIA[0-9A-Z]{16}"},
                    {"name": "prod-db", "action": "stop_sandbox", "contains": "hunter2-prod"},
                ],
            }
        )
    )
    summary = policy_summary(definition)
    shown = [(r.name, r.action.value) for r in summary.secret_rules]
    assert shown == [("aws-key", "block"), ("prod-db", "stop_sandbox")]
    dumped = summary.model_dump_json()
    assert "AKIA" not in dumped and "hunter2" not in dumped and "regex" not in dumped and "contains" not in dumped


def _session(**overrides: Any) -> SessionView:
    fields: dict[str, Any] = dict(
        session_id=SESSION,
        sandbox="fish-finder",
        harness=Harness.CLAUDE_CODE,
        process_state=SessionProcessState.RUNNING,
        harness_status=HarnessStatus.UNAVAILABLE,
        started_at=T0,
    )
    fields.update(overrides)
    return SessionView(**fields)


def test_sandbox_summary_nests_only_its_own_sessions() -> None:
    definition = _definition()
    fields: dict[str, Any] = dict(
        name="fish-finder",
        workspace="fish-finder",
        image=definition.image,
        harnesses=definition.harnesses,
        state=SandboxState.RUNNING,
        state_observed_at=T0,
        access=AccessState.ENABLED,
        policy=policy_summary(definition),
    )
    SandboxSummary(**fields, sessions=(_session(),))
    with pytest.raises(ValidationError, match="belong"):
        SandboxSummary(**fields, sessions=(_session(sandbox="other"),))


def test_session_status_supports_unavailable_and_every_hook_kind_is_mapped() -> None:
    assert _session().harness_status is HarnessStatus.UNAVAILABLE
    assert set(HARNESS_STATUS_AFTER_HOOK) == set(HookEventKind)
    assert HarnessStatus.UNAVAILABLE not in HARNESS_STATUS_AFTER_HOOK.values()


# --- approvals -------------------------------------------------------------


def _oracle() -> OracleOperation:
    return OracleOperation(kind="oracle", provider=ModelProvider.GOOGLE, model="gemini-3-pro", question="Is X safe?")


def _request(**overrides: Any) -> ApprovalRequest:
    operation = overrides.pop("operation", _oracle())
    fields: dict[str, Any] = dict(
        request_id=REQUEST,
        sandbox="fish-finder",
        session_id=SESSION,
        operation=operation,
        operation_digest=approval_operation_digest(operation),
        created_at=T0,
        expires_at=T0 + timedelta(minutes=10),
        state=ApprovalState.PENDING,
    )
    fields.update(overrides)
    return ApprovalRequest(**fields)


def _decision(request: ApprovalRequest, **overrides: Any) -> ApprovalDecision:
    fields: dict[str, Any] = dict(
        request_id=request.request_id,
        sandbox=request.sandbox,
        session_id=request.session_id,
        operation_digest=request.operation_digest,
        verdict=ApprovalVerdict.APPROVE,
    )
    fields.update(overrides)
    return ApprovalDecision(**fields)


def test_approval_request_binds_digest_to_operation() -> None:
    request = _request()
    with pytest.raises(ValidationError, match="digest"):
        _request(operation_digest="0" * 64)
    other = OracleOperation(kind="oracle", provider=ModelProvider.GOOGLE, model="gemini-3-pro", question="Is Y safe?")
    assert approval_operation_digest(other) != request.operation_digest


def test_approval_digest_is_stable_across_equal_operations() -> None:
    a = EgressOperation(kind="egress", host="pypi.org", port=443)
    b = EgressOperation.model_validate_json('{"port": 443, "host": "PyPI.org", "kind": "egress"}')
    assert approval_operation_digest(a) == approval_operation_digest(b)


@pytest.mark.parametrize(
    "expires_at",
    [T0, T0 - timedelta(seconds=1), T0 + APPROVAL_MAX_TTL + timedelta(seconds=1)],
)
def test_approval_expiry_is_bounded(expires_at: datetime) -> None:
    with pytest.raises(ValidationError, match="expires_at"):
        _request(expires_at=expires_at)


def test_egress_approval_host_is_validated() -> None:
    with pytest.raises(ValidationError):
        EgressOperation.model_validate_json('{"kind": "egress", "host": "169.254.169.254", "port": 80}')
    with pytest.raises(ValidationError):
        EgressOperation.model_validate_json('{"kind": "egress", "host": "pypi.org", "port": 0}')


def test_oracle_question_is_bounded() -> None:
    with pytest.raises(ValidationError):
        OracleOperation.model_validate_json('{"kind": "oracle", "provider": "google", "model": "m", "question": ""}')
    with pytest.raises(ValidationError):
        OracleOperation.model_validate_json(
            json.dumps({"kind": "oracle", "provider": "google", "model": "m", "question": "x" * 40000})
        )


def test_matching_decision_applies() -> None:
    request = _request()
    assert check_approval_decision(request, _decision(request), now=T0 + timedelta(minutes=1)) is (
        ApprovalDecisionOutcome.APPLIED
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"sandbox": "other-project"},
        {"session_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        {"operation_digest": "0" * 64},
    ],
)
def test_decision_bound_to_sandbox_session_and_digest(overrides: dict[str, Any]) -> None:
    request = _request()
    outcome = check_approval_decision(request, _decision(request, **overrides), now=T0)
    assert outcome is ApprovalDecisionOutcome.MISMATCH


def test_decision_for_other_request_is_unknown() -> None:
    request = _request()
    decision = _decision(request, request_id="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    assert check_approval_decision(request, decision, now=T0) is ApprovalDecisionOutcome.UNKNOWN_REQUEST


def test_expired_request_cannot_be_approved() -> None:
    request = _request()
    assert check_approval_decision(request, _decision(request), now=request.expires_at) is (
        ApprovalDecisionOutcome.EXPIRED
    )


@pytest.mark.parametrize("state", [s for s in ApprovalState if s is not ApprovalState.PENDING])
def test_decision_is_single_use(state: ApprovalState) -> None:
    request = _request(state=state)
    assert check_approval_decision(request, _decision(request), now=T0) is ApprovalDecisionOutcome.ALREADY_DECIDED


def test_check_requires_aware_now() -> None:
    request = _request()
    with pytest.raises(ValueError, match="timezone"):
        check_approval_decision(request, _decision(request), now=datetime(2026, 11, 13, 12, 1))


def test_decision_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        ApprovalDecision.model_validate_json(
            json.dumps(
                {
                    "request_id": REQUEST,
                    "sandbox": "x",
                    "session_id": SESSION,
                    "operation_digest": "0" * 64,
                    "verdict": "approve",
                    "remember": True,
                }
            )
        )


# --- security events -------------------------------------------------------


def _event(**overrides: Any) -> SecurityEvent:
    fields: dict[str, Any] = dict(
        event_id="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        sandbox="fish-finder",
        source="proxy",
        kind="egress_denied",
        severity="warning",
        occurred_at="2026-11-13T12:00:00Z",
        summary="CONNECT example.net:443 refused",
    )
    fields.update(overrides)
    return SecurityEvent.model_validate_json(json.dumps(fields))


def test_security_event_sources_are_distinct() -> None:
    assert _event().source is EventSource.PROXY
    _event(source="sandbox_reported", kind="access_denied_reported", summary="EACCES on /etc/shadow")
    with pytest.raises(ValidationError, match="cannot come from"):
        _event(source="control_plane")  # the proxy's observations never pass for the operator's own
    with pytest.raises(ValidationError, match="cannot come from"):
        _event(source="proxy", kind="access_cut_off")  # nor can the proxy claim an operator decision
    with pytest.raises(ValidationError, match="cannot come from"):
        _event(source="sandbox_reported")  # a sandbox cannot report a control-plane denial
    with pytest.raises(ValidationError, match="cannot come from"):
        _event(source="sandbox_reported", kind="sandbox_state_changed")
    with pytest.raises(ValidationError, match="cannot come from"):
        _event(source="control_plane", kind="access_denied_reported")


def test_secret_rule_events_carry_rule_name_and_action() -> None:
    _event(kind="secret_rule_match", rule_name="prod-db", rule_action="stop_sandbox", severity="critical")
    with pytest.raises(ValidationError):
        _event(kind="secret_rule_match")
    with pytest.raises(ValidationError):
        _event(rule_name="prod-db", rule_action="warn")


def test_security_event_summary_is_bounded() -> None:
    with pytest.raises(ValidationError):
        _event(summary="x" * 513)
    with pytest.raises(ValidationError):
        _event(summary="")


# --- stop -----------------------------------------------------------------


def test_stop_result_reports_cutoff_and_process_stop_separately() -> None:
    cutoff = AccessCutoff(completed=True, completed_at=T0, sessions_suspended=2, sessions_revoked=0, streams_closed=3,
                          approvals_canceled=1)
    stop = ProcessStop(action=LauncherAction.FREEZE, observed_state=SandboxState.FROZEN, observed_at=T0, confirmed=True)
    result = StopResult(
        sandbox="fish-finder", reason=StopReason.OPERATOR, requested_at=T0, access_cutoff=cutoff, process_stop=stop
    )
    assert result.access_cutoff.completed and result.process_stop is not None and result.process_stop.confirmed
    # Cutoff can succeed while the launcher is unreachable.
    StopResult.model_validate_json(
        json.dumps(
            {
                "sandbox": "fish-finder",
                "reason": "secret_rule",
                "requested_at": "2026-11-13T12:00:00Z",
                "access_cutoff": json.loads(cutoff.model_dump_json()),
                "process_stop": None,
            }
        )
    )


def test_process_stop_confirmation_must_match_observed_state() -> None:
    with pytest.raises(ValidationError, match="confirmed"):
        ProcessStop(action=LauncherAction.STOP, observed_state=SandboxState.RUNNING, observed_at=T0, confirmed=True)
    with pytest.raises(ValidationError, match="confirmed"):
        ProcessStop(action=LauncherAction.FREEZE, observed_state=SandboxState.FROZEN, observed_at=T0, confirmed=False)
    with pytest.raises(ValidationError, match="freeze or stop"):
        ProcessStop(action=LauncherAction.KILL, observed_state=SandboxState.STOPPED, observed_at=T0, confirmed=True)
    with pytest.raises(ValidationError, match="freeze or stop"):
        ProcessStop(action=LauncherAction.START, observed_state=SandboxState.RUNNING, observed_at=T0, confirmed=False)


def test_access_cutoff_completed_requires_time() -> None:
    with pytest.raises(ValidationError):
        AccessCutoff(completed=True, completed_at=None, sessions_revoked=0, streams_closed=0, approvals_canceled=0)


# --- attachments ----------------------------------------------------------


def test_attachment_result_path_is_derived_from_filename() -> None:
    fields: dict[str, Any] = dict(sandbox="fish-finder", size_bytes=10, sha256="a" * 64, uploaded_at=T0)
    AttachmentUploadResult(filename="report.pdf", sandbox_path="/attachments/report.pdf", **fields)
    with pytest.raises(ValidationError):
        AttachmentUploadResult(filename="report.pdf", sandbox_path="/workspace/report.pdf", **fields)
    for bad in ["../x", "a/b", ".hidden", "with space.txt", "x;rm -rf", "$(id)"]:
        with pytest.raises(ValidationError):
            AttachmentUploadResult(filename=bad, sandbox_path=f"/attachments/{bad}", **fields)
    with pytest.raises(ValidationError):
        AttachmentUploadResult(
            filename="big.bin", sandbox_path="/attachments/big.bin", **{**fields, "size_bytes": 10**10}
        )


# --- files and diff -------------------------------------------------------


@pytest.mark.parametrize("path", ["src/main.py", "a", "dir with space/f‮ile.txt", ".git/config"])
def test_workspace_path_accepts(path: str) -> None:
    assert validate_workspace_path(path) == path


@pytest.mark.parametrize(
    "path", ["", "/etc/passwd", "../x", "a/../b", "a//b", "./a", "a/", "a\x00b", "x" * 4097, "a/" + "b" * 256]
)
def test_workspace_path_rejects(path: str) -> None:
    with pytest.raises(ValueError):
        validate_workspace_path(path)


def _hunk(lines: list[tuple[str, str]], old: int, new: int) -> dict[str, Any]:
    return {
        "old_start": 1,
        "old_lines": old,
        "new_start": 1,
        "new_lines": new,
        "lines": [{"op": op, "text": text} for op, text in lines],
    }


def test_diff_hunk_counts_must_match() -> None:
    lines = [("context", "a"), ("remove", "b"), ("add", "c"), ("add", "d")]
    DiffHunk.model_validate_json(json.dumps(_hunk(lines, old=2, new=3)))
    with pytest.raises(ValidationError, match="counts"):
        DiffHunk.model_validate_json(json.dumps(_hunk(lines, old=2, new=2)))
    with pytest.raises(ValidationError):
        DiffHunk.model_validate_json(json.dumps(_hunk([("context", "x" * 5000)], old=1, new=1)))


def test_an_outcome_request_holds_only_what_the_launcher_reported() -> None:
    later = T0 + timedelta(seconds=1)
    OutcomeRequest(outcome=RequestedOutcome.FROZEN, requested_at=T0)
    OutcomeRequest(outcome=RequestedOutcome.STOPPED, requested_at=T0, shutdown=ShutdownCause.OPERATOR,
                   attempted_at=later, launcher_reached=False)
    with pytest.raises(ValidationError, match="says why"):  # a shut down carries its cause, which seals the run
        OutcomeRequest(outcome=RequestedOutcome.STOPPED, requested_at=T0)
    with pytest.raises(ValidationError, match="says why"):
        OutcomeRequest(outcome=RequestedOutcome.FROZEN, requested_at=T0, shutdown=ShutdownCause.FREEZE_TIMEOUT)
    with pytest.raises(ValidationError, match="not pending"):  # frozen satisfies a freeze: nothing is pending
        OutcomeRequest(outcome=RequestedOutcome.FROZEN, requested_at=T0, attempted_at=later,
                       observed_state=SandboxState.FROZEN)
    with pytest.raises(ValidationError, match="observed nothing"):
        OutcomeRequest(outcome=RequestedOutcome.FROZEN, requested_at=T0, attempted_at=later, launcher_reached=False,
                       observed_state=SandboxState.RUNNING)
    with pytest.raises(ValidationError, match="need its time"):
        OutcomeRequest(outcome=RequestedOutcome.STOPPED, requested_at=T0, shutdown=ShutdownCause.OPERATOR,
                       observed_state=SandboxState.RUNNING)


def test_a_suspension_says_what_froze_the_sandbox_and_when_it_is_shut_down() -> None:
    later = T0 + timedelta(minutes=60)
    rule = Suspension(causes=(FreezeCause(trigger=FreezeTrigger.SECRET_RULE, rules=("prod-db",), at=T0),),
                      frozen_at=T0, shutdown_at=later)  # fmt: skip
    assert rule.causes[0].rules == ("prod-db",)
    FreezeCause(trigger=FreezeTrigger.CREDENTIAL, at=T0)
    FreezeCause(trigger=FreezeTrigger.UNKNOWN_RULE, at=T0)
    with pytest.raises(ValidationError, match="names the rules"):
        FreezeCause(trigger=FreezeTrigger.SECRET_RULE, at=T0)
    with pytest.raises(ValidationError, match="names no rule"):
        FreezeCause(trigger=FreezeTrigger.OPERATOR, rules=("prod-db",), at=T0)
    operator = FreezeCause(trigger=FreezeTrigger.OPERATOR, at=T0)
    with pytest.raises(ValidationError, match="comes after"):
        Suspension(causes=(operator,), frozen_at=T0, shutdown_at=T0)
    with pytest.raises(ValidationError):  # a rule name, never free text
        FreezeCause(trigger=FreezeTrigger.SECRET_RULE, rules=("matched <b>x</b>",), at=T0)
    with pytest.raises(ValidationError, match="one cause per trigger"):
        Suspension(causes=(operator, operator), frozen_at=T0, shutdown_at=later)
    with pytest.raises(ValidationError, match="oldest first"):
        Suspension(causes=(operator,), frozen_at=T0 - timedelta(seconds=1), shutdown_at=later)


def test_a_later_freeze_adds_its_cause_and_never_moves_the_deadline() -> None:
    later = T0 + timedelta(minutes=60)
    first = Suspension(causes=(FreezeCause(trigger=FreezeTrigger.OPERATOR, at=T0),), frozen_at=T0, shutdown_at=later)
    then = first.with_cause(FreezeTrigger.SECRET_RULE, ("prod-db",), T0 + timedelta(minutes=5))
    again = then.with_cause(FreezeTrigger.SECRET_RULE, ("aws-key", "prod-db"), T0 + timedelta(minutes=6))
    assert [(c.trigger, c.rules) for c in again.causes] == [
        (FreezeTrigger.OPERATOR, ()), (FreezeTrigger.SECRET_RULE, ("prod-db", "aws-key"))]
    assert (again.frozen_at, again.shutdown_at) == (T0, later)


def test_a_sandbox_shows_its_suspension_exactly_while_suspended() -> None:
    definition = _definition()
    base = {
        "name": definition.name, "workspace": definition.workspace, "image": definition.image,
        "harnesses": definition.harnesses, "state": SandboxState.FROZEN, "state_observed_at": T0,
        "policy": policy_summary(definition),
    }  # fmt: skip
    suspension = Suspension(causes=(FreezeCause(trigger=FreezeTrigger.OPERATOR, at=T0),), frozen_at=T0,
                            shutdown_at=T0 + timedelta(minutes=30))
    SandboxSummary(**base, access=AccessState.SUSPENDED, suspension=suspension)
    with pytest.raises(ValidationError, match="exactly while"):
        SandboxSummary(**base, access=AccessState.SUSPENDED)
    with pytest.raises(ValidationError, match="exactly while"):
        SandboxSummary(**base, access=AccessState.CUT_OFF, suspension=suspension)


def test_the_alarm_list_has_no_cap_since_alarms_are_per_sandbox() -> None:
    from shared_data.operator_api import LiveSystemAlarms, SystemAlarm, SystemAlarmKind

    since = datetime(2026, 12, 4, tzinfo=timezone.utc)
    alarms = tuple(SystemAlarm(kind=SystemAlarmKind.COMMIT_LOG_UNAVAILABLE, sandbox=f"s{i}", since=since,
                               message="The commit log could not be read.") for i in range(600))  # fmt: skip
    assert len(LiveSystemAlarms(type="system_alarms", alarms=alarms).alarms) == 600
