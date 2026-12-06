from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from shared_data.common import EventSource, Harness
from shared_data.sessions import (
    HOOK_PAYLOAD_MAX_ENTRIES,
    RUNNER_MAX_LISTED_SESSIONS,
    RUNNER_MAX_MESSAGE_BYTES,
    TERMINAL_MAX_BINARY_FRAME_BYTES,
    TERMINAL_MAX_TEXT_FRAME_BYTES,
    HookEventKind,
    HookEventReport,
    InterruptSession,
    RecordedHookEvent,
    RunnerReply,
    RunnerSessionInfo,
    RunnerSessionList,
    RunnerSessionState,
    StartSession,
    StopSession,
    TerminalExited,
    TerminalResize,
    check_frame_size,
    parse_runner_message,
    parse_session_command,
    parse_terminal_control_frame,
)

SESSION = "0123456789abcdef0123456789abcdef"
TOKEN = "tok_" + "A" * 40


def _start(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "type": "start_session",
        "session_id": SESSION,
        "harness": "claude-code",
        "session_token": TOKEN,
        "cols": 120,
        "rows": 40,
    }
    raw.update(overrides)
    return raw


# --- commands --------------------------------------------------------------


def test_start_session_parses() -> None:
    command = parse_session_command(json.dumps(_start(env={"lang": "en_US.UTF-8", "tz": "America/Chicago"})))
    assert isinstance(command, StartSession)
    assert command.harness is Harness.CLAUDE_CODE
    assert command.env.lang == "en_US.UTF-8"


def test_start_session_token_is_masked_but_sent_on_wire() -> None:
    command = parse_session_command(json.dumps(_start()))
    assert TOKEN not in repr(command)
    assert TOKEN not in str(command)
    assert json.loads(command.model_dump_json())["session_token"] == TOKEN


@pytest.mark.parametrize(
    "token",
    ["short", "x" * 513, "has space" + "x" * 40, "semi;colon" + "x" * 40, "new\nline" + "x" * 40],
)
def test_start_session_rejects_bad_tokens(token: str) -> None:
    with pytest.raises(ValidationError) as excinfo:
        parse_session_command(json.dumps(_start(session_token=token)))
    assert token not in str(excinfo.value)


@pytest.mark.parametrize(
    "extra",
    [
        {"home": "/root"},
        {"tmpdir": "/"},
        {"cwd": "/etc"},
        {"command": ["bash"]},
        {"args": ["--dangerously-skip-permissions"]},
        {"read_write_paths": ["/"]},
        {"environment": {"LD_PRELOAD": "/tmp/x.so"}},
    ],
)
def test_start_session_rejects_caller_controlled_launch_fields(extra: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        parse_session_command(json.dumps(_start(**extra)))


@pytest.mark.parametrize(
    "env",
    [
        {"LD_PRELOAD": "/tmp/x.so"},
        {"path": "/tmp"},
        {"lang": "en_US.UTF-8; rm -rf /"},
        {"tz": "../../etc/passwd"},
        {"tz": "/etc/localtime"},
    ],
)
def test_session_env_is_a_fixed_allowlist(env: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        parse_session_command(json.dumps(_start(env=env)))


@pytest.mark.parametrize("session_id", ["../x", "a/b", "short", "UPPER-CASE-ID-123", ""])
def test_session_id_is_path_safe(session_id: str) -> None:
    with pytest.raises(ValidationError):
        parse_session_command(json.dumps(_start(session_id=session_id)))


@pytest.mark.parametrize("dims", [{"cols": 0}, {"cols": 10**6}, {"rows": 1}, {"rows": 10**6}, {"cols": 80.5}])
def test_terminal_size_is_bounded(dims: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        parse_session_command(json.dumps(_start(**dims)))


def test_unknown_harness_and_command_types_are_rejected() -> None:
    with pytest.raises(ValidationError):
        parse_session_command(json.dumps(_start(harness="bash")))
    with pytest.raises(ValidationError):
        parse_session_command(json.dumps({"type": "exec", "session_id": SESSION}))
    with pytest.raises(ValidationError):
        parse_session_command(json.dumps({"type": "resize", "session_id": SESSION, "cols": 80, "rows": 24}))


def test_interrupt_and_stop_parse_and_reject_extras() -> None:
    assert isinstance(parse_session_command(json.dumps({"type": "interrupt", "session_id": SESSION})), InterruptSession)
    assert isinstance(parse_session_command(json.dumps({"type": "stop_session", "session_id": SESSION})), StopSession)
    with pytest.raises(ValidationError):
        parse_session_command(json.dumps({"type": "stop_session", "session_id": SESSION, "signal": 9}))


def test_command_size_is_bounded() -> None:
    with pytest.raises(ValueError, match="exceeds"):
        parse_session_command(json.dumps(_start()) + " " * RUNNER_MAX_MESSAGE_BYTES)


# --- runner messages -------------------------------------------------------


def _hook(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "type": "hook_event",
        "session_id": SESSION,
        "seq": 3,
        "kind": "waiting_for_input",
        "reported_at": "2026-11-13T12:00:00Z",
    }
    raw.update(overrides)
    return raw


def test_runner_reply_and_hook_event_parse() -> None:
    reply = parse_runner_message(
        '{"type": "reply", "command": "start_session", "session_id": "%s", "ok": true}' % SESSION
    )
    assert isinstance(reply, RunnerReply)
    event = parse_runner_message(json.dumps(_hook(harness_agent_id="agent-1", payload={"tool": "Bash", "n": 2})))
    assert isinstance(event, HookEventReport)
    assert event.kind is HookEventKind.WAITING_FOR_INPUT


def test_runner_reply_error_iff_not_ok() -> None:
    with pytest.raises(ValidationError):
        parse_runner_message('{"type": "reply", "command": "interrupt", "session_id": "%s", "ok": false}' % SESSION)


@pytest.mark.parametrize(
    "extra",
    [
        {"source": "control_plane"},
        {"sandbox": "other-project"},
        {"received_at": "2026-11-13T12:00:00Z"},
        {"verified": True},
        {"security_stop": True},
    ],
)
def test_hook_event_cannot_claim_provenance(extra: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        parse_runner_message(json.dumps(_hook(**extra)))


@pytest.mark.parametrize(
    "overrides",
    [
        {"kind": "approved"},
        {"seq": -1},
        {"seq": "3"},
        {"reported_at": "2026-11-13T12:00:00"},  # naive
        {"harness_agent_id": "x" * 129},
        {"harness_agent_id": "bad id"},
        {"payload": {"Bad-Key": "v"}},
        {"payload": {"k": "v" * 1025}},
        {"payload": {"k": {"nested": "dict"}}},
        {"payload": {"k": ["list"]}},
        {"payload": {f"k{i}": i for i in range(HOOK_PAYLOAD_MAX_ENTRIES + 1)}},
    ],
)
def test_hook_event_fields_are_bounded(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        parse_runner_message(json.dumps(_hook(**overrides)))


def test_recorded_hook_event_has_receiver_assigned_provenance() -> None:
    report = HookEventReport.model_validate_json(json.dumps(_hook()))
    recorded = RecordedHookEvent(
        sandbox="fish-finder",
        source=EventSource.SANDBOX_REPORTED,
        received_at=datetime(2026, 11, 13, 12, 0, 1, tzinfo=timezone.utc),
        report=report,
    )
    assert recorded.source is EventSource.SANDBOX_REPORTED
    with pytest.raises(ValidationError):
        RecordedHookEvent(
            sandbox="fish-finder",
            source=EventSource.CONTROL_PLANE,  # type: ignore[arg-type]
            received_at=datetime(2026, 11, 13, tzinfo=timezone.utc),
            report=report,
        )


# --- terminal stream -------------------------------------------------------


def test_terminal_control_frames_parse() -> None:
    assert parse_terminal_control_frame('{"type": "resize", "cols": 100, "rows": 30}') == TerminalResize(
        type="resize", cols=100, rows=30
    )
    exited = parse_terminal_control_frame('{"type": "exited", "exit_code": 0, "signal": null}')
    assert isinstance(exited, TerminalExited)


@pytest.mark.parametrize(
    "frame",
    [
        '{"type": "input", "data": "ls"}',
        '{"type": "resize", "cols": 100}',
        '{"type": "resize", "cols": 100, "rows": 30, "x": 1}',
        '{"type": "exited", "exit_code": null, "signal": null}',
        '{"type": "exited", "exit_code": 1, "signal": 9}',
        '{"type": "exited", "exit_code": 256, "signal": null}',
        "not json",
    ],
)
def test_terminal_control_frame_rejections(frame: str) -> None:
    with pytest.raises(ValidationError):
        parse_terminal_control_frame(frame)


def test_terminal_frame_size_limits() -> None:
    check_frame_size(b"x", binary=True)
    check_frame_size(b"x" * TERMINAL_MAX_BINARY_FRAME_BYTES, binary=True)
    with pytest.raises(ValueError):
        check_frame_size(b"", binary=True)
    with pytest.raises(ValueError):
        check_frame_size(b"x" * (TERMINAL_MAX_BINARY_FRAME_BYTES + 1), binary=True)
    with pytest.raises(ValueError):
        parse_terminal_control_frame(
            '{"type": "resize", "cols": 100, "rows": 30}' + " " * TERMINAL_MAX_TEXT_FRAME_BYTES
        )
    # Multi-byte characters count in bytes, not characters.
    with pytest.raises(ValueError):
        check_frame_size("é" * (TERMINAL_MAX_TEXT_FRAME_BYTES // 2 + 1), binary=False)


def test_malformed_command_errors_do_not_echo_the_token() -> None:
    broken = json.dumps(_start())[:-1]  # truncated JSON still containing the token
    with pytest.raises(ValidationError) as excinfo:
        parse_session_command(broken)
    assert TOKEN not in str(excinfo.value)
    with pytest.raises(ValidationError) as excinfo:
        StartSession.model_validate_json(broken)
    assert TOKEN not in str(excinfo.value)
    with pytest.raises(ValidationError) as excinfo:
        parse_session_command(json.dumps(_start(type="start")))  # bad discriminator
    assert TOKEN not in str(excinfo.value)


# --- unparseable-command replies and the session list ------------------------


def test_reply_to_unparseable_command_omits_command_and_session() -> None:
    reply = parse_runner_message(
        '{"type": "reply", "command": null, "session_id": null, "ok": false, "error": "invalid_command"}'
    )
    assert isinstance(reply, RunnerReply)
    assert reply.command is None


@pytest.mark.parametrize(
    "raw",
    [
        {"command": None, "session_id": None, "ok": False, "error": "unknown_session"},
        {"command": None, "session_id": SESSION, "ok": False, "error": "invalid_command"},
        {"command": None, "session_id": None, "ok": True},
    ],
)
def test_reply_without_command_is_only_for_invalid_commands(raw: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        parse_runner_message(json.dumps({"type": "reply", **raw}))


def _info(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "session_id": SESSION,
        "harness": "claude-code",
        "state": "running",
        "started_at": "2026-11-13T12:00:00Z",
    }
    raw.update(overrides)
    return raw


def test_session_list_parses() -> None:
    listing = RunnerSessionList.model_validate_json(
        json.dumps({"type": "session_list", "sessions": [_info(), _info(state="exited", exit_code=0)]})
    )
    assert listing.sessions[0].state is RunnerSessionState.RUNNING
    assert listing.sessions[1].exit_code == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"exit_code": 0},
        {"state": "exited"},
        {"state": "exited", "exit_code": 1, "signal": 9},
        {"state": "exited", "signal": 0},
        {"pid": 12},
    ],
)
def test_session_info_exit_status_matches_state(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        RunnerSessionInfo.model_validate_json(json.dumps(_info(**overrides)))


def test_session_list_is_bounded() -> None:
    sessions = [_info(session_id=f"{i:032x}") for i in range(RUNNER_MAX_LISTED_SESSIONS + 1)]
    with pytest.raises(ValidationError):
        RunnerSessionList.model_validate_json(json.dumps({"type": "session_list", "sessions": sessions}))
