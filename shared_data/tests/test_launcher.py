from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from shared_data.launcher import (
    LAUNCHER_MAX_MESSAGE_BYTES,
    LauncherAction,
    REASON_MESSAGES,
    LauncherReason,
    LauncherRequest,
    LauncherResponse,
    SandboxState,
    parse_launcher_request,
)


@pytest.mark.parametrize("action", [a.value for a in LauncherAction])
def test_each_action_parses(action: str) -> None:
    request = parse_launcher_request(json.dumps({"action": action, "sandbox": "fish-finder"}).encode() + b"\n")
    assert request == LauncherRequest(action=LauncherAction(action), sandbox="fish-finder")


def test_the_actions_are_exactly_six() -> None:
    assert {a.value for a in LauncherAction} == {"start", "stop", "freeze", "thaw", "kill", "status"}


def test_request_has_exactly_two_fields() -> None:
    assert set(LauncherRequest.model_fields) == {"action", "sandbox"}


@pytest.mark.parametrize(
    "extra",
    [
        {"image": "evil:latest"},
        {"mounts": ["/:/host"]},
        {"env": {"A": "b"}},
        {"privileged": True},
        {"network": "host"},
        {"args": []},
        {"timeout": 5},
    ],
)
def test_request_rejects_any_other_field(extra: dict[str, object]) -> None:
    raw = json.dumps({"action": "start", "sandbox": "fish-finder", **extra}).encode()
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        parse_launcher_request(raw)


@pytest.mark.parametrize("action", ["restart", "exec", "rm", "START", "", "unfreeze", "unpause", "resume", "THAW"])
def test_request_rejects_unknown_actions(action: str) -> None:
    with pytest.raises(ValidationError):
        parse_launcher_request(json.dumps({"action": action, "sandbox": "x"}).encode())


@pytest.mark.parametrize("sandbox", ["../etc", "a/b", "Fish", "fish_finder", "", "a" * 33, "fish finder"])
def test_request_rejects_non_slug_names(sandbox: str) -> None:
    with pytest.raises(ValidationError):
        parse_launcher_request(json.dumps({"action": "status", "sandbox": sandbox}).encode())


def test_request_rejects_missing_fields_and_wrong_types() -> None:
    with pytest.raises(ValidationError):
        parse_launcher_request(b'{"action": "status"}')
    with pytest.raises(ValidationError):
        parse_launcher_request(b'{"action": "status", "sandbox": 1}')
    with pytest.raises(ValidationError):
        parse_launcher_request(b'["status", "x"]')
    with pytest.raises(ValidationError):
        parse_launcher_request(b"not json")


def test_request_rejects_oversized_message() -> None:
    raw = b'{"action": "status", "sandbox": "x"' + b" " * LAUNCHER_MAX_MESSAGE_BYTES + b"}"
    with pytest.raises(ValueError, match="too large"):
        parse_launcher_request(raw)


def test_request_is_frozen() -> None:
    request = LauncherRequest(action=LauncherAction.STOP, sandbox="x")
    with pytest.raises(ValidationError):
        request.sandbox = "y"


def test_response_reports_observed_state() -> None:
    response = LauncherResponse.model_validate_json(
        '{"action": "freeze", "sandbox": "x", "ok": true, "state": "frozen", "reason": null}'
    )
    assert response.state is SandboxState.FROZEN


FAILED = {"reason": LauncherReason.DOCKER_FAILED, "message": REASON_MESSAGES[LauncherReason.DOCKER_FAILED]}
INVALID = {"reason": LauncherReason.INVALID_REQUEST, "message": REASON_MESSAGES[LauncherReason.INVALID_REQUEST]}


def test_response_reason_and_message_iff_not_ok() -> None:
    with pytest.raises(ValidationError):
        LauncherResponse(action=LauncherAction.KILL, sandbox="x", ok=True, state=SandboxState.STOPPED, **FAILED)
    with pytest.raises(ValidationError):
        LauncherResponse(action=LauncherAction.KILL, sandbox="x", ok=False, state=SandboxState.RUNNING)
    with pytest.raises(ValidationError):  # a reason always comes with its message
        LauncherResponse(action=LauncherAction.KILL, sandbox="x", ok=False, state=SandboxState.RUNNING,
                         reason=LauncherReason.DOCKER_FAILED)  # fmt: skip
    LauncherResponse(action=LauncherAction.KILL, sandbox="x", ok=False, state=SandboxState.UNKNOWN, **FAILED)


def test_every_reason_has_a_fixed_message_that_fits_the_contract() -> None:
    assert set(REASON_MESSAGES) == set(LauncherReason)
    for reason, message in REASON_MESSAGES.items():
        LauncherResponse(action=LauncherAction.START, sandbox="x", ok=False, state=SandboxState.ABSENT,
                         reason=reason, message=message)  # fmt: skip


@pytest.mark.parametrize(
    "message",
    [
        "docker: Error response from daemon: invalid mount config: /srv/secret/path",  # a host path
        "line one\nline two",
        'quoted "stderr"',
        "x" * 201,
        "",
    ],
)
def test_the_message_cannot_carry_paths_or_free_text(message: str) -> None:
    """Docker's stderr (host paths, other containers) never crosses the launcher socket."""
    with pytest.raises(ValidationError):
        LauncherResponse(action=LauncherAction.START, sandbox="x", ok=False, state=SandboxState.ABSENT,
                         reason=LauncherReason.DOCKER_FAILED, message=message)  # fmt: skip


def test_response_may_omit_identity_only_for_invalid_request() -> None:
    LauncherResponse(action=None, sandbox=None, ok=False, state=SandboxState.UNKNOWN, **INVALID)
    with pytest.raises(ValidationError):
        LauncherResponse(action=None, sandbox=None, ok=False, state=SandboxState.UNKNOWN, **FAILED)


def test_response_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        LauncherResponse.model_validate_json(
            '{"action": "status", "sandbox": "x", "ok": true, "state": "running", "detail": "docker said..."}'
        )
