"""Step 4b operator API envelopes: event pages, attachments list, live updates, request bodies."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from pydantic import TypeAdapter, ValidationError

from shared_data.operator_api import (
    AttachmentInfo,
    EnrollmentStart,
    LiveUpdate,
    OpenSessionRequest,
    ProviderStatus,
    SecurityEventPage,
    SignInCode,
    SignInStart,
)

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)
EVENT = {
    "event_id": "e" * 32, "sandbox": "alpha", "source": "proxy", "kind": "egress_denied",
    "severity": "warning", "occurred_at": NOW.isoformat(), "summary": "denied",
}  # fmt: skip


def test_event_page_must_be_ascending() -> None:
    entries = [{"seq": 2, "event": EVENT}, {"seq": 1, "event": EVENT}]
    with pytest.raises(ValidationError):
        SecurityEventPage.model_validate_json(json.dumps({"events": entries, "has_more": False}))
    page = SecurityEventPage.model_validate_json(json.dumps({"events": entries[::-1], "has_more": True}))
    assert [e.seq for e in page.events] == [1, 2]


def test_attachment_info_path_matches_name() -> None:
    with pytest.raises(ValidationError):
        AttachmentInfo(filename="a.txt", sandbox_path="/attachments/b.txt", size_bytes=1, uploaded_at=NOW)
    with pytest.raises(ValidationError):
        AttachmentInfo(filename="../a", sandbox_path="/attachments/../a", size_bytes=1, uploaded_at=NOW)


def test_live_update_is_discriminated() -> None:
    adapter: TypeAdapter[object] = TypeAdapter(LiveUpdate)
    update = adapter.validate_json(json.dumps({"type": "security_event", "seq": 5, "event": EVENT}))
    assert type(update).__name__ == "LiveSecurityEvent"
    with pytest.raises(ValidationError):
        adapter.validate_json(json.dumps({"type": "shell", "seq": 5}))


def test_request_bodies_are_strict() -> None:
    assert OpenSessionRequest.model_validate_json('{"harness": "claude-code"}').cols == 120
    with pytest.raises(ValidationError):
        OpenSessionRequest.model_validate_json('{"harness": "claude-code", "command": "bash"}')
    with pytest.raises(ValidationError):
        EnrollmentStart.model_validate_json('{"code": "x", "label": "<script>"}')


def test_provider_status_is_consistent() -> None:
    base = {"provider": "openai", "checked_at": NOW.isoformat()}
    ok = ProviderStatus.model_validate_json(json.dumps(
        {**base, "state": "ok", "credential": "chatgpt_login", "sign_in": "device_code"}))  # fmt: skip
    assert ok.reason is None
    with pytest.raises(ValidationError):  # an operator-installed key has no sign-in flow
        ProviderStatus.model_validate_json(json.dumps(
            {**base, "state": "needs_sign_in", "credential": "api_key", "sign_in": "device_code", "reason": "x"}))
    with pytest.raises(ValidationError):  # a problem always says what it is
        ProviderStatus.model_validate_json(json.dumps(
            {**base, "state": "unreachable", "credential": "api_key", "sign_in": None}))
    with pytest.raises(ValidationError):
        ProviderStatus.model_validate_json(json.dumps({**base, "state": "ok", "credential": "none",
                                                       "sign_in": None, "token": "sk-x"}))  # fmt: skip


def test_sign_in_start_shows_a_code_only_for_the_device_flow() -> None:
    base = {"flow_id": "f" * 32, "provider": "openai", "expires_at": NOW.isoformat()}
    SignInStart.model_validate_json(json.dumps(
        {**base, "kind": "device_code", "url": "https://auth.openai.com/codex/device", "user_code": "ABCD-1234"}))
    with pytest.raises(ValidationError):
        SignInStart.model_validate_json(json.dumps({**base, "kind": "paste_code", "url": "https://x.example/a",
                                                    "user_code": "ABCD-1234"}))  # fmt: skip
    with pytest.raises(ValidationError):
        SignInStart.model_validate_json(json.dumps({**base, "kind": "paste_code", "url": "javascript:alert(1)"}))
    with pytest.raises(ValidationError):
        SignInCode.model_validate_json(json.dumps({"code": ""}))


def test_live_credential_notices() -> None:
    adapter: TypeAdapter[object] = TypeAdapter(LiveUpdate)
    notice = {"provider": "anthropic", "credential": "claude_sign_in", "reported_at": NOW.isoformat()}
    update = adapter.validate_json(json.dumps({"type": "credential_notices", "notices": [notice]}))
    assert type(update).__name__ == "LiveCredentialNotices"


def test_push_contracts_carry_keys_of_the_right_size_and_a_notice_carries_no_content() -> None:
    from shared_data.operator_api import NotificationKind, PushNotice, PushSubscription

    keys = {"p256dh": "A" * 87, "auth": "B" * 22}
    PushSubscription.model_validate({"endpoint": "https://fcm.googleapis.com/fcm/send/x", "keys": keys})
    for bad in [{"endpoint": "http://fcm.googleapis.com/x", "keys": keys},
                {"endpoint": "https://fcm.googleapis.com/x", "keys": {**keys, "p256dh": "A" * 88}},
                {"endpoint": "https://fcm.googleapis.com/x", "keys": {**keys, "auth": "B" * 22 + "=="}},
                {"endpoint": "https://fcm.googleapis.com/x", "keys": keys, "expirationTime": None},
                {"endpoint": "https://fcm.googleapis.com/" + "x" * 2048, "keys": keys}]:  # fmt: skip
        with pytest.raises(ValidationError):
            PushSubscription.model_validate(bad)
    notice = PushNotice(kind=NotificationKind.APPROVAL_NEEDED, sandbox="alpha", session_id="cccccccc00000001",
                        at=datetime(2026, 12, 12, tzinfo=timezone.utc))  # fmt: skip
    assert set(PushNotice.model_fields) == {"kind", "sandbox", "session_id", "at"}
    with pytest.raises(ValidationError):
        PushNotice.model_validate({**notice.model_dump(mode="json"), "summary": "rm -rf"})
