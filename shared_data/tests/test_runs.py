from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from shared_data.operator_api import FileChange
from shared_data.runs import (
    EntryKind,
    FileVersionPayload,
    LinkProvenance,
    MessagePayload,
    MessageRole,
    Provenance,
    RunBlob,
    RunEndReason,
    RunStatus,
    RunSummary,
    TimelineEntry,
    TimelinePage,
    ToolCallPayload,
)

NOW = datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc)
RUN = "a" * 32


def _entry(seq: int = 1, **overrides: object) -> TimelineEntry:
    data: dict[str, object] = {
        "seq": seq, "at": NOW, "run_id": RUN, "agent_id": None, "kind": EntryKind.MESSAGE,
        "provenance": Provenance.OBSERVED, "payload": MessagePayload(role=MessageRole.USER, text="hi"),
    }  # fmt: skip
    data.update(overrides)
    return TimelineEntry(**data)  # type: ignore[arg-type]


def test_entry_round_trips_through_json_with_its_payload_kind() -> None:
    payload = ToolCallPayload(tool_use_id="toolu_1", name="Bash", input='{"command": "ls", "n": [1, 2]}')
    entry = _entry(kind=EntryKind.TOOL_CALL, payload=payload)
    again = TimelineEntry.model_validate_json(entry.model_dump_json())
    assert again == entry
    assert isinstance(again.payload, ToolCallPayload) and again.payload.input == '{"command": "ls", "n": [1, 2]}'


def test_entry_kind_must_match_payload() -> None:
    with pytest.raises(ValidationError):
        _entry(kind=EntryKind.TOOL_RESULT)


def test_unknown_fields_are_refused() -> None:
    raw = json.loads(_entry().model_dump_json())
    raw["payload"]["extra"] = 1
    with pytest.raises(ValidationError):
        TimelineEntry.model_validate_json(json.dumps(raw))


def test_file_version_attribution_and_deletion_rules() -> None:
    FileVersionPayload(path="a.txt", change=FileChange.DELETED, size=None, content_hash=None, previous_hash="0" * 64,
                       binary=False)  # fmt: skip
    with pytest.raises(ValidationError):
        FileVersionPayload(path="a.txt", change=FileChange.DELETED, size=3, content_hash="0" * 64,
                           previous_hash=None, binary=False)  # fmt: skip
    with pytest.raises(ValidationError):  # an agent without saying how it was attributed
        FileVersionPayload(path="a.txt", change=FileChange.ADDED, size=1, content_hash="0" * 64, previous_hash=None,
                           binary=False, agent_id="b" * 32)  # fmt: skip
    with pytest.raises(ValidationError):
        FileVersionPayload(path="../x", change=FileChange.ADDED, size=1, content_hash="0" * 64, previous_hash=None,
                           binary=False)  # fmt: skip
    ok = FileVersionPayload(path="a.txt", change=FileChange.MODIFIED, size=1, content_hash="1" * 64,
                            previous_hash="0" * 64, binary=False, agent_id="b" * 32, tool_use_id="toolu_9",
                            attribution=LinkProvenance.INFERRED)  # fmt: skip
    assert ok.attribution is LinkProvenance.INFERRED


def _summary(**overrides: object) -> RunSummary:
    data: dict[str, object] = {
        "sandbox": "alpha", "run_id": RUN, "started_at": NOW, "definition_sha256": "0" * 64,
        "entry_counts": {EntryKind.MESSAGE: 2}, "agent_count": 1, "status": RunStatus.LIVE, "ended_at": None,
        "end_reason": None, "seal_digest": None,
    }  # fmt: skip
    data.update(overrides)
    return RunSummary(**data)  # type: ignore[arg-type]


def test_run_summary_states() -> None:
    _summary()
    ended = _summary(status=RunStatus.ENDED, ended_at=NOW + timedelta(hours=1),
                     end_reason=RunEndReason.FROZEN_THEN_SHUT_DOWN, seal_digest="f" * 64)  # fmt: skip
    assert RunSummary.model_validate_json(ended.model_dump_json()) == ended
    with pytest.raises(ValidationError):  # ended without a reason
        _summary(status=RunStatus.ENDED, ended_at=NOW)
    with pytest.raises(ValidationError):  # a live run cannot be sealed
        _summary(seal_digest="f" * 64)


def test_timeline_page_is_ascending_and_bounded() -> None:
    TimelinePage(run_id=RUN, entries=(_entry(1), _entry(3)), has_more=False)
    with pytest.raises(ValidationError):
        TimelinePage(run_id=RUN, entries=(_entry(3), _entry(1)), has_more=False)
    with pytest.raises(ValidationError):
        TimelinePage(run_id=RUN, entries=tuple(_entry(i) for i in range(1, 1002)), has_more=True)


def test_blob_has_exactly_one_form() -> None:
    RunBlob(content_hash="0" * 64, size=2, binary=False, text="hi")
    RunBlob(content_hash="0" * 64, size=2, binary=True, base64="AAA=")
    with pytest.raises(ValidationError):
        RunBlob(content_hash="0" * 64, size=2, binary=False, text="hi", base64="AAA=")
