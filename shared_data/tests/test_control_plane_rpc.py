"""The proxy -> operator RPC and the git worker contracts: strict, closed, and limited to what the proxy may ask."""

from __future__ import annotations

import json
from typing import get_args

import pytest
from pydantic import ValidationError

from shared_data.control_plane_rpc import (
    PROXY_EVENT_KINDS,
    AckCutoff,
    CutOff,
    EmitEvent,
    Hold,
    RecordExchange,
    RefreshChatGpt,
    RpcRequest,
    parse_rpc_request,
)
from shared_data.git_worker import (
    GIT_LINE_MAX_BYTES,
    GIT_TEXT_CHUNK,
    GitCommitParents,
    GitCommitStart,
    GitCommitText,
    GitLogDone,
    GitLogFailed,
    GitLogLine,
    GitLogRequest,
)
from shared_data.operator_api import SecurityEventKind


def _frame(data: dict[str, object]) -> bytes:
    return json.dumps(data).encode()


EVENT_STAMP = {"event_id": "e" * 32, "occurred_at": "2026-12-12T17:33:40+00:00"}


def test_requests_parse_by_method():
    event = parse_rpc_request(_frame({"method": "emit_event", **EVENT_STAMP, "sandbox": "alpha",
                                      "kind": "egress_denied", "summary": "denied"}))  # fmt: skip
    assert isinstance(event, EmitEvent)
    ack = parse_rpc_request(_frame({"method": "ack_cutoff", "cutoff_id": 3, "streams_closed": 0}))
    assert isinstance(ack, AckCutoff)
    hold = parse_rpc_request(_frame({"method": "hold", "sandbox": "alpha", "session_id": "session-0001",
                                     "operation": {"kind": "egress", "host": "example.com", "port": 443}}))  # fmt: skip
    assert isinstance(hold, Hold)


@pytest.mark.parametrize("kind", sorted(set(SecurityEventKind) - PROXY_EVENT_KINDS))
def test_the_proxy_cannot_record_operator_or_launcher_events(kind: SecurityEventKind):
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({"method": "emit_event", **EVENT_STAMP, "sandbox": "alpha", "kind": kind.value,
                                  "summary": "x"}))


def test_a_proxy_event_carries_its_id_and_a_time_with_a_zone():
    for missing in ("event_id", "occurred_at"):
        data = {"method": "emit_event", **EVENT_STAMP, "sandbox": "alpha", "kind": "egress_denied", "summary": "x"}
        del data[missing]
        with pytest.raises(ValidationError):
            parse_rpc_request(_frame(data))
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({"method": "emit_event", "event_id": "e" * 32, "occurred_at": "2026-12-12T17:33:40",
                                  "sandbox": "alpha", "kind": "egress_denied", "summary": "x"}))


def test_unknown_methods_and_fields_are_refused():
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({"method": "resume_access", "sandbox": "alpha"}))
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({"method": "ack_cutoff", "cutoff_id": 3, "streams_closed": 0, "side": "operator"}))
    with pytest.raises(ValidationError):  # strict: no coercion
        parse_rpc_request(_frame({"method": "ack_cutoff", "cutoff_id": "3", "streams_closed": 0}))


def test_cut_off_is_only_for_secret_rule_matches():
    assert CutOff(sandbox="alpha", rules=("prod-db",)).reason.value == "secret_rule"
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({"method": "cut_off", "sandbox": "alpha", "reason": "operator", "rules": ["x"]}))


def test_cut_off_names_rules_never_free_text():
    """The freeze's cause the operator sees comes from rule names it checks, never from text the proxy wrote."""
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({"method": "cut_off", "sandbox": "alpha", "rules": []}))
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({"method": "cut_off", "sandbox": "alpha", "rules": ["see http://x <b>"]}))
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({"method": "cut_off", "sandbox": "alpha", "rules": ["x"], "detail": "x"}))


RPC_METHODS = {"emit_event", "cut_off", "ack_cutoff", "record_exchange", "record_gap", "credential_notice",
               "refresh_chatgpt", "refresh_google", "hold"}


def test_the_rpc_has_no_method_that_resumes_thaws_or_unsuspends():
    """Hard requirement (docs/security-overview.md): nothing the proxy can ask lifts a suspension. The RPC's
    methods are exactly these; none resumes, thaws, un-suspends, enables or starts anything."""
    methods = {member.model_fields["method"].default for member in get_args(get_args(RpcRequest)[0])}
    assert methods == RPC_METHODS
    forbidden = ("resume", "thaw", "unsuspend", "suspend", "unfreeze", "enable", "lift", "start", "restore", "unpause")
    assert not [m for m in methods if any(word in m for word in forbidden)]
    for method in ("resume", "resume_access", "thaw", "unsuspend", "lift_suspension", "start_sandbox", "enable"):
        with pytest.raises(ValidationError):
            parse_rpc_request(_frame({"method": method, "sandbox": "alpha"}))


def test_refresh_names_the_token_by_hash_only():
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({"method": "refresh_chatgpt", "used_sha256": "sk-not-a-hash", "force": True}))
    assert RefreshChatGpt(used_sha256="a" * 64, force=False).force is False


_RAW = {"method": "record_exchange", "exchange_id": "e" * 32, "sandbox": "alpha", "session_id": "session-0001", "harness": "codex",
        "request_at": "2026-12-02T10:00:00Z",
        "request": {"model": "gpt", "items": [{"kind": "tool_call", "name": "shell", "input": '{"cmd": ["ls"]}',
                                               "command": "ls"}],
                    "tool_names": "shell", "first_text_sha256": "0" * 64}}  # fmt: skip


def test_record_exchange_carries_parsed_items_not_raw_bodies():
    parsed = parse_rpc_request(_frame(_RAW))
    assert isinstance(parsed, RecordExchange) and parsed.request.items[0].input == '{"cmd": ["ls"]}'
    assert parsed.request.items[0].command == "ls"
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({**_RAW, "request_body": "e30="}))


def _with_items(*items: dict, blobs: list | None = None) -> dict:
    return {**_RAW, "request": {**_RAW["request"], "items": list(items)}, "blobs": blobs or []}


def test_bulk_never_travels_as_json():
    """Review N1: inline texts are short, everything longer is a blob reference; no JSON value is accepted."""
    from shared_data.control_plane_rpc import INLINE_MAX

    for bad in ([{}, {}], {"a": 1}, 7.5, None):
        with pytest.raises(ValidationError):
            parse_rpc_request(_frame(_with_items({"kind": "tool_call", "input": bad})))
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame(_with_items({"kind": "text", "text": "x" * (INLINE_MAX + 1)})))
    with pytest.raises(ValidationError):  # a reference to a blob that is not listed
        parse_rpc_request(_frame(_with_items({"kind": "text", "text": 0})))
    blob = {"sha256": "a" * 64, "size": 300}
    parsed = parse_rpc_request(_frame(_with_items({"kind": "text", "text": 0}, blobs=[blob])))
    assert isinstance(parsed, RecordExchange) and parsed.request.items[0].text == 0
    with pytest.raises(ValidationError):  # listed twice
        parse_rpc_request(_frame(_with_items({"kind": "text", "text": 0}, blobs=[blob, blob])))


def test_an_exchange_is_bounded_in_items_and_blob_bytes():
    from shared_data.control_plane_rpc import BLOB_MAX_BYTES, EXCHANGE_BLOB_BYTES_MAX, ITEMS_MAX

    with pytest.raises(ValidationError):
        parse_rpc_request(_frame(_with_items(*[{"kind": "text"}] * (ITEMS_MAX + 1))))
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame(_with_items(blobs=[{"sha256": "a" * 64, "size": BLOB_MAX_BYTES + 1}])))
    count = EXCHANGE_BLOB_BYTES_MAX // BLOB_MAX_BYTES + 1
    blobs = [{"sha256": f"{n:064x}", "size": BLOB_MAX_BYTES} for n in range(count)]
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame(_with_items(blobs=blobs)))


def test_parts_are_numbered_within_their_count():
    totals = {"items": 2, "envelope_bytes": 1000, "content_bytes": 0}
    parse_rpc_request(_frame({**_RAW, "part": 1, "parts": 2, "totals": totals}))
    with pytest.raises(ValidationError):  # several parts declare their totals, one part does not
        parse_rpc_request(_frame({**_RAW, "part": 1, "parts": 2}))
    with pytest.raises(ValidationError):
        parse_rpc_request(_frame({**_RAW, "totals": totals}))
    for bad in ({"part": 2, "parts": 2}, {"part": 0, "parts": 0}, {"part": -1, "parts": 2}):
        with pytest.raises(ValidationError):
            parse_rpc_request(_frame({**_RAW, **bad}))
    with pytest.raises(ValidationError):  # every envelope names its exchange
        parse_rpc_request(_frame({k: v for k, v in _RAW.items() if k != "exchange_id"}))


def test_an_envelope_of_empty_items_fails_at_the_first():
    """Review L-a: the item lists stop at their first invalid element (not one error per element)."""
    import time

    from shared_data.control_plane_rpc import ENVELOPE_MAX_BYTES

    head = json.dumps({**_RAW, "request": {**_RAW["request"], "items": []}}).encode()
    count = (ENVELOPE_MAX_BYTES - len(head)) // 3
    raw = head.replace(b'"items": []', b'"items": [' + b",".join([b"{}"] * count) + b"]")
    started = time.perf_counter()
    with pytest.raises(ValidationError) as caught:
        parse_rpc_request(raw)
    assert caught.value.error_count() < 10 and time.perf_counter() - started < 0.2


def test_every_listed_blob_is_referenced_and_every_part_carries_an_item():
    """Review (fifth pass) 1: what is held is what is charged; the totals bound the number of parts."""
    blob = {"sha256": "a" * 64, "size": 300}
    with pytest.raises(ValidationError, match="nothing refers to"):
        parse_rpc_request(_frame(_with_items({"kind": "text", "text": "x"}, blobs=[blob])))
    totals = {"items": 4096, "envelope_bytes": 2**30, "content_bytes": 0}
    with pytest.raises(ValidationError, match="carries an item"):
        parse_rpc_request(_frame({**_with_items(), "part": 1, "parts": 4096, "totals": totals}))
    with pytest.raises(ValidationError, match="carries an item"):  # more parts than declared items
        parse_rpc_request(_frame({**_RAW, "part": 1, "parts": 3, "totals": {**totals, "items": 2}}))


def test_the_compact_envelope_round_trips():
    from shared_data.control_plane_rpc import encode_envelope

    parsed = parse_rpc_request(_frame(_RAW))
    assert isinstance(parsed, RecordExchange)
    assert parse_rpc_request(encode_envelope(parsed)) == parsed


def test_git_worker_lines_are_strict_and_commits_whole():
    from pydantic import TypeAdapter

    lines: TypeAdapter[GitLogLine] = TypeAdapter(GitLogLine)
    assert GitLogRequest(job="0" * 32, new=True, timeout_seconds=10).new is True
    with pytest.raises(ValidationError):
        GitLogRequest(job="../x", new=True, timeout_seconds=10)
    with pytest.raises(ValidationError):  # no per-observation cap in the contract
        GitLogRequest.model_validate({"job": "0" * 32, "new": True, "timeout_seconds": 10, "max_commits": 50})
    start = lines.validate_json(json.dumps({"type": "commit", "id": "a" * 40, "time": 1, "tz": 0}))
    assert isinstance(start, GitCommitStart)
    with pytest.raises(ValidationError):
        lines.validate_json(json.dumps({"type": "commit", "id": "HEAD", "time": 1, "tz": 0}))
    assert isinstance(lines.validate_json(json.dumps({"type": "parents", "ids": ["b" * 40]})), GitCommitParents)
    with pytest.raises(ValidationError):  # a parent list is sent in pieces of at most GIT_PARENTS_CHUNK
        lines.validate_json(json.dumps({"type": "parents", "ids": ["b" * 40] * 1025}))
    for kind in ("author", "message"):
        piece = lines.validate_json(json.dumps({"type": kind, "text": "m" * GIT_TEXT_CHUNK}))
        assert isinstance(piece, GitCommitText) and piece.type == kind
        with pytest.raises(ValidationError):  # texts come in pieces (any number of them), never one huge line
            lines.validate_json(json.dumps({"type": kind, "text": "m" * (GIT_TEXT_CHUNK + 1)}))
    worst = json.dumps({"type": "message", "text": "\U0001f600" * GIT_TEXT_CHUNK})  # 12 bytes per character
    assert len(worst.encode()) < GIT_LINE_MAX_BYTES
    assert isinstance(lines.validate_json('{"type": "done", "head": null}'), GitLogDone)
    assert isinstance(lines.validate_json('{"type": "error", "error": "out of memory"}'), GitLogFailed)
    with pytest.raises(ValidationError):
        lines.validate_json('{"type": "error", "error": ""}')
    with pytest.raises(ValidationError):
        lines.validate_json('{"type": "commits", "commits": []}')
