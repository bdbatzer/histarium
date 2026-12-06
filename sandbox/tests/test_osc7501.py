"""The OSC 7501 parser (Antigravity's status sequences) and the hook helper's Antigravity mapping, as units."""

from __future__ import annotations

import json

from runner.hook_helper import antigravity_kind, build_message
from runner.osc7501 import MAX_SEQUENCE, Osc7501Parser


def osc(body: str, end: bytes = b"\x07") -> bytes:
    return b"\x1b]7501;" + body.encode() + b":app=antigravity" + end


def kinds(messages: list[bytes]) -> list[str]:
    return [json.loads(m)["kind"] for m in messages]


def test_states_and_the_transitions_that_report() -> None:
    parser = Osc7501Parser()
    assert kinds(parser.feed(osc("state=blocked:kind=auth") + osc("state=idle") + osc("state=working"))) == []
    assert kinds(parser.feed(osc("state=blocked:kind=permission:msg=QXBwcm92ZSBCYXNo"))) == ["waiting_for_permission"]
    assert kinds(parser.feed(osc("state=working", b"\x1b\\"))) == ["working"]  # ST ends it as well as BEL
    assert kinds(parser.feed(osc("state=done:msg=VGFzayBjb21wbGV0ZQ==") + osc("state=idle"))) == []
    assert kinds(parser.feed(osc("state=working") + osc("state=idle"))) == ["waiting_for_input"]  # interrupted
    assert kinds(parser.feed(osc("state=error"))) == ["turn_failed"]
    assert kinds(parser.feed(osc("state=idle"))) == []


def test_a_sequence_split_anywhere_is_reassembled() -> None:
    whole = b"text " + osc("state=blocked:kind=question") + b" more"
    for cut in range(1, len(whole)):
        parser = Osc7501Parser()
        assert kinds(parser.feed(whole[:cut]) + parser.feed(whole[cut:])) == ["waiting_for_input"], cut


def test_other_apps_unterminated_and_oversized_sequences_report_nothing() -> None:
    parser = Osc7501Parser()
    assert parser.feed(b"\x1b]7501;state=error:app=other\x07") == []
    assert parser.feed(b"\x1b]7501;state=error:app=antigravity:msg=" + b"A" * (MAX_SEQUENCE + 10)) == []
    assert parser.feed(b"A" * 10 + b"\x07") == []  # the dropped one's tail is not taken for a sequence
    assert kinds(parser.feed(osc("state=error"))) == ["turn_failed"]
    assert parser.feed(b"\x1b]0;title\x07\x1b]8;;http://x\x07") == []


def test_the_hook_helper_maps_agy_events() -> None:
    root = {"conversationId": "c1", "rootConversationId": "c1"}
    sub = {"conversationId": "c2", "rootConversationId": "c1"}
    assert antigravity_kind({**root, "hookEventName": "SessionStart"}) == ("session_started",
                                                                          {"hook_event_name": "SessionStart"})
    kind, fields = antigravity_kind({**root, "hookEventName": "PreInvocation", "invocationNum": 0,
                                     "lastUserInput": "hello"}) or ("", {})  # fmt: skip
    assert (kind, fields["prompt"]) == ("prompt_submitted", "hello")
    assert antigravity_kind({**root, "hookEventName": "PreInvocation", "invocationNum": 2}) is None
    assert antigravity_kind({**root, "hookEventName": "PostToolUse"}) is None
    assert antigravity_kind({**root, "hookEventName": "Stop", "terminationReason": "ERROR"})[0] == "turn_failed"  # type: ignore[index]
    assert antigravity_kind({**root, "hookEventName": "Stop"})[0] == "turn_finished"  # type: ignore[index]
    assert antigravity_kind({**sub, "hookEventName": "SessionStart"}) == (
        "subagent_started", {"hook_event_name": "SessionStart", "agent_id": "c2"})
    assert antigravity_kind({**sub, "hookEventName": "PreInvocation", "invocationNum": 0}) is None
    assert build_message("antigravity", {**sub, "hookEventName": "PreToolUse"}) is None
    message = json.loads(build_message("antigravity", {**root, "hookEventName": "PreInvocation", "invocationNum": 0,
                                                       "lastUserInput": "a\nb"}) or b"{}")  # fmt: skip
    assert message == {"kind": "prompt_submitted", "hook_event_name": "PreInvocation", "prompt": "a b"}
