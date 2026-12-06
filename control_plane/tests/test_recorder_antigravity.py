"""The run recorder for Antigravity CLI: Code Assist requests and responses, subagents from the cascade labels and
agy's subagent hooks as one agent, agent messages, side requests as the utility agent, the system instruction once,
nothing capped."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

import agy_1523 as agy
import pytest
from shared_data.common import Harness
from shared_data.runs import EntryKind, LinkProvenance, MessagePayload, Provenance
from test_recorder import SESSION, _agents, _entries, _messages, db, record_exchange  # noqa: F401

from src.clock import from_text, utc_now
from src.observability import proxy_activity
from src.runs.manager import _agents as agent_views
from src.runs.rundb import RunDb
from src.runs.traffic import cascade_agent_id, report_cascade_agent
from src.sandbox_facing.recording import Exchange, build_exchange, unrecordable
from src.security.redaction import NO_SECRETS

START = utc_now().replace(microsecond=0) - timedelta(minutes=5)


def at(second: float) -> datetime:
    return START + timedelta(seconds=second)


def exchange(body: dict[str, Any], response: bytes, *, second: float, path_json: bool = False,
             status: int = 200) -> Exchange:  # fmt: skip
    return Exchange(sandbox="alpha", session_id=SESSION, harness=Harness.ANTIGRAVITY, provider="google",
                    request_body=json.dumps(body).encode(), request_at=at(second),
                    response_type="application/json" if path_json else "text/event-stream",
                    response_body=response, response_status=status,
                    response_at=at(second + 0.5))  # fmt: skip


def hook(db: RunDb, cascade: str, *, started: bool, second: float) -> None:  # noqa: F811
    """agy's SessionStart or Stop hook of a subagent, as ``sessions._cascade_hook`` records it."""
    with db.write() as cur:
        report_cascade_agent(cur, session_id=SESSION, cascade_id=cascade, started=started, at=at(second))


def test_parsing_a_turn_with_streamed_text_calls_results_and_thoughts() -> None:
    body = agy.agent_request(agy.prompt("list the files"),
                             agy.model({"text": "Looking.", "thought": True}, agy.call("c1", "run_command",
                                                                                      {"CommandLine": "ls"})),
                             agy.result("c1", "run_command", "a.txt\nb.txt"))  # fmt: skip
    parsed = proxy_activity.parse_request("google", json.dumps(body).encode())
    assert parsed is not None and parsed.model == "gemini-3-pro" and parsed.stream_hint == agy.ROOT
    assert parsed.cascade == proxy_activity.GoogleCascade(agy.ROOT, agy.ROOT, None, None)
    assert parsed.request_type == "agent" and "invoke_subagent" in parsed.tool_names
    kinds = [(i.kind, i.role, i.name or i.text[:30]) for i in parsed.items]
    assert kinds == [
        ("text", "system", agy.SYSTEM[:30]),
        ("text", "user", "<USER_REQUEST>\nlist the files\n"),
        ("opaque", "assistant", '[thought] {"text": "Looking.",'),
        ("tool_call", "", "run_command"),
        ("tool_result", "", ""),
    ]
    result = parsed.items[-1]
    assert (result.tool_use_id, result.content, result.is_error) == ("c1", "a.txt\nb.txt", False)
    response = agy.sse(agy.chunk({"text": "Two "}), agy.chunk({"text": "files."}),
                       agy.chunk(agy.call("c2", "read_file", {"Path": "/workspace/a.txt"}), finish="STOP"))
    reply = proxy_activity.parse_response("google", "text/event-stream", response, call_counts=parsed.call_counts)
    assert reply.model == "gemini-3-pro"
    assert [(i.kind, i.text or i.name) for i in reply.items] == [("text", "Two files."), ("tool_call", "read_file")]
    single = json.dumps(agy.chunk({"text": "Search results."})).encode()  # generateContent: one JSON object
    assert [i.text for i in proxy_activity.parse_response("google", "application/json", single).items] == [
        "Search results."]


def test_calls_without_ids_pair_with_their_results_by_occurrence() -> None:
    body = agy.agent_request(agy.prompt("go"),
                             agy.model({"functionCall": {"name": "read_file", "args": {"Path": "a"}}}),
                             agy.model({"functionResponse": {"name": "read_file", "response": {"output": "A"}}}),
                             agy.model({"functionCall": {"name": "read_file", "args": {"Path": "b"}}}),
                             agy.model({"functionResponse": {"name": "read_file", "response": {"error": "no"}}}))
    parsed = proxy_activity.parse_request("google", json.dumps(body).encode())
    assert parsed is not None
    pairs = [(i.kind, i.tool_use_id, i.is_error) for i in parsed.items if i.kind != "text"]
    assert pairs == [("tool_call", "read_file#0", False), ("tool_result", "read_file#0", False),
                     ("tool_call", "read_file#1", False), ("tool_result", "read_file#1", True)]
    reply = proxy_activity.parse_response("google", "text/event-stream", agy.sse(agy.chunk(
        {"functionCall": {"name": "read_file", "args": {"Path": "c"}}})), call_counts=parsed.call_counts)
    assert reply.items[0].tool_use_id == "read_file#2"  # the next one, not a repeat of #0


def _ended(db: RunDb, agent: str) -> list[Any]:  # noqa: F811
    return [e for e in _entries(db) if e.kind is EntryKind.AGENT_ENDED and e.agent_id == agent]


@pytest.mark.parametrize("hook_first", [True, False])
def test_a_subagent_from_its_hooks_and_its_traffic_is_one_agent(db: RunDb, hook_first: bool) -> None:  # noqa: F811
    """The first real-account run (agy 1.5.23, 2026-12-06): agy's subagent hooks (``SessionStart`` and ``Stop`` of
    its cascade) and its traffic once made two agents, a ``reported`` one and an inferred ``research`` one, and the
    subagent never ended. Now they are one, whichever is recorded first, and the hook's Stop ends it."""
    prompt = agy.prompt("Research continual learning with a subagent.")
    spawn = agy.call("call-sub-1", "invoke_subagent", {"TypeName": "research", "Role": "Researcher",
                                                      "Prompt": "Research continual learning."})  # fmt: skip
    title = agy.checkpoint_request("Research continual learning with a subagent.")
    record_exchange(db, exchange(title, agy.sse(agy.chunk({"text": "Continual learning"})), second=0), NO_SECRETS)
    record_exchange(db, exchange(agy.agent_request(prompt), agy.sse(agy.chunk(spawn)), second=1), NO_SECRETS)
    if hook_first:  # the SessionStart hook arrives before the subagent's first exchange is recorded (as in the run)
        hook(db, agy.CHILD, started=True, second=1.9)
    parent: list[dict[str, Any]] = [prompt, agy.model(spawn),
                                    agy.result("call-sub-1", "invoke_subagent", agy.subagent_created(agy.CHILD))]
    record_exchange(db, exchange(agy.agent_request(*parent), agy.sse(agy.chunk({"text": "Launched."})), second=2),
                    NO_SECRETS)  # fmt: skip
    parent.append(agy.model({"text": "Launched."}))
    task = agy.system_message(agy.ROOT, "Research continual learning.")
    search = agy.call("c-search", "search_web", {"query": "continual learning 2026"})
    record_exchange(db, exchange(agy.agent_request(task, cascade=agy.CHILD, parent=agy.ROOT, subagent_type="research"),
                                 agy.sse(agy.chunk(search)), second=2.1), NO_SECRETS)  # fmt: skip
    if not hook_first:  # recorded after the traffic, received earlier
        hook(db, agy.CHILD, started=True, second=1.9)
    record_exchange(db, exchange(agy.web_search_request("continual learning 2026"),
                                 json.dumps(agy.chunk({"text": "Results."})).encode(), second=3, path_json=True),
                    NO_SECRETS)  # fmt: skip
    report = "# State of Continual Learning\n\nIt moved from forgetting to memory."
    send = agy.call("c-send", "send_message", {"Recipient": agy.ROOT, "Message": report})
    child = [task, agy.model(search), agy.result("c-search", "search_web", "Results.")]
    record_exchange(db, exchange(agy.agent_request(*child, cascade=agy.CHILD, parent=agy.ROOT,
                                                   subagent_type="research"),
                                 agy.sse(agy.chunk(send)), second=4), NO_SECRETS)  # fmt: skip
    child += [agy.model(send), agy.result("c-send", "send_message", f'Message sent to "{agy.ROOT}".')]
    record_exchange(db, exchange(agy.agent_request(*child, cascade=agy.CHILD, parent=agy.ROOT,
                                                   subagent_type="research"),
                                 agy.sse(agy.chunk({"text": "Report delivered."})), second=5), NO_SECRETS)  # fmt: skip
    # The parent gets the report as a message from the subagent's cascade, before the subagent's Stop is recorded.
    parent.append(agy.system_message(agy.CHILD, report))
    record_exchange(db, exchange(agy.agent_request(*parent), agy.sse(agy.chunk({"text": "Here is the summary."})),
                                 second=5.2), NO_SECRETS)  # fmt: skip

    [sub] = _agents(db)["subagent"]
    assert sub["agent_id"] == cascade_agent_id(SESSION, agy.CHILD)
    assert (sub["parent_agent_id"], sub["parent_tool_use_id"], sub["label"], sub["link"]) == (
        SESSION, "call-sub-1", "research", "inferred")
    assert from_text(sub["started_at"]) == at(1.9)  # the earlier of the hook and the first request
    assert sub["ended_at"] is None and not _ended(db, sub["agent_id"])  # the message does not end it
    delivered = [e.payload for e in _entries(db) if e.kind is EntryKind.MESSAGE and e.agent_id == SESSION
                 and isinstance(e.payload, MessagePayload) and report in e.payload.text]  # fmt: skip
    assert [(p.role.value, p.from_agent_id) for p in delivered] == [("user", sub["agent_id"])]
    hook(db, agy.CHILD, started=False, second=5.1)  # its Stop: observed, so it ends the subagent
    [sub] = _agents(db)["subagent"]
    assert from_text(sub["ended_at"]) == at(5.1)
    [ended] = _ended(db, sub["agent_id"])
    assert ended.provenance is Provenance.REPORTED and ended.payload.reported_agent_id == agy.CHILD  # type: ignore[union-attr]
    started = [(e.provenance, e.payload.link) for e in _entries(db)  # type: ignore[union-attr]
               if e.kind is EntryKind.AGENT_STARTED and e.agent_id == sub["agent_id"]]
    assert sorted(started) == [(Provenance.OBSERVED, LinkProvenance.INFERRED),
                               (Provenance.REPORTED, LinkProvenance.REPORTED)]  # fmt: skip
    # The run's agent list: one subagent, linked to its call, carrying the hook's report.
    [view] = [v for v in agent_views(db) if v.role.value == "subagent"]
    assert (view.agent_id, view.link, view.reported_agent_id, view.ended_at) == (
        sub["agent_id"], LinkProvenance.INFERRED, agy.CHILD, at(5.1))
    # Its task, from its parent, is its prompt: not linked.
    sub_messages = [e.payload for e in _entries(db) if e.kind is EntryKind.MESSAGE and e.agent_id == sub["agent_id"]
                    and isinstance(e.payload, MessagePayload) and e.payload.role.value == "user"]  # fmt: skip
    assert [(p.text, p.from_agent_id) for p in sub_messages] == [(task["parts"][0]["text"], None)]
    assert _messages(db, sub["agent_id"], everything=True)[0] == ("system", agy.RESEARCH_SYSTEM)
    assert [e.payload.name for e in _entries(db) if e.kind is EntryKind.TOOL_CALL  # type: ignore[union-attr]
            and e.agent_id == sub["agent_id"]] == ["search_web", "send_message"]
    # The session: its conversation once each, its system instruction once, its one call.
    session_texts = _messages(db, SESSION)
    assert session_texts[0] == ("user", prompt["parts"][0]["text"])
    assert session_texts[-1] == ("assistant", "Here is the summary.")
    assert sum(1 for role, _ in _messages(db, SESSION, everything=True) if role == "system") == 1
    # Side requests (the title and the web search) are the utility agent's, never a stream of their own.
    [utility] = _agents(db)["utility"]
    assert {text for _, text in _messages(db, utility["agent_id"])} >= {"Continual learning", "Results."}
    assert len(db.all("SELECT * FROM streams")) == 2  # the root cascade and the subagent's


def test_a_subagent_known_only_from_its_hooks_is_one_reported_agent(db: RunDb) -> None:  # noqa: F811
    record_exchange(db, exchange(agy.agent_request(agy.prompt("go")), agy.sse(agy.chunk({"text": "ok"})), second=0),
                    NO_SECRETS)  # fmt: skip
    hook(db, agy.CHILD, started=True, second=1)
    hook(db, agy.CHILD, started=False, second=2)
    [view] = [v for v in agent_views(db) if v.role.value == "subagent"]
    assert (view.agent_id, view.parent_agent_id, view.link, view.reported_agent_id) == (
        cascade_agent_id(SESSION, agy.CHILD), SESSION, LinkProvenance.REPORTED, agy.CHILD)
    assert (view.started_at, view.ended_at) == (at(1), at(2))
    hook(db, agy.CHILD, started=True, second=3)  # revived: running again until its next Stop
    assert [v.ended_at for v in agent_views(db) if v.role.value == "subagent"] == [None]
    hook(db, agy.CHILD, started=False, second=4)
    assert [v.ended_at for v in agent_views(db) if v.role.value == "subagent"] == [at(4)]


def test_agy_messages_link_only_a_subagent_of_the_receiver(db: RunDb) -> None:  # noqa: F811
    """agy's other ``sender=system`` messages: its report that a subagent went idle without sending anything (captured
    against a fake endpoint) is linked to that subagent and does not end it; its notice after a restart (the
    real-account run) is its own, recorded as a system message and never taken for the operator's prompt."""
    other = "0c5e8a1d-1111-4222-8333-444455556666"  # a cascade that is no subagent of the session
    prompt = agy.prompt("Try the web search with a subagent now.")
    notice = agy.system_message("system", agy.RESTART_NOTICE, priority="MESSAGE_PRIORITY_LOW")
    spawn = agy.call("call-sub-1", "invoke_subagent", {"TypeName": "self", "Prompt": "Say ok."})
    parent: list[dict[str, Any]] = [prompt, notice]
    record_exchange(db, exchange(agy.agent_request(*parent), agy.sse(agy.chunk(spawn)), second=0), NO_SECRETS)
    parent += [agy.model(spawn), agy.result("call-sub-1", "invoke_subagent", agy.subagent_created(agy.CHILD))]
    record_exchange(db, exchange(agy.agent_request(agy.system_message(agy.ROOT, "Say ok."), cascade=agy.CHILD,
                                                   parent=agy.ROOT, subagent_type="self"),
                                 agy.sse(agy.chunk({"text": "child-ok"})), second=1), NO_SECRETS)  # fmt: skip
    idle = agy.system_message("system", agy.IDLE.format(agy.CHILD, "child-ok"))
    stranger = agy.system_message(other, "Hello from elsewhere.")
    parent += [agy.model({"text": "Waiting."}), idle, stranger]
    record_exchange(db, exchange(agy.agent_request(*parent), agy.sse(agy.chunk({"text": "It said ok."})), second=2),
                    NO_SECRETS)  # fmt: skip

    [sub] = _agents(db)["subagent"]
    assert sub["ended_at"] is None and not _ended(db, sub["agent_id"])  # only its Stop hook ends it
    recorded = {e.payload.text: (e.payload.role.value, e.payload.from_agent_id) for e in _entries(db)
                if e.kind is EntryKind.MESSAGE and e.agent_id == SESSION
                and isinstance(e.payload, MessagePayload)}  # fmt: skip
    text = lambda turn: turn["parts"][0]["text"]  # noqa: E731
    assert recorded[text(notice)] == ("system", None)
    assert recorded[text(idle)] == ("user", sub["agent_id"])
    assert recorded[text(stranger)] == ("user", None)
    assert recorded[text(prompt)] == ("user", None)


def test_a_reply_held_during_a_freeze_is_marked(db: RunDb) -> None:  # noqa: F811
    from dataclasses import replace

    body = agy.agent_request(agy.prompt("long answer"))
    for second, held in ((0, "delivered"), (2, "discarded")):
        record_exchange(db, replace(exchange(body, agy.sse(agy.chunk({"text": f"reply {held}"})), second=second),
                                    held=held), NO_SECRETS)  # fmt: skip
    marks = [e.payload.delivered for e in _entries(db) if e.kind is EntryKind.RESPONSE_HELD]  # type: ignore[union-attr]
    assert marks == [True, False]
    # the discarded reply is recorded as read, next to its mark
    assert ("assistant", "reply discarded") in _messages(db, SESSION)


def test_shell_and_edit_calls_are_attributed(db: RunDb) -> None:  # noqa: F811
    calls = [agy.call("c1", "run_command", {"CommandLine": "git commit -am x", "WaitMsBeforeAsync": 1000}),
             agy.call("c2", "write_file", {"Path": "/workspace/notes.md", "Content": "hi"}),
             agy.call("c3", "edit_file", {"Path": "/workspace/src/a.py", "Target": "x", "Replacement": "y"})]
    record_exchange(db, exchange(agy.agent_request(agy.prompt("do it")), agy.sse(agy.chunk(*calls)), second=0),
                    NO_SECRETS)  # fmt: skip
    shells = db.all("SELECT tool_use_id, command FROM shell_calls")
    assert [(r["tool_use_id"], r["command"]) for r in shells] == [("c1", "git commit -am x")]
    assert sorted((r["path"], r["tool_use_id"]) for r in db.all("SELECT * FROM tool_paths")) == [
        ("notes.md", "c2"), ("src/a.py", "c3")]


def test_a_successful_reply_the_parser_cannot_read_is_an_error_entry_never_an_empty_reply() -> None:
    array = json.dumps([agy.chunk({"text": "a JSON array, not server-sent events"})]).encode()  # no alt=sse
    [(envelope, blobs)] = build_exchange(exchange(agy.agent_request(agy.prompt("x")), array, second=0,
                                                  path_json=True), NO_SECRETS) or []  # fmt: skip
    assert envelope.response is not None
    [item] = envelope.response.items
    assert (item.kind, item.role, item.is_error) == ("opaque", "assistant", True)
    text = item.text if isinstance(item.text, str) else blobs[item.text].decode()
    assert text.startswith("[unparsed response] [{") and "a JSON array, not server-sent events" in text
    error = json.dumps({"error": {"code": 429, "message": "quota", "status": "RESOURCE_EXHAUSTED"}}).encode()
    [(envelope, _)] = build_exchange(exchange(agy.agent_request(agy.prompt("x")), error, second=0, path_json=True,
                                              status=429), NO_SECRETS) or []  # fmt: skip
    assert envelope.response is not None and envelope.response.items == ()  # an error answer: nothing to read
    empty = agy.sse(agy.chunk({"text": "fine"}))
    [(envelope, _)] = build_exchange(exchange(agy.agent_request(agy.prompt("x")), empty, second=0), NO_SECRETS) or []
    assert envelope.response is not None and [i.kind for i in envelope.response.items] == ["text"]


def test_requests_whose_conversation_is_not_in_them_are_refused() -> None:
    assert unrecordable("google", "/v1internal:streamGenerateContent", agy.agent_request(agy.prompt("x"))) is None
    assert unrecordable("google", "/v1internal:loadCodeAssist", {}) is None  # not a generate call
    assert unrecordable("google", "/v1internal:generateContent", {"request": {}}) == "request.contents must be a list"
    # cachedContent (and every other field agy does not send) is refused before this: provider_features


def test_a_long_antigravity_conversation_is_recorded_whole(db: RunDb) -> None:  # noqa: F811
    turns: list[dict[str, Any]] = [agy.prompt("start")]
    for n in range(1500):
        turns.append(agy.model(agy.call(f"c{n}", "read_file", {"Path": f"/workspace/f{n}"})))
        turns.append(agy.result(f"c{n}", "read_file", "x" * 2000))
    record_exchange(db, exchange(agy.agent_request(*turns), agy.sse(agy.chunk({"text": "done"})), second=0),
                    NO_SECRETS)  # fmt: skip
    entries = _entries(db)
    assert sum(1 for e in entries if e.kind is EntryKind.TOOL_CALL) == 1500
    assert sum(1 for e in entries if e.kind is EntryKind.TOOL_RESULT) == 1500
