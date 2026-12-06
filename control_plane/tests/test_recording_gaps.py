"""Nothing an agent does goes unrecorded unseen (Fable's fifth pass, items 2-8).

Every way an exchange can fail to reach the run must end as a ``recording_gap`` event in the sandbox's feed (and
so in its run timeline), never only a log line, and recording must never hold the access watcher.
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime
from typing import Any

import pytest
from shared_data.common import Harness
from shared_data.control_plane_rpc import Done, RecordGap

from src.config import SandboxFacingSettings
from src.observability import proxy_activity
from src.rpc.client import RpcRefused
from src.sandbox_facing import operator_link
from src.sandbox_facing.recording import Exchange, build_exchange, unrecordable


def _exchange(sandbox: str, body: dict[str, Any], provider: str = "openai") -> Exchange:
    return Exchange(sandbox=sandbox, session_id="session-0001", harness=Harness.CODEX, provider=provider,
                    request_body=json.dumps(body).encode(), request_at=datetime.now(UTC))  # fmt: skip


class Rpc:
    """The operator, as the proxy's recorder sees it: slow for some sandboxes, refusing gaps when told to."""

    def __init__(self, slow: set[str] | None = None, delay: float = 0.02) -> None:
        self.slow = slow or set()
        self.delay = delay
        self.sent: list[str] = []
        self.gaps: list[RecordGap] = []
        self.refuse_gaps = False

    async def record(self, envelope: bytes, blobs: list[bytes], *, timeout: float) -> bool:
        sandbox = json.loads(envelope)["sandbox"]
        await asyncio.sleep(self.delay if sandbox in self.slow else 0)
        self.sent.append(sandbox)
        return True

    async def call(self, request: Any, reply: Any, **_kwargs: Any) -> Any:
        if self.refuse_gaps:
            from shared_data.control_plane_rpc import RpcError

            raise RpcRefused(RpcError(error="refused", detail="rate limited"))
        self.gaps.append(request)
        return Done()


# -- item 2: requests the recorder cannot see are refused; what it cannot parse is a gap ------------------------


@pytest.mark.parametrize(
    "body",
    [
        {"model": "gpt-5", "previous_response_id": "resp_1", "instructions": "continue"},
        {"model": "gpt-5", "prompt": {"id": "pmpt_1"}},
        {"model": "gpt-5", "conversation": "conv_1", "input": []},
        {"model": "gpt-5", "input": [], "background": True},
        {"model": "gpt-5", "input": {"not": "a list"}},
    ],
)
def test_responses_requests_whose_conversation_the_proxy_cannot_see_are_refused(body: dict[str, Any]) -> None:
    assert unrecordable("openai", "/v1/responses", body) is not None


def test_what_codex_sends_is_allowed() -> None:
    codex = {"model": "gpt-6.1-sol", "instructions": "be brief", "input": [], "tools": [], "store": False,
             "stream": True, "include": ["reasoning.encrypted_content"], "prompt_cache_key": "k",
             "background": False, "previous_response_id": None}  # fmt: skip
    assert unrecordable("openai", "/v1/responses", codex) is None
    assert unrecordable("anthropic", "/v1/messages", {"messages": []}) is None
    assert unrecordable("anthropic", "/v1/messages", {"messages": "x"}) is not None
    assert unrecordable("openai", "/v1/models", None) is None  # not a recorded path


async def test_a_request_the_recorder_cannot_parse_is_a_gap_never_a_silent_skip() -> None:
    rpc = Rpc()
    recorder = operator_link.ProxyRecorder(rpc)  # type: ignore[arg-type]
    recorder.start()
    recorder.submit(_exchange("alpha", {"model": "gpt-5", "previous_response_id": "resp_1"}), lambda t: t)
    await recorder.flush()
    assert rpc.sent == [] and len(rpc.gaps) == 1 and "could not parse" in rpc.gaps[0].reason
    await recorder.aclose()


# -- item 3: recording never holds the access watcher ------------------------------------------------------------


async def test_flushing_for_a_cutoff_waits_only_for_what_was_queued_and_only_so_long() -> None:
    """The reviewer's flush.py: beta keeps submitting faster than its worker drains; acknowledging a cutoff of beta
    waits for what beta had queued at that moment, at most ``FLUSH_BEFORE_ACK``, and alpha's not at all."""
    rpc = Rpc(slow={"beta"}, delay=0.02)
    recorder = operator_link.ProxyRecorder(rpc)  # type: ignore[arg-type]
    recorder.start()
    small = {"model": "m", "input": "hi " * 20000}

    async def flood() -> None:
        while True:
            for _ in range(2):
                recorder.submit(_exchange("beta", small), lambda t: t)
            await asyncio.sleep(0.01)

    task = asyncio.create_task(flood())
    await asyncio.sleep(0.5)
    started = time.perf_counter()
    done = await recorder.flush_for({"beta"}, timeout=1.0)
    beta_took = time.perf_counter() - started
    started = time.perf_counter()
    assert await recorder.flush_for({"alpha"}, timeout=1.0) is True
    alpha_took = time.perf_counter() - started
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    await recorder.aclose()
    print(f"flush_for(beta) while beta floods: {beta_took:.2f}s (done={done}); flush_for(alpha): {alpha_took:.3f}s")
    assert beta_took < 1.2 and alpha_took < 0.05


async def test_the_access_watcher_is_never_held_by_recording() -> None:
    from src.connections import AccessWatcher, ConnectionRegistry
    from src.store import AccessView, CutoffRecord

    acked: list[int] = []
    cutoff = CutoffRecord(cutoff_id=1, sandbox="beta", requested_at=datetime.now(UTC), epoch=1, sessions_suspended=0,
                          sessions_revoked=0, approvals_canceled=0, ack_at=None, streams_closed=None,
                          operator_ack_at=None, operator_streams_closed=None)  # fmt: skip

    class Source:
        async def unacked_cutoffs(self) -> list[CutoffRecord]:
            return [] if acked else [cutoff]

        async def access_view(self, hashes: Any, holdable: Any) -> AccessView:
            return AccessView(live=frozenset(), blocked=frozenset({"beta"}), suspended=frozenset(),
                              paused=frozenset())  # fmt: skip

        async def ack(self, cutoff_id: int, count: int, at: datetime) -> None:
            acked.append(cutoff_id)

    async def stuck(_sandboxes: set[str]) -> None:
        await asyncio.sleep(0.3)  # what flush_for does at most: bounded

    watcher = AccessWatcher(Source(), ConnectionRegistry(), before_ack=stuck)  # type: ignore[arg-type]
    started = time.perf_counter()
    await watcher.check()
    assert acked == [1] and time.perf_counter() - started < 1.0


# -- item 4: the ends of a process and of a run --------------------------------------------------------------------


async def test_work_left_when_the_proxy_stops_is_reported() -> None:
    rpc = Rpc(slow={"alpha"}, delay=10.0)
    recorder = operator_link.ProxyRecorder(rpc)  # type: ignore[arg-type]
    recorder.start()
    for _ in range(3):
        recorder.submit(_exchange("alpha", {"model": "m", "input": "x"}), lambda t: t)
    await asyncio.sleep(0.1)
    await recorder.close(timeout=0.2)
    assert [g.sandbox for g in rpc.gaps] == ["alpha"] and "3 exchange(s) not yet recorded" in rpc.gaps[0].reason


# -- item 5: a gap the operator cannot take now is reported later, summed -------------------------------------------


async def test_gaps_the_operator_refuses_now_are_reported_later_once() -> None:
    rpc = Rpc()
    rpc.refuse_gaps = True
    recorder = operator_link.ProxyRecorder(rpc)  # type: ignore[arg-type]
    for _ in range(5):
        await recorder.report_gap("alpha", None, None, datetime.now(UTC), "the queue was full")
    assert rpc.gaps == []
    rpc.refuse_gaps = False
    await recorder.report_deferred()
    assert len(rpc.gaps) == 1 and rpc.gaps[0].reason.startswith("5 exchange(s) could not be recorded")
    await recorder.report_deferred()
    assert len(rpc.gaps) == 1  # nothing left


async def test_recording_gaps_are_coalesced_per_sandbox_and_reason(tmp_path: Any) -> None:
    from shared_data.common import EventSource
    from shared_data.operator_api import SecurityEventKind

    from src.events import EVENTS_PER_KEY, SecurityEventPipeline
    from src.store import AsyncStore

    store = await AsyncStore.open(tmp_path / "state.db")
    events = SecurityEventPipeline(store, tmp_path / "events.jsonl")
    for n in range(EVENTS_PER_KEY + 5):
        await events.emit(sandbox="alpha", kind=SecurityEventKind.RECORDING_GAP, source=EventSource.PROXY,
                          summary=f"gap {n}", coalesce_key="the queue was full")  # fmt: skip
    await events.emit(sandbox="alpha", kind=SecurityEventKind.RECORDING_GAP, source=EventSource.PROXY,
                      summary="another reason", coalesce_key="too large")  # fmt: skip
    stored = await store.run(lambda s: s.security_events_after(0))
    assert len(stored) == EVENTS_PER_KEY + 1  # the rest of the first reason is counted, the other reason is kept
    assert events.suppressed == 5
    await store.close()


async def test_suppressed_summaries_come_on_a_timer_and_at_stop(tmp_path: Any) -> None:
    """Final review, note 3: a summary never waits for the next event: the timer writes closed windows' summaries,
    and stopping writes every window's."""
    from shared_data.common import EventSource
    from shared_data.operator_api import SecurityEventKind

    from src.events import EVENTS_PER_KEY, WINDOW_SECONDS, SecurityEventPipeline
    from src.store import AsyncStore

    now = [1000.0]
    store = await AsyncStore.open(tmp_path / "state.db")
    events = SecurityEventPipeline(store, tmp_path / "events.jsonl", clock=lambda: now[0])

    async def burst(reason: str) -> None:
        for n in range(EVENTS_PER_KEY + 3):
            await events.emit(sandbox="alpha", kind=SecurityEventKind.RECORDING_GAP, source=EventSource.PROXY,
                              summary=f"gap {n}", coalesce_key=reason)  # fmt: skip

    async def summaries() -> list[str]:
        stored = await store.run(lambda s: s.security_events_after(0))
        return [e.summary for _seq, e in stored if "were suppressed" in e.summary]

    await burst("the queue was full")
    timer = asyncio.create_task(events.summarise_forever(interval=0.01))
    try:
        await asyncio.sleep(0.05)
        assert await summaries() == []  # the window is still open
        now[0] += WINDOW_SECONDS
        for _ in range(100):
            if await summaries():
                break
            await asyncio.sleep(0.01)
        assert len(await summaries()) == 1 and "3 more recording_gap" in (await summaries())[0]
    finally:
        timer.cancel()
    await burst("too large")
    await events.flush_suppressed(everything=True)  # what the operator does when it stops
    assert len(await summaries()) == 2 and "(too large)" in (await summaries())[1]
    await store.close()


# -- item 6: what the recorder has no shape for is kept, opaque ----------------------------------------------------


def test_unknown_items_and_instructions_are_kept_as_opaque_messages() -> None:
    anthropic = {"model": "m", "system": [{"type": "text", "text": "You are Claude Code."}], "messages": [
        {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "data": "iVBOR"}},
                                     {"type": "document", "source": {"type": "text", "data": "doc"}}]},
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "hmm", "signature": "s"},
                                          {"type": "mcp_tool_use", "id": "m1", "name": "x", "input": {}}]}]}
    parsed = proxy_activity.parse_request("anthropic", json.dumps(anthropic).encode())
    assert parsed is not None
    texts = [(i.kind, i.role, i.text.split(" ", 1)[0]) for i in parsed.items]
    assert texts == [("text", "system", "You"), ("opaque", "user", "[image]"), ("opaque", "user", "[document]"),
                     ("opaque", "assistant", "[thinking]"), ("opaque", "assistant", "[mcp_tool_use]")]  # fmt: skip
    openai = {"model": "m", "instructions": "Be Codex.", "input": [
        {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "rules"}]},
        {"type": "shell_call", "call_id": "s1", "action": {"commands": ["ls"]}},
        {"type": "apply_patch_call", "call_id": "p1", "operation": {"diff": "x"}},
        {"type": "mcp_call", "id": "c1", "name": "y"}, {"type": "item_reference", "id": "r1"},
        {"type": "reasoning", "id": "rs1", "encrypted_content": "gAAAA"}, {"type": "web_search_call", "id": "w1"},
        {"type": "compaction", "encrypted_content": "gAAAB"}, {"type": "shell_call_output", "call_id": "s1"},
        {"type": "input_image", "image_url": "data:"}]}
    parsed = proxy_activity.parse_request("openai", json.dumps(openai).encode())
    assert parsed is not None
    # Replayed items are labelled by who produced them: the model's calls, reasoning, searches and compactions are
    # the assistant's (so they match the response that first recorded them); only user input and tool output are
    # the user's.
    assert [(i.kind, i.role, i.text.split(" ", 1)[0]) for i in parsed.items] == [
        ("text", "system", "Be"), ("text", "system", "rules"), ("opaque", "assistant", "[shell_call]"),
        ("opaque", "assistant", "[apply_patch_call]"), ("opaque", "assistant", "[mcp_call]"),
        ("opaque", "user", "[item_reference]"), ("opaque", "assistant", "[reasoning]"),
        ("opaque", "assistant", "[web_search_call]"), ("opaque", "assistant", "[compaction]"),
        ("opaque", "user", "[shell_call_output]"), ("opaque", "user", "[input_image]")]  # fmt: skip


def test_a_replayed_opaque_item_is_the_same_text_as_its_response() -> None:
    """The response's copy and the next request's replay serialise alike (keys sorted), so it is recorded once."""
    item = {"type": "reasoning", "id": "rs1", "summary": [], "encrypted_content": "gAAAA"}
    reordered = {"encrypted_content": "gAAAA", "summary": [], "id": "rs1", "type": "reasoning"}
    sse = ("event: response.output_item.done\ndata: "
           + json.dumps({"type": "response.output_item.done", "item": item}) + "\n\n").encode()  # fmt: skip
    response = proxy_activity.parse_response("openai", "text/event-stream", sse)
    request = proxy_activity.parse_request("openai", json.dumps({"model": "m", "input": [reordered]}).encode())
    assert response is not None and request is not None
    assert [(i.kind, i.role, i.text) for i in response.items] == [(i.kind, i.role, i.text) for i in request.items]


def test_each_system_block_is_its_own_item() -> None:
    """Claude Code's first system block changes per request: recorded alone, it never repeats the whole prompt."""
    body = {"model": "m", "messages": [], "system": [
        {"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1; cch=abc12;"},
        {"type": "text", "text": "You are Claude Code."}, {"type": "text", "text": "Long instructions ..."}]}
    parsed = proxy_activity.parse_request("anthropic", json.dumps(body).encode())
    assert parsed is not None
    assert [(i.role, i.text) for i in parsed.items] == [
        ("system", "x-anthropic-billing-header: cc_version=2.1; cch=abc12;"), ("system", "You are Claude Code."),
        ("system", "Long instructions ...")]  # fmt: skip


# -- item 8: a request is never cut; long identifiers never collide --------------------------------------------------


def test_the_body_limit_never_exceeds_one_recorder_blob() -> None:
    from shared_data.control_plane_rpc import BLOB_MAX_BYTES

    SandboxFacingSettings(max_body_bytes=BLOB_MAX_BYTES, max_held_bytes_per_sandbox=1)
    with pytest.raises(ValueError, match="one recorder blob"):
        SandboxFacingSettings(max_body_bytes=BLOB_MAX_BYTES + 1, max_held_bytes_per_sandbox=1)


def test_long_tool_use_ids_keep_a_hash_of_the_whole() -> None:
    from shared_data.control_plane_rpc import NAME_MAX

    def call(call_id: str) -> dict[str, Any]:
        return {"type": "function_call", "call_id": call_id, "name": "shell", "arguments": "{}"}

    body = {"model": "m", "input": [call("x" * 1000 + "a"), call("x" * 1000 + "b")]}
    built = build_exchange(_exchange("alpha", body), lambda t: t)
    assert built is not None
    ids = [item.tool_use_id for item in built[0][0].request.items]
    assert len(ids) == 2 and ids[0] != ids[1] and all(len(i) == NAME_MAX for i in ids)
