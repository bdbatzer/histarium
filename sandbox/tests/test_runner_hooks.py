"""Hook relay end to end: harness hook -> histarium-hook -> session socket -> runner -> /events."""

from __future__ import annotations

import asyncio
import json
import socket
from typing import Any

import aiohttp
import pytest
from conftest import Runner
from shared_data.sessions import HOOK_PROMPT_MAX_CHARS, HookEventKind, parse_runner_message

from runner import hook_helper
from runner.events import EventHub
from runner.hooks import parse_hook_message

SESSION = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"


async def _next_event(ws: aiohttp.ClientWebSocketResponse, timeout: float = 5.0) -> dict[str, Any]:
    message = await ws.receive(timeout=timeout)
    assert message.type is aiohttp.WSMsgType.TEXT, message
    parse_runner_message(message.data)  # what the control plane will do
    event: dict[str, Any] = json.loads(message.data)
    return event


async def test_hook_events_reach_the_events_stream_with_runner_sequence_numbers(runner: Runner) -> None:
    events = await runner.ws("/events")
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")

    await term.send("hook SessionStart")
    await term.expect(r"HOOKED:0:0")  # exit 0 and nothing on stdout: a hook can never steer the harness
    first = await _next_event(events)
    assert first["session_id"] == SESSION and first["seq"] == 0 and first["kind"] == "session_started"
    assert first["payload"] == {"hook_event_name": "SessionStart"}

    await term.send("hook Notification:permission_prompt")
    await term.expect(r"HOOKED:0:0\s")
    second = await _next_event(events)
    assert (second["seq"], second["kind"]) == (1, "waiting_for_permission")
    assert second["payload"]["notification_type"] == "permission_prompt"
    assert second["payload"]["message"] == "Claude needs your attention"

    await term.send("hook Stop")
    await asyncio.sleep(0.2)
    assert (await _next_event(events))["kind"] == "turn_finished"


async def test_late_subscriber_gets_the_backlog(runner: Runner) -> None:
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("hook Stop")
    await term.expect("HOOKED:0:0")
    events = await runner.ws("/events")
    assert (await _next_event(events))["kind"] == "turn_finished"


async def test_events_from_two_sessions_are_bound_to_their_sockets(runner: Runner) -> None:
    events = await runner.ws("/events")
    await runner.start(SESSION)
    await runner.start(OTHER)
    for session_id in (OTHER, SESSION):
        term = await runner.terminal(session_id)
        await term.expect("READY")
        await term.send("hook Stop")
        event = await _next_event(events)
        assert (event["session_id"], event["seq"]) == (session_id, 0)


def _send_raw(path: str, payload: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(path)
        try:
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
            return sock.recv(16)
        except ConnectionResetError:  # Linux: the runner closed without reading
            return b""


async def test_connections_from_outside_the_session_are_rejected(runner: Runner) -> None:
    events = await runner.ws("/events")
    await runner.start(SESSION)
    path = str(runner.manager.get(SESSION).paths.hook_socket)  # type: ignore[union-attr]
    reply = await asyncio.to_thread(_send_raw, path, b'{"kind": "turn_finished"}\n')
    assert reply == b""
    with pytest.raises(asyncio.TimeoutError):
        await events.receive(timeout=0.3)


@pytest.mark.parametrize(
    "raw",
    [b"not json", b'{"kind": "pwned"}', b"[1, 2]", b'{"no_kind": true}'],
)
def test_invalid_hook_messages_are_dropped(raw: bytes) -> None:
    assert parse_hook_message(raw, session_id=SESSION, seq=0) is None


def test_hook_message_fields_are_reduced_and_bounded() -> None:
    raw = json.dumps(
        {
            "kind": "waiting_for_input",
            "message": "m" * 5000,
            "agent_id": "bad id with spaces",
            "session_id": OTHER,  # cannot rebind the event
            "seq": 99,
            "source": "control_plane",
            "tool_input": {"command": "rm -rf /"},
        }
    ).encode()
    report = parse_hook_message(raw, session_id=SESSION, seq=7)
    assert report is not None
    assert (report.session_id, report.seq, report.kind) == (SESSION, 7, HookEventKind.WAITING_FOR_INPUT)
    assert report.harness_agent_id is None
    assert report.payload == {"message": "m" * 1024}


def test_helper_builds_a_small_message_and_never_fails() -> None:
    message = json.loads(hook_helper.build_message("turn_finished", {"hook_event_name": "Stop", "prompt": "secret"}))
    assert message == {"kind": "turn_finished", "hook_event_name": "Stop"}
    assert hook_helper.main(["--socket", "/nonexistent/hook.sock", "turn_finished"]) == 0
    assert hook_helper.main(["garbage"]) == 0


HOSTILE_PROMPT = "fix\nthe\tbug \x1b[31mnow\x1b[0m \x1b]0;title\x07‮please\x00 " + "x" * 2000


def _is_clean(text: str) -> bool:
    return not any(ord(ch) < 32 or ch in "\x7f‮" for ch in text)


def test_helper_forwards_a_cleaned_bounded_prompt_only_for_prompt_submitted() -> None:
    message = json.loads(hook_helper.build_message("prompt_submitted", {"prompt": HOSTILE_PROMPT}))
    assert message["kind"] == "prompt_submitted"
    assert message["prompt"].startswith("fix the bug now please x")
    assert len(message["prompt"]) == hook_helper.MAX_PROMPT_CHARS == HOOK_PROMPT_MAX_CHARS
    assert _is_clean(message["prompt"])
    assert "prompt" not in json.loads(hook_helper.build_message("prompt_submitted", {"prompt": "\x00\x1b[0m"}))
    assert "prompt" not in json.loads(hook_helper.build_message("prompt_submitted", {"prompt": ["not", "text"]}))


def test_runner_cleans_and_bounds_the_prompt_again() -> None:
    raw = json.dumps({"kind": "prompt_submitted", "prompt": HOSTILE_PROMPT}).encode()
    report = parse_hook_message(raw, session_id=SESSION, seq=0)
    assert report is not None
    prompt = report.payload["prompt"]
    assert isinstance(prompt, str)
    assert prompt.startswith("fix the bug now please x") and len(prompt) == HOOK_PROMPT_MAX_CHARS
    assert _is_clean(prompt)
    other = parse_hook_message(b'{"kind": "turn_finished", "prompt": "hello"}', session_id=SESSION, seq=1)
    assert other is not None and "prompt" not in other.payload


def test_event_hub_closes_slow_subscribers_and_bounds_the_backlog() -> None:
    hub = EventHub(backlog=3, subscriber_buffer=2)
    report = parse_hook_message(b'{"kind": "turn_finished"}', session_id=SESSION, seq=0)
    assert report is not None
    slow = hub.subscribe()
    for _ in range(3):
        hub.publish(report)
    assert slow.overflowed and slow.size == 0
    late = hub.subscribe()
    assert late.size == 3 and not late.overflowed
