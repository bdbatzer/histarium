"""The terminal WebSocket relay and the SSE live stream, over a real uvicorn server."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import AsyncIterator

import aiohttp
import pytest
from conftest import OPERATOR_ORIGIN, OperatorEnv, serve
from shared_data.common import new_opaque_id
from shared_data.operator_api import FreezeTrigger, SecurityEventKind
from shared_data.sessions import HookEventKind, HookEventReport

from src.clock import utc_now
from src.operator_app.auth import SESSION_COOKIE
from src.store import Store


@pytest.fixture
async def running(operator_env: OperatorEnv) -> AsyncIterator[tuple[OperatorEnv, int, str]]:
    """A signed-in operator, a started sandbox with one session, and the app on a real port."""
    await operator_env.enroll()
    await operator_env.start_alpha()
    opened = await operator_env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})
    async with serve(operator_env.app) as port:
        yield operator_env, port, opened.json()["session_id"]


def _headers(env: OperatorEnv, **extra: str) -> dict[str, str]:
    headers = {"Host": "localhost:8090", "Origin": OPERATOR_ORIGIN, "Cookie": f"{SESSION_COOKIE}={env.token}"}
    headers.update(extra)
    return {k: v for k, v in headers.items() if v}


async def _connect(
    port: int, session_id: str, headers: dict[str, str]
) -> tuple[aiohttp.ClientSession, aiohttp.ClientWebSocketResponse]:
    http = aiohttp.ClientSession()
    url = f"http://127.0.0.1:{port}/api/sandboxes/alpha/sessions/{session_id}/terminal"
    try:
        ws = await http.ws_connect(url, headers=headers, origin=headers.get("Origin"))
    except Exception:
        await http.close()
        raise
    return http, ws


async def test_terminal_relay(running: tuple[OperatorEnv, int, str]) -> None:
    env, port, session_id = running
    http, ws = await _connect(port, session_id, _headers(env))
    try:
        first = await asyncio.wait_for(ws.receive(), 2)
        assert first.type is aiohttp.WSMsgType.BINARY and first.data == b"welcome\r\n"
        await ws.send_bytes(b"ls\r")
        echo = await asyncio.wait_for(ws.receive(), 2)
        assert echo.data == b"echo:ls\r"
        await ws.send_str(json.dumps({"type": "resize", "cols": 90, "rows": 30}))
        for _ in range(50):
            if env.runner.sessions[session_id].resizes:
                break
            await asyncio.sleep(0.02)
        assert env.runner.sessions[session_id].resizes == [(90, 30)]
        await env.runner.exit_session(session_id, 7)
        exited = await asyncio.wait_for(ws.receive(), 2)
        assert exited.type is aiohttp.WSMsgType.TEXT and json.loads(exited.data)["exit_code"] == 7
        closing = await asyncio.wait_for(ws.receive(), 2)
        assert closing.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED) and ws.close_code == 1000
    finally:
        await ws.close()
        await http.close()


async def _until_closed(ws: aiohttp.ClientWebSocketResponse) -> aiohttp.WSMessage:
    while True:
        message = await asyncio.wait_for(ws.receive(), 5)
        if message.type not in (aiohttp.WSMsgType.BINARY, aiohttp.WSMsgType.TEXT):
            return message
        assert message.type is aiohttp.WSMsgType.BINARY, "only an exited frame is text, and it means the end"


async def test_a_freeze_disconnects_the_terminal_and_a_reattach_right_after_resume_stays(
    running: tuple[OperatorEnv, int, str],
) -> None:
    """A freeze closes the relay as disconnected (4409 access_revoked), never as an ended session (only the exited
    frame says that). A reattach immediately after the Resume, before any access watcher's next tick, stays open
    and relays (the VM report: some reattached terminals closed again)."""
    env, port, session_id = running
    http, ws = await _connect(port, session_id, _headers(env))
    try:
        await asyncio.wait_for(ws.receive(), 2)  # welcome
        assert (await env.client.post("/api/sandboxes/alpha/security-stop")).status_code == 200
        closing = await _until_closed(ws)
        assert (closing.data, closing.extra) == (4409, "access_revoked")  # disconnected, not ended
    finally:
        await ws.close()
        await http.close()
    assert (await env.confirmed("POST", "/api/sandboxes/alpha/resume")).status_code == 200
    http, ws = await _connect(port, session_id, _headers(env))  # at once, as the UI does on Resume
    try:
        first = await asyncio.wait_for(ws.receive(), 2)
        assert first.type is aiohttp.WSMsgType.BINARY
        await asyncio.sleep(0.5)  # ten of the operator watcher's ticks (watch_interval_seconds 0.05)
        await ws.send_bytes(b"ls\r")
        echo = await asyncio.wait_for(ws.receive(), 2)
        assert echo.type is aiohttp.WSMsgType.BINARY and echo.data == b"echo:ls\r"
        assert not ws.closed
    finally:
        await ws.close()
        await http.close()


async def test_a_runner_connection_closed_without_an_exit_is_a_disconnection(
    running: tuple[OperatorEnv, int, str], caplog: pytest.LogCaptureFixture
) -> None:
    """The runner's leg ending without an exited frame (a slow-consumer close, a dropped connection) leaves the
    harness alive: the browser gets 4503 runner_disconnected and may reattach; the close code is logged."""
    env, port, session_id = running
    http, ws = await _connect(port, session_id, _headers(env))
    try:
        await asyncio.wait_for(ws.receive(), 2)  # welcome
        await env.runner.sessions[session_id].sockets[-1].close(code=1013, message=b"slow consumer")
        closing = await _until_closed(ws)
        assert (closing.data, closing.extra) == (4503, "runner_disconnected")
        assert "closed without an exit (code 1013" in caplog.text
        session = await env.store.run(lambda s: s.get_session(session_id))
        assert session is not None and session.live  # not ended
    finally:
        await ws.close()
        await http.close()
    http, ws = await _connect(port, session_id, _headers(env))  # the reattach works
    try:
        assert (await asyncio.wait_for(ws.receive(), 2)).type is aiohttp.WSMsgType.BINARY
    finally:
        await ws.close()
        await http.close()


@pytest.mark.parametrize(
    ("frame", "code"),
    [
        ('{"type": "exited", "exit_code": 0, "signal": null}', 1008),  # the browser may only resize
        ("not json", 1008),
        (b"x" * (64 * 1024 + 1), 1009),
    ],
)
async def test_terminal_closes_on_invalid_browser_frames(
    running: tuple[OperatorEnv, int, str], frame: str | bytes, code: int
) -> None:
    env, port, session_id = running
    http, ws = await _connect(port, session_id, _headers(env))
    try:
        await asyncio.wait_for(ws.receive(), 2)  # welcome
        if isinstance(frame, bytes):
            await ws.send_bytes(frame)
        else:
            await ws.send_str(frame)
        message = await asyncio.wait_for(ws.receive(), 2)
        while message.type is aiohttp.WSMsgType.BINARY:
            message = await asyncio.wait_for(ws.receive(), 2)
        assert message.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED)
        assert ws.close_code == code
    finally:
        await ws.close()
        await http.close()


@pytest.mark.parametrize(
    "override",
    [{"Cookie": ""}, {"Origin": "http://evil.test"}, {"Origin": ""}, {"Host": "attacker.example:8090"},
     {"Cookie": f"{SESSION_COOKIE}=gos_forged"}],
)  # fmt: skip
async def test_terminal_handshake_needs_cookie_and_origin(
    running: tuple[OperatorEnv, int, str], override: dict[str, str]
) -> None:
    env, port, session_id = running
    with pytest.raises(aiohttp.WSServerHandshakeError) as info:
        await _connect(port, session_id, _headers(env, **override))
    assert info.value.status in (403, 421)
    assert env.runner.sessions[session_id].sockets == []  # the runner leg was never opened


async def test_terminal_reports_supervisor_errors_as_close_codes(running: tuple[OperatorEnv, int, str]) -> None:
    env, port, _session_id = running
    http, ws = await _connect(port, new_opaque_id(), _headers(env))
    try:
        message = await asyncio.wait_for(ws.receive(), 2)
        assert message.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED)
        assert ws.close_code == 4404
    finally:
        await ws.close()
        await http.close()


# -- SSE ------------------------------------------------------------------------


async def _read_frames(response: aiohttp.ClientResponse, count: int, kinds: set[str]) -> list[dict[str, str]]:
    frames: list[dict[str, str]] = []
    current: dict[str, str] = {}
    while len(frames) < count:
        raw = await asyncio.wait_for(response.content.readline(), 5)
        line = raw.decode().rstrip("\n")
        if not line:
            if current.get("event") in kinds:
                frames.append(current)
            current = {}
            continue
        if line.startswith(":"):
            continue
        field, _, value = line.partition(": ")
        current[field] = value
    return frames


async def test_live_stream_resumes_with_last_event_id(running: tuple[OperatorEnv, int, str]) -> None:
    env, port, session_id = running
    url = f"http://127.0.0.1:{port}/api/live"
    emit = env.supervisor.events.emit
    async with aiohttp.ClientSession() as http:
        async with http.get(url, headers=_headers(env)) as response:
            assert response.status == 200 and response.headers["content-type"].startswith("text/event-stream")
            assert response.headers["cache-control"] == "no-store"
            initial = await _read_frames(response, 2, {"approvals", "sandbox"})
            assert {f["event"] for f in initial} == {"approvals", "sandbox"}
            await emit(sandbox="alpha", kind=SecurityEventKind.CREDENTIAL_REJECTED, summary="first")
            [first] = await _read_frames(response, 1, {"security_event"})
            assert json.loads(first["data"])["event"]["summary"] == "first"
            cursor = first["id"]
        # While disconnected: two security events and a hook event.
        await emit(sandbox="alpha", kind=SecurityEventKind.CREDENTIAL_REJECTED, summary="second")
        await emit(sandbox="alpha", kind=SecurityEventKind.CREDENTIAL_REJECTED, summary="third")
        env.runner.push_event(HookEventReport(type="hook_event", session_id=session_id, seq=0,
                                              kind=HookEventKind.WAITING_FOR_INPUT, reported_at=utc_now()))  # fmt: skip
        for _ in range(100):
            if (await env.store.run(lambda s: s.latest_seqs()))[1] >= 1:
                break
            await asyncio.sleep(0.02)
        async with http.get(url, headers=_headers(env, **{"Last-Event-ID": cursor})) as response:
            replayed = await _read_frames(response, 3, {"security_event", "hook_event"})
        summaries = [json.loads(f["data"])["event"]["summary"] for f in replayed if f["event"] == "security_event"]
        assert summaries == ["second", "third"]
        [hook] = [json.loads(f["data"]) for f in replayed if f["event"] == "hook_event"]
        assert hook["event"]["source"] == "sandbox_reported"
        assert hook["session"]["harness_status"] == "waiting_for_input"
        assert int(replayed[-1]["id"].split("-")[0]) > int(cursor.split("-")[0])
        bad = await http.get(url, headers=_headers(env, **{"Last-Event-ID": "nope"}))
        assert bad.status == 400
        bad.release()


async def test_live_updates_carry_the_redacted_last_prompt(running: tuple[OperatorEnv, int, str]) -> None:
    env, port, session_id = running
    url = f"http://127.0.0.1:{port}/api/live"
    async with aiohttp.ClientSession() as http:
        async with http.get(url, headers=_headers(env)) as response:
            await _read_frames(response, 2, {"approvals", "sandbox"})
            prompt = "deploy\nwith gst_" + "a" * 43 + " " + "z" * 900
            env.runner.push_event(HookEventReport(type="hook_event", session_id=session_id, seq=0,
                                                  kind=HookEventKind.PROMPT_SUBMITTED, reported_at=utc_now(),
                                                  payload={"prompt": prompt}))  # fmt: skip
            frames = await _read_frames(response, 2, {"hook_event", "sandbox"})
    by_kind = {f["event"]: json.loads(f["data"]) for f in frames}
    hook = by_kind["hook_event"]
    assert "prompt" not in hook["event"]["report"]["payload"]
    last_prompt = hook["session"]["last_prompt"]
    assert last_prompt.startswith("deploy with [REDACTED] zzz") and len(last_prompt) == 200
    [session] = [s for s in by_kind["sandbox"]["sandbox"]["sessions"] if s["session_id"] == session_id]
    assert session["last_prompt"] == last_prompt


async def test_live_stream_refuses_without_session(running: tuple[OperatorEnv, int, str]) -> None:
    env, port, _ = running
    async with aiohttp.ClientSession() as http:
        async with http.get(f"http://127.0.0.1:{port}/api/live", headers=_headers(env, Cookie="")) as response:
            assert response.status == 401


async def test_a_pending_access_snapshot_publish_is_a_system_alarm_until_it_succeeds(
    running: tuple[OperatorEnv, int, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    env, port, _session_id = running
    real = Store.publish
    failing = {"on": False}

    def publish(self: Store) -> None:
        if failing["on"]:
            raise sqlite3.OperationalError("disk I/O error")
        real(self)

    monkeypatch.setattr(Store, "publish", publish)
    url = f"http://127.0.0.1:{port}/api/live"
    async with aiohttp.ClientSession() as http:
        async with http.get(url, headers=_headers(env)) as response:
            [quiet] = await _read_frames(response, 1, {"system_alarms"})
            assert json.loads(quiet["data"])["alarms"] == []
            failing["on"] = True  # a revocation is committed, but the proxy's snapshot cannot be replaced
            await env.store.run(lambda s: s.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="test",
                                                             at=utc_now()))
            [alarm] = await _read_frames(response, 1, {"system_alarms"})
            [raised] = json.loads(alarm["data"])["alarms"]
            assert raised["kind"] == "access_snapshot_unpublished" and "revoked" in raised["message"]
            failing["on"] = False  # the next store call publishes it
            [cleared] = await _read_frames(response, 1, {"system_alarms"})
            assert json.loads(cleared["data"])["alarms"] == []
