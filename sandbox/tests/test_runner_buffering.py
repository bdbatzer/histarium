"""Slow consumers are disconnected with a clear close frame; memory stays bounded."""

from __future__ import annotations

import asyncio

import aiohttp
from conftest import Runner

from runner.sessions import SessionState
from runner.streams import Outbox, Signal

SESSION = "0123456789abcdef0123456789abcdef"


async def test_outbox_overflow_discards_and_signals() -> None:
    outbox = Outbox(10)
    outbox.push(b"12345")
    outbox.push(b"6789")
    assert await outbox.next() == b"12345"
    outbox.push(b"abcdefgh")  # 4 + 8 > 10
    assert outbox.overflowed and outbox.size == 0
    outbox.push(b"more")  # ignored after overflow
    assert await outbox.next() is Signal.OVERFLOW


async def test_outbox_finish_drains_then_ends() -> None:
    outbox = Outbox(2, count_items=True)
    outbox.push("a")
    outbox.finish()
    outbox.push("ignored")
    assert await outbox.next() == "a"
    assert await outbox.next() is Signal.END


async def test_outbox_wakes_a_waiting_consumer() -> None:
    outbox = Outbox(100)
    waiter = asyncio.create_task(outbox.next())
    await asyncio.sleep(0)
    outbox.push(b"x")
    assert await asyncio.wait_for(waiter, 1) == b"x"


async def test_slow_terminal_client_is_closed_with_1013_and_the_harness_keeps_running(runner_factory) -> None:  # type: ignore[no-untyped-def]
    built: Runner = await runner_factory(terminal_client_buffer_bytes=64 * 1024, scrollback_bytes=32 * 1024)
    await built.start(SESSION)
    fast = await built.ws(f"/sessions/{SESSION}/terminal")
    slow = await built.ws(f"/sessions/{SESSION}/terminal")
    await fast.send_bytes(b"spew\n")

    session = built.manager.get(SESSION)
    assert session is not None
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 30
    closed = None
    while loop.time() < deadline:
        # The fast client keeps reading; the slow one never does until the end.
        message = await fast.receive(timeout=5)
        assert message.type is aiohttp.WSMsgType.BINARY
        assert len(session.scrollback) <= 32 * 1024
        assert all(client.size <= 64 * 1024 + 32 * 1024 for client in session.clients)
        if any(client.overflowed for client in session.clients):
            closed = True
            break
    assert closed, "the slow client was never disconnected"

    while True:
        message = await slow.receive(timeout=10)
        if message.type is not aiohttp.WSMsgType.BINARY:
            break
    assert message.type is aiohttp.WSMsgType.CLOSE
    assert message.data == 1013
    assert message.extra == "slow consumer: output buffer overflow"
    assert session.state is SessionState.RUNNING
    assert (await fast.receive(timeout=5)).type is aiohttp.WSMsgType.BINARY  # the fast client is unaffected
    await built.command({"type": "stop_session", "session_id": SESSION})


async def test_slow_events_subscriber_is_closed_with_1013(runner_factory) -> None:  # type: ignore[no-untyped-def]
    built: Runner = await runner_factory(event_backlog=4, event_subscriber_buffer=4)
    events = await built.ws("/events")
    await built.start(SESSION)
    session = built.manager.get(SESSION)
    assert session is not None
    hub = built.manager.hub
    outbox = next(iter(hub._subscribers))  # the subscriber behind `events`
    for _ in range(50):  # published faster than the pump can run: no awaits in between
        session.emit_hook(b'{"kind": "turn_finished"}')
    assert outbox.overflowed
    while True:
        message = await events.receive(timeout=5)
        if message.type is not aiohttp.WSMsgType.TEXT:
            break
    assert message.data == 1013
