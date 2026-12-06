"""Session lifecycle through the real API, a real PTY and the fake harness (Landlock recorded, not applied)."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
from dataclasses import replace

import aiohttp
import pytest
from conftest import Runner, fake_cage_command, start_command
from shared_data.common import Harness

SESSION = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"


async def _gone(pid: int, timeout: float = 5.0) -> bool:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        await asyncio.sleep(0.05)
    return False


async def test_start_input_output_and_exit_code(runner: Runner) -> None:
    reply = await runner.start(SESSION)
    assert reply == {"type": "reply", "command": "start_session", "session_id": SESSION, "ok": True, "error": None}
    term = await runner.terminal(SESSION)
    await term.expect(r"READY pid=\d+")
    await term.send("echo hello there")
    await term.expect(r"ECHO:hello there")
    await term.send("exit 3")
    close = await term.until_closed()
    assert close.type is aiohttp.WSMsgType.CLOSE and close.data == 1000
    assert term.control == [{"type": "exited", "exit_code": 3, "signal": None}]
    assert not (runner.layout.sessions_root / SESSION).exists()
    listing = await runner.listing()
    assert listing["sessions"][0]["state"] == "exited" and listing["sessions"][0]["exit_code"] == 3


async def test_scrollback_replay_on_late_attach(runner: Runner) -> None:
    await runner.start(SESSION)
    first = await runner.terminal(SESSION)
    await first.expect("READY")
    await first.send("echo before-second-client")
    await first.expect("ECHO:before-second-client")
    second = await runner.terminal(SESSION)
    await second.expect("READY")
    await second.expect("ECHO:before-second-client")


async def test_attach_after_exit_gets_replay_and_exited_frame(runner: Runner) -> None:
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("exit 0")
    await term.until_closed()
    late = await runner.terminal(SESSION)
    close = await late.until_closed()
    assert b"READY" in late.output
    assert late.control == [{"type": "exited", "exit_code": 0, "signal": None}]
    assert close.data == 1000


async def test_resize_reaches_the_pty(runner: Runner) -> None:
    await runner.start(SESSION, cols=90, rows=25)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("size")
    await term.expect("SIZE:90x25")
    await term.ws.send_str(json.dumps({"type": "resize", "cols": 132, "rows": 43}))
    await asyncio.sleep(0.1)
    await term.send("size")
    await term.expect("SIZE:132x43")


async def test_resize_to_the_same_size_still_signals_the_harness(runner: Runner) -> None:
    """Claude Code reads its size at start and may miss the browser's first resize; the size sent again once it has
    drawn must still make it redraw (the kernel signals only a change, so the runner sends SIGWINCH itself)."""
    await runner.start(SESSION, cols=120, rows=40)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("winch")
    await term.expect("WINCH-ON")
    await term.ws.send_str(json.dumps({"type": "resize", "cols": 100, "rows": 30}))
    await term.expect("GOT:SIGWINCH 100x30")
    await term.ws.send_str(json.dumps({"type": "resize", "cols": 100, "rows": 30}))
    await term.expect("(?s)GOT:SIGWINCH 100x30.*GOT:SIGWINCH 100x30")


async def test_interrupt_types_the_harness_interrupt_key(runner: Runner) -> None:
    """Claude Code's interrupt is Esc typed into the PTY, never a signal (it exits on SIGINT)."""
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("raw")
    await term.expect("RAW")
    status, reply = await runner.command({"type": "interrupt", "session_id": SESSION})
    assert status == 200 and reply["ok"]
    await term.expect("BYTE:1b")
    await term.ws.send_bytes(b"q")
    await term.expect("COOKED")
    await term.send("echo still-alive")
    await term.expect("ECHO:still-alive")
    assert b"GOT:SIGINT" not in term.output


async def test_interrupt_falls_back_to_sigint_without_a_key(runner: Runner) -> None:
    runner.manager.adapters[Harness.CLAUDE_CODE].interrupt_key = None  # type: ignore[misc]
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("raw")
    await term.expect("RAW")
    status, reply = await runner.command({"type": "interrupt", "session_id": SESSION})
    assert status == 200 and reply["ok"]
    await term.expect("GOT:SIGINT")
    await term.ws.send_bytes(b"q")
    await term.expect("COOKED")
    assert b"BYTE:" not in term.output


async def test_stop_kills_harness_and_grandchildren(runner: Runner) -> None:
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("spawn")
    grandchild = int((await term.expect(r"SPAWNED:(\d+)")).group(1))
    status, reply = await runner.command({"type": "stop_session", "session_id": SESSION})
    assert status == 200 and reply["ok"]
    await term.until_closed()
    assert term.control[-1]["type"] == "exited"
    assert await _gone(grandchild)


async def test_stop_escalates_to_sigkill(runner: Runner) -> None:
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("ignore-term")
    await term.expect("IGNORING")
    await runner.command({"type": "stop_session", "session_id": SESSION})
    await term.until_closed(timeout=10)
    assert term.control == [{"type": "exited", "exit_code": None, "signal": signal.SIGKILL}]
    status, reply = await runner.command({"type": "stop_session", "session_id": SESSION})
    assert status == 409 and reply["error"] == "already_exited"


async def test_leftover_group_members_are_killed_when_the_harness_exits(runner: Runner) -> None:
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("spawn")
    grandchild = int((await term.expect(r"SPAWNED:(\d+)")).group(1))
    await term.send("exit 0")
    await term.until_closed()
    assert await _gone(grandchild)


@pytest.mark.skipif(sys.platform != "linux", reason="session sweep reads /proc")
async def test_stop_kills_descendants_in_another_process_group(runner: Runner) -> None:
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("spawn pgrp")
    grandchild = int((await term.expect(r"SPAWNED:(\d+)")).group(1))
    await runner.command({"type": "stop_session", "session_id": SESSION})
    await term.until_closed()
    assert await _gone(grandchild)


async def test_command_errors(runner: Runner) -> None:
    await runner.start(SESSION)
    status, reply = await runner.command(start_command(SESSION))
    assert (status, reply["error"]) == (409, "session_exists")
    status, reply = await runner.command({"type": "interrupt", "session_id": OTHER})
    assert (status, reply["error"]) == (404, "unknown_session")
    adapter = runner.manager.adapters[Harness.ANTIGRAVITY]
    adapter.install = replace(adapter.install, executable=runner.layout.root / "not-installed")
    status, reply = await runner.command(start_command(OTHER, harness="antigravity"))  # not in this image
    assert (status, reply["error"]) == (422, "harness_unavailable")
    status, reply = await runner.command(start_command(OTHER, env={"PATH": "/evil"}))
    assert (status, reply) == (
        400,
        {"type": "reply", "command": None, "session_id": None, "ok": False, "error": "invalid_command"},
    )
    response = await runner.post("/commands", b"x" * 9000)
    assert response.status == 413  # over client_max_size, refused while reading the body for the MAC


async def test_launch_fails_closed_without_landlock(runner_factory) -> None:  # type: ignore[no-untyped-def]
    built: Runner = await runner_factory()
    built = await runner_factory(cage_command=fake_cage_command(built.layout, abi=0))
    status, reply = await built.command(start_command(SESSION))
    assert (status, reply["error"]) == (503, "launch_failed")
    assert not (built.layout.sessions_root / SESSION).exists()
    listing = await built.listing()
    assert listing == {"type": "session_list", "sessions": []}


async def test_launch_fails_closed_below_landlock_abi_6(runner_factory) -> None:  # type: ignore[no-untyped-def]
    built: Runner = await runner_factory()
    built = await runner_factory(cage_command=fake_cage_command(built.layout, abi=5))
    status, reply = await built.command(start_command(SESSION))
    assert (status, reply["error"]) == (503, "launch_failed")
    assert built.layout.records() == []  # Landlock was never applied with a partial feature set


async def test_missing_harness_is_unavailable(runner: Runner) -> None:
    (runner.layout.install / "bin" / "claude").unlink()
    status, reply = await runner.command(start_command(SESSION))
    assert (status, reply["error"]) == (422, "harness_unavailable")


async def test_session_cap(runner_factory) -> None:  # type: ignore[no-untyped-def]
    built: Runner = await runner_factory(max_running_sessions=1)
    await built.start(SESSION)
    status, reply = await built.command(start_command(OTHER))
    assert (status, reply["error"]) == (503, "launch_failed")


async def test_list_sessions(runner: Runner) -> None:
    await runner.start(SESSION)
    listing = await runner.listing()
    assert [(s["session_id"], s["harness"], s["state"]) for s in listing["sessions"]] == [
        (SESSION, "claude-code", "running")
    ]


@pytest.mark.parametrize(
    "frame, code",
    [
        ('{"type": "exited", "exit_code": 0, "signal": null}', 1008),
        ('{"type": "resize", "cols": 5, "rows": 5}', 1008),
        ("not json", 1008),
        ('{"type": "resize", "cols": 80, "rows": 24, "pad": "' + "x" * 1100 + '"}', 1009),
    ],
)
async def test_invalid_control_frames_close_the_socket(runner: Runner, frame: str, code: int) -> None:
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.ws.send_str(frame)
    close = await term.until_closed()
    assert close.data == code


async def test_empty_and_oversized_binary_frames_close_the_socket(runner: Runner) -> None:
    await runner.start(SESSION)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.ws.send_bytes(b"")
    assert (await term.until_closed()).data == 1008
    term = await runner.terminal(SESSION)
    await term.ws.send_bytes(b"x" * (64 * 1024 + 1))
    assert (await term.until_closed()).data == 1009


async def test_unknown_session_terminal_is_404(runner: Runner) -> None:
    with pytest.raises(aiohttp.WSServerHandshakeError) as excinfo:
        await runner.ws(f"/sessions/{OTHER}/terminal")
    assert excinfo.value.status == 404
