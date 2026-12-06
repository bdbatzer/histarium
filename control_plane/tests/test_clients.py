from __future__ import annotations

import asyncio
import secrets
from pathlib import Path

import pytest
from fakes import FakeLauncher, FakeRunner
from shared_data.common import Harness
from shared_data.launcher import LauncherAction, LauncherReason, SandboxState
from shared_data.sessions import StartSession

from src.clients.launcher import LauncherClient, LauncherUnavailable
from src.clients.runner import RunnerAuthError, RunnerClient, RunnerUnavailable, new_runner_http_session


async def test_launcher_actions(launcher: FakeLauncher) -> None:
    client = LauncherClient(launcher.socket_path)
    assert (await client.start("alpha")).state is SandboxState.RUNNING
    assert (await client.freeze("alpha")).state is SandboxState.FROZEN
    assert (await client.status("alpha")).state is SandboxState.FROZEN
    launcher.fail[LauncherAction.STOP] = LauncherReason.BUSY
    response = await client.stop("alpha")
    assert not response.ok and response.reason is LauncherReason.BUSY
    assert response.message == "another action on this sandbox is in progress"


async def test_launcher_garbage_and_timeouts(launcher: FakeLauncher, tmp_path: Path) -> None:
    launcher.garble.add(LauncherAction.STATUS)
    with pytest.raises(LauncherUnavailable):
        await LauncherClient(launcher.socket_path).status("alpha")
    launcher.delay[LauncherAction.FREEZE] = 1.0
    client = LauncherClient(launcher.socket_path, timeouts={a: 0.1 for a in LauncherAction})
    with pytest.raises(LauncherUnavailable):
        await client.freeze("alpha")
    with pytest.raises(LauncherUnavailable):
        await LauncherClient(tmp_path / "missing.sock").status("alpha")
    with pytest.raises(ValueError):
        await LauncherClient(launcher.socket_path).status("Not A Slug")


@pytest.fixture
def secret_file(tmp_path: Path) -> tuple[Path, str]:
    value = secrets.token_urlsafe(32)
    path = tmp_path / "alpha"
    path.write_text(value + "\n")
    return path, value


def _start(session_id: str = "session-0001") -> StartSession:
    return StartSession.model_validate_json(
        '{"type": "start_session", "session_id": "%s", "harness": "claude-code", '
        '"session_token": "gst_%s", "cols": 80, "rows": 24}' % (session_id, "A" * 43)
    )


async def test_runner_client_happy_path(secret_file: tuple[Path, str]) -> None:
    path, value = secret_file
    runner = await FakeRunner(value).start()
    http = new_runner_http_session()
    try:
        client = RunnerClient(sandbox="alpha", base_url=runner.url, secret_path=path, http=http)
        assert (await client.verify()).sessions == ()
        reply = await client.start_session(_start())
        assert reply.ok
        assert runner.sessions["session-0001"].command.harness is Harness.CLAUDE_CODE
        ws = await client.open_terminal("session-0001")
        first = await asyncio.wait_for(ws.__aiter__().__anext__(), 2)
        assert first.data == b"welcome\r\n"
        await ws.close()
        assert (await client.interrupt("session-0001")).ok
        assert (await client.stop_session("session-0001")).ok
    finally:
        await http.close()
        await runner.close()


@pytest.mark.parametrize("mode", ["missing", "wrong"])
async def test_runner_client_refuses_an_unproven_runner(secret_file: tuple[Path, str], mode: str) -> None:
    path, value = secret_file
    runner = await FakeRunner(value, proof=mode).start()
    http = new_runner_http_session()
    try:
        client = RunnerClient(sandbox="alpha", base_url=runner.url, secret_path=path, http=http)
        with pytest.raises(RunnerAuthError):
            await client.verify()
        with pytest.raises(RunnerAuthError) as info:
            await client.start_session(_start())
        assert not info.value.token_sent and runner.received_tokens == []
        runner.sessions["session-0001"] = __import__("fakes").FakeSession(_start())
        with pytest.raises(RunnerAuthError):
            await client.open_terminal("session-0001")
        await asyncio.sleep(0.05)
        assert runner.sessions["session-0001"].inputs == []
    finally:
        await http.close()
        await runner.close()


async def test_a_reply_changed_on_the_way_is_refused(secret_file: tuple[Path, str]) -> None:
    """A relay in the middle (the proxy, roadmap step 4c) changing a sealed reply: an auth error, nothing believed."""
    path, value = secret_file
    runner = await FakeRunner(value).start()
    runner.tamper_replies = True
    http = new_runner_http_session()
    try:
        client = RunnerClient(sandbox="alpha", base_url=runner.url, secret_path=path, http=http)
        with pytest.raises(RunnerAuthError, match="failed authentication"):
            await client.verify()
        with pytest.raises(RunnerAuthError):
            await client.start_session(_start())
    finally:
        await http.close()
        await runner.close()


async def test_an_injected_frame_closes_the_terminal(secret_file: tuple[Path, str]) -> None:
    path, value = secret_file
    runner = await FakeRunner(value).start()
    http = new_runner_http_session()
    reports: list[str] = []

    async def report(detail: str) -> None:
        reports.append(detail)

    try:
        client = RunnerClient(sandbox="alpha", base_url=runner.url, secret_path=path, http=http,
                              on_channel_failure=report)  # fmt: skip
        await client.start_session(_start())
        ws = await client.open_terminal("session-0001")
        received = []

        async def read() -> None:
            async for message in ws:
                received.append(message.data)

        reader = asyncio.create_task(read())
        await asyncio.sleep(0.1)
        [fake_ws] = runner.sessions["session-0001"].sockets
        await fake_ws.send_unsealed(b"B\x1b]52;c;cGF5bG9hZA==\x07")  # type: ignore[attr-defined]
        await asyncio.wait_for(reader, 2)
        assert received == [b"welcome\r\n"] and ws.closed  # the forged frame never reached the operator
        assert len(reports) == 1 and "terminal of session session-0001" in reports[0]  # and it is reported (N8)
    finally:
        await http.close()
        await runner.close()


async def test_a_relay_refusal_is_unavailable_not_an_auth_failure(secret_file: tuple[Path, str]) -> None:
    """Review N7: an unproven 502 (the relay refusing) must not count as a runner authentication failure, which
    would raise a critical event and revoke the session's tokens."""
    from aiohttp import web
    from aiohttp.test_utils import TestServer

    from src.clients.runner import RunnerUnavailable

    async def challenge(_request: web.Request) -> web.Response:
        return web.json_response({"nonce": "n" * 43, "expires_in": 30})

    async def refused(_request: web.Request) -> web.Response:
        return web.Response(status=502)

    app = web.Application()
    app.router.add_post("/auth/challenge", challenge)
    app.router.add_route("*", "/{tail:.*}", refused)
    server = TestServer(app)
    await server.start_server()
    path, _value = secret_file
    http = new_runner_http_session()
    try:
        client = RunnerClient(sandbox="alpha", base_url=str(server.make_url("")), secret_path=path, http=http)
        with pytest.raises(RunnerUnavailable, match="without a runner proof"):
            await client.list_sessions()
    finally:
        await http.close()
        await server.close()


async def test_a_reply_arriving_in_pieces_is_read_whole() -> None:
    """Review N7: one ``read(n)`` may return less than the body; the client reads to the end (up to its cap)."""
    from src.clients.runner import _read_body

    class Content:
        def __init__(self, pieces: list[bytes]) -> None:
            self.pieces = pieces

        async def read(self, n: int) -> bytes:
            return self.pieces.pop(0)[:n] if self.pieces else b""

    class Response:
        def __init__(self, pieces: list[bytes]) -> None:
            self.content = Content(pieces)

    assert await _read_body(Response([b"abc", b"def", b"g"]), 100) == b"abcdefg"  # type: ignore[arg-type]
    assert await _read_body(Response([b"abc", b"def"]), 4) == b"abcd"  # type: ignore[arg-type]


async def test_runner_client_wrong_secret_is_an_auth_error(secret_file: tuple[Path, str]) -> None:
    path, _value = secret_file
    runner = await FakeRunner(secrets.token_urlsafe(32)).start()
    http = new_runner_http_session()
    try:
        client = RunnerClient(sandbox="alpha", base_url=runner.url, secret_path=path, http=http)
        with pytest.raises(RunnerAuthError):
            await client.verify()
    finally:
        await http.close()
        await runner.close()


async def test_runner_client_secret_file_checks(tmp_path: Path) -> None:
    http = new_runner_http_session()
    try:
        short = tmp_path / "short"
        short.write_text("too-short")
        client = RunnerClient(sandbox="alpha", base_url="http://127.0.0.1:9", secret_path=short, http=http)
        with pytest.raises(RunnerAuthError):
            await client.verify()
        missing = RunnerClient(sandbox="alpha", base_url="http://127.0.0.1:9", secret_path=tmp_path / "x", http=http)
        with pytest.raises(RunnerAuthError):
            await missing.verify()
        target = tmp_path / "real"
        target.write_text("x" * 40)
        (tmp_path / "link").symlink_to(target)
        linked = RunnerClient(sandbox="alpha", base_url="http://127.0.0.1:9", secret_path=tmp_path / "link", http=http)
        with pytest.raises(RunnerAuthError):
            await linked.verify()
        unreachable = RunnerClient(sandbox="alpha", base_url="http://127.0.0.1:9", secret_path=target, http=http)
        with pytest.raises(RunnerUnavailable):
            await unreachable.verify()
    finally:
        await http.close()
