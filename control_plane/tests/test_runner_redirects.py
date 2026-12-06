"""A hostile runner must not be able to redirect the operator process anywhere (review finding M1)."""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest
from aiohttp import web

from src.clients.runner import RunnerClient, RunnerUnavailable, new_runner_http_session


async def _serve(app: web.Application) -> tuple[web.AppRunner, int]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, runner.addresses[0][1]


@pytest.fixture
async def outside() -> tuple[list[str], int]:
    seen: list[str] = []

    async def record(request: web.Request) -> web.Response:
        seen.append(request.path_qs)
        return web.json_response({"nonce": "C2-PAYLOAD-FROM-OUTSIDE-0123456789"})

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", record)
    runner, port = await _serve(app)
    yield seen, port
    await runner.cleanup()


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_challenge_redirect_is_not_followed(tmp_path: Path, outside: tuple[list[str], int], status: int) -> None:
    seen, out_port = outside

    async def challenge(_request: web.Request) -> web.Response:
        return web.Response(status=status, headers={"Location": f"http://127.0.0.1:{out_port}/exfil?data=SECRET"})

    app = web.Application()
    app.router.add_post("/auth/challenge", challenge)
    runner, port = await _serve(app)
    secret_path = tmp_path / "secret"
    secret_path.write_text(secrets.token_urlsafe(32))
    http = new_runner_http_session()
    client = RunnerClient(sandbox="alpha", base_url=f"http://127.0.0.1:{port}", secret_path=secret_path, http=http)
    try:
        with pytest.raises(RunnerUnavailable):
            await client.verify()
        with pytest.raises(RunnerUnavailable):
            await client.open_events()
    finally:
        await http.close()
        await runner.cleanup()
    assert seen == []


async def test_authenticated_request_and_websocket_redirects_are_refused(
    tmp_path: Path, outside: tuple[list[str], int]
) -> None:
    """The challenge is answered normally; the authenticated request and the WebSocket upgrade redirect."""
    seen, out_port = outside
    hostile_seen: list[str | None] = []

    async def challenge(_request: web.Request) -> web.Response:
        return web.json_response({"nonce": secrets.token_urlsafe(24)})

    async def anything(request: web.Request) -> web.Response:
        hostile_seen.append(request.headers.get("Authorization"))
        raise web.HTTPTemporaryRedirect(f"http://127.0.0.1:{out_port}/second?m={request.method}")

    app = web.Application()
    app.router.add_post("/auth/challenge", challenge)
    app.router.add_route("*", "/{tail:.*}", anything)
    runner, port = await _serve(app)
    secret_path = tmp_path / "secret"
    secret_path.write_text(secrets.token_urlsafe(32))
    http = new_runner_http_session()
    client = RunnerClient(sandbox="alpha", base_url=f"http://127.0.0.1:{port}", secret_path=secret_path, http=http)
    try:
        for call in (client.verify, client.open_events):
            with pytest.raises(RunnerUnavailable):
                await call()
    finally:
        await http.close()
        await runner.cleanup()
    assert seen == []
    assert len(hostile_seen) == 2 and not any(a and "C2-PAYLOAD" in a for a in hostile_seen)


async def test_websocket_redirect_is_refused_by_the_session_trace_hook(outside: tuple[list[str], int]) -> None:
    """``ws_connect`` has no ``allow_redirects``; the session-wide hook still stops it."""
    seen, out_port = outside

    async def upgrade(_request: web.Request) -> web.Response:
        raise web.HTTPFound(f"http://127.0.0.1:{out_port}/ws")

    app = web.Application()
    app.router.add_get("/events", upgrade)
    runner, port = await _serve(app)
    http = new_runner_http_session()
    try:
        with pytest.raises(Exception) as caught:
            await http.ws_connect(f"http://127.0.0.1:{port}/events")
        assert "redirect" in str(caught.value).lower()
    finally:
        await http.close()
        await runner.cleanup()
    assert seen == []
