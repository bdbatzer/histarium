"""A full-size sealed frame passes aiohttp's limits (regression: a terminal reattach replays the scrollback in full
64 KiB frames, and aiohttp refuses a message whose size equals ``max_msg_size``, so every reattach closed with 1009)."""

from __future__ import annotations

import os

import aiohttp
from aiohttp import web
from shared_data.runner_auth import SEAL_OVERHEAD, aiohttp_limit
from shared_data.sessions import TERMINAL_MAX_BINARY_FRAME_BYTES


async def test_a_full_size_sealed_terminal_frame_crosses_both_limits() -> None:
    full = TERMINAL_MAX_BINARY_FRAME_BYTES + SEAL_OVERHEAD  # the largest sealed terminal frame
    received: list[int] = []

    async def handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(max_msg_size=aiohttp_limit(TERMINAL_MAX_BINARY_FRAME_BYTES))
        await ws.prepare(request)
        await ws.send_bytes(os.urandom(full))  # runner -> control plane
        message = await ws.receive()  # control plane -> runner
        received.append(len(message.data))
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_get("/", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    try:
        async with aiohttp.ClientSession() as http:
            limit = aiohttp_limit(TERMINAL_MAX_BINARY_FRAME_BYTES)
            ws = await http.ws_connect(f"http://127.0.0.1:{port}/", max_msg_size=limit)
            message = await ws.receive()
            assert message.type is aiohttp.WSMsgType.BINARY and len(message.data) == full
            await ws.send_bytes(os.urandom(full))
            assert (await ws.receive()).type is aiohttp.WSMsgType.CLOSE
            assert ws.close_code == 1000
    finally:
        await runner.cleanup()
    assert received == [full]
