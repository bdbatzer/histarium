"""Drive the session runner in a real histarium-sandbox-base container (used by probe-image.sh).

Runs in a second container from the same image, on the probe's internal network
under the alias ``control-plane``, so it is both the runner's client (like the
future session supervisor) and a fake model proxy on :8080 (where the sandbox's
``ANTHROPIC_BASE_URL`` points). The fake proxy answers every request with 401;
it only records that Claude Code called it, on which path, with which token.

Requests, replies and WebSocket frames go over the sealed runner channel, as the control plane's (``sealed_runner``).
Prints one PASS/FAIL line per check and exits non-zero if any check failed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import secrets
import sys

import aiohttp
from aiohttp import web
from sealed_runner import SealedRunner  # beside this script (probe-image.sh mounts it)

SESSION = "probe" + secrets.token_hex(12)
TOKEN = "probe-" + secrets.token_urlsafe(36)
CURSOR_FORWARD = re.compile(rb"\x1b\[\d*C")
ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[()][0-9A-Za-z]|\x1b[=>]")

results: list[tuple[bool, str]] = []
proxy_requests: list[dict[str, str]] = []


def report(ok: bool, name: str, detail: str = "") -> None:
    results.append((ok, name))
    print(f"{'PASS' if ok else 'FAIL'}  {name}{('  (' + detail + ')') if detail else ''}", flush=True)


async def fake_proxy(request: web.Request) -> web.Response:
    proxy_requests.append(
        {
            "method": request.method,
            "path": request.path,
            "authorization": request.headers.get("Authorization", ""),
            "x_api_key": request.headers.get("x-api-key", ""),
        }
    )
    error = {"type": "error", "error": {"type": "authentication_error", "message": "histarium probe proxy"}}
    return web.json_response(error, status=401)


async def wait_for(predicate, timeout: float) -> bool:  # type: ignore[no-untyped-def]
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.25)
    return predicate()


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runner", default="http://sandbox:7000")
    args = parser.parse_args()
    secret = os.environ.pop("HISTARIUM_RUNNER_SECRET")

    proxy = web.Application()
    proxy.router.add_route("*", "/{tail:.*}", fake_proxy)
    proxy_runner = web.AppRunner(proxy, access_log=None)
    await proxy_runner.setup()
    await web.TCPSite(proxy_runner, "0.0.0.0", 8080).start()

    output = bytearray()
    events: list[dict[str, object]] = []
    exited: list[dict[str, object]] = []

    async with aiohttp.ClientSession(args.runner) as http:
        runner = SealedRunner(http, secret)
        for _ in range(60):
            try:
                await http.get("/sessions")
                break
            except aiohttp.ClientError:
                await asyncio.sleep(0.5)

        unauth = await http.get("/sessions")
        bearer = await http.get("/sessions", headers={"Authorization": f"Bearer {secret}"})
        replay_headers = await runner.signed_headers("GET", "/sessions")
        first = await http.get("/sessions", headers=replay_headers)
        replay = await http.get("/sessions", headers=replay_headers)
        report(
            (unauth.status, bearer.status, first.status, replay.status) == (401, 401, 200, 401),
            "runner rejects unsigned, bearer and replayed requests; accepts a signed one",
        )

        events_ws = await runner.ws("/events")

        async def read_events() -> None:
            async for message in events_ws:
                if message.type is aiohttp.WSMsgType.TEXT:
                    events.append(json.loads(message.data))

        events_task = asyncio.create_task(read_events())

        start = {
            "type": "start_session",
            "session_id": SESSION,
            "harness": "claude-code",
            "session_token": TOKEN,
            "cols": 120,
            "rows": 40,
        }
        status, reply = await runner.command(start)
        report(status == 200 and reply.get("ok") is True, "start_session accepted", json.dumps(reply))
        if not reply.get("ok"):
            return 1

        terminal = await runner.ws(f"/sessions/{SESSION}/terminal")

        async def read_terminal() -> None:
            async for message in terminal:
                if message.type is aiohttp.WSMsgType.BINARY:
                    output.extend(message.data)
                elif message.type is aiohttp.WSMsgType.TEXT:
                    exited.append(json.loads(message.data))

        terminal_task = asyncio.create_task(read_terminal())

        got_output = await wait_for(lambda: len(output) > 200, 30)
        report(got_output, "Claude Code TUI produced output under the cage", f"{len(output)} bytes")
        try:
            await terminal.send_str(json.dumps({"type": "resize", "cols": 140, "rows": 45}))
            await asyncio.sleep(4)
            # The workspace trust prompt (fresh HOME every session) defaults to "No, exit": move down to
            # "Yes, I trust this folder" and confirm.
            if b"trustthisfolder" in ANSI.sub(b"", bytes(output)).replace(b" ", b""):
                await terminal.send_bytes(b"\x1b[B")
                await asyncio.sleep(0.5)
                await terminal.send_bytes(b"\r")
                await asyncio.sleep(4)
            await terminal.send_bytes(b"Reply with the single word hi")
            await asyncio.sleep(1)
            await terminal.send_bytes(b"\r")
        except aiohttp.ClientError as exc:
            report(False, "terminal stayed open while typing", f"{exc}; exited={exited}")

        # SessionStart fires only once the workspace is trusted.
        started = await wait_for(lambda: any(e["kind"] == "session_started" for e in events), 30)
        report(started, "SessionStart hook arrived on /events", f"{len(events)} events")
        called = await wait_for(lambda: any(r["path"].startswith("/proxy/anthropic/") for r in proxy_requests), 45)
        paths = ", ".join(sorted({r["path"] for r in proxy_requests}))
        report(called, "model request went to ANTHROPIC_BASE_URL", paths)
        if called:
            tokens = {r["authorization"] or r["x_api_key"] for r in proxy_requests}
            report(
                tokens == {f"Bearer {TOKEN}"},
                "proxy saw only the session token (as an OAuth bearer)",
                "unexpected credential" if tokens != {f"Bearer {TOKEN}"} else "",
            )
        submitted = await wait_for(lambda: any(e["kind"] == "prompt_submitted" for e in events), 10)
        report(submitted, "UserPromptSubmit hook arrived on /events")
        seqs = [e["seq"] for e in events if e["session_id"] == SESSION]
        report(seqs == list(range(len(seqs))), "event seq numbers start at 0 and increase by one", str(seqs))

        status, _ = await runner.command({"type": "interrupt", "session_id": SESSION})
        report(status == 200, "interrupt accepted")
        status, _ = await runner.command({"type": "stop_session", "session_id": SESSION})
        report(status == 200, "stop_session accepted")
        stopped = await wait_for(lambda: bool(exited), 20)
        report(stopped, "exited frame received after stop", json.dumps(exited))
        _status, listing = await runner.request("GET", "/sessions")
        states = [s["state"] for s in listing["sessions"] if s["session_id"] == SESSION]
        report(states == ["exited"], "session listed as exited", str(states))

        report(bool(runner.proofs) and all(runner.proofs), "runner proved knowledge of the secret on every reply")
        terminal_task.cancel()
        events_task.cancel()
        await events_ws.close()

    screen = ANSI.sub(b"", CURSOR_FORWARD.sub(b" ", bytes(output[-6000:]))).decode("utf-8", errors="replace")
    lines = [line.rstrip() for line in screen.replace("\r", "\n").split("\n") if line.strip()]
    print("\n--- last terminal lines (ANSI stripped, for eyeballing) ---")
    for line in lines[-25:]:
        print("    " + line[:160])
    print("--- hook events ---")
    for event in events:
        print(f"    seq={event['seq']} kind={event['kind']} payload={event.get('payload')}")
    await proxy_runner.cleanup()
    return 0 if all(ok for ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
