"""Drive real Codex through the session runner in a histarium-sandbox-base container (used by probe-image.sh).

Like ``probe_runner.py``: a second container from the same image, on the probe's internal network as
``control-plane``, that is both the runner's client and a fake model proxy on :8080. Codex's base URL
(``http://control-plane:8080/proxy/openai/v1``) lands here: ``POST /proxy/openai/v1/responses`` gets a
short streamed "ok" reply (held for a while on the second turn, so Esc can interrupt it); everything else
is recorded and refused. No credential is involved anywhere: Codex holds only the probe's session token.

Checks: the TUI runs under the cage; the hooks (SessionStart, UserPromptSubmit with the prompt, Stop,
Interrupt) arrive; Codex called only the Responses route, with only the session token as its bearer,
never a refresh, the ChatGPT backend or a websocket; Esc stops a turn and keeps the session; a second
session with ``resume`` continues the first conversation from ``/harness-state/codex``.
Requests, replies and WebSocket frames go over the sealed runner channel (``sealed_runner``).
Prints one PASS/FAIL line per check and exits non-zero if any failed.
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
from sealed_runner import SealedRunner, SealedSocket  # beside this script (probe-image.sh mounts it)

TOKEN = "probe-" + secrets.token_urlsafe(36)
ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>]")
MARKER = "pelican-" + secrets.token_hex(3)

results: list[tuple[bool, str]] = []
requests: list[dict[str, str]] = []
hold = {"seconds": 0.0}


def report(ok: bool, name: str, detail: str = "") -> None:
    results.append((ok, name))
    print(f"{'PASS' if ok else 'FAIL'}  {name}{('  (' + detail + ')') if detail else ''}", flush=True)


def sse(items: list[dict[str, object]]) -> bytes:
    return b"".join(f"event: {item['type']}\ndata: {json.dumps(item)}\n\n".encode() for item in items)


def reply(n: int) -> tuple[bytes, bytes]:
    rid, mid = f"resp_{n}", f"msg_{n}"
    usage = {"input_tokens": 1, "input_tokens_details": None, "output_tokens": 1, "output_tokens_details": None,
             "total_tokens": 2}  # fmt: skip
    head = sse([{"type": "response.created", "response": {"id": rid}},
                {"type": "response.output_item.added", "item": {"type": "message", "role": "assistant", "id": mid,
                                                                "content": []}},
                {"type": "response.output_text.delta", "item_id": mid, "output_index": 0, "content_index": 0,
                 "delta": "ok"}])  # fmt: skip
    tail = sse([{"type": "response.output_item.done", "item": {"type": "message", "role": "assistant", "id": mid,
                                                               "content": [{"type": "output_text", "text": "ok"}]}},
                {"type": "response.completed", "response": {"id": rid, "usage": usage}}])  # fmt: skip
    return head, tail


async def fake_proxy(request: web.Request) -> web.StreamResponse:
    body = await request.read()
    requests.append({"method": request.method, "path": request.path, "authorization":
                     request.headers.get("Authorization", ""), "upgrade": request.headers.get("Upgrade", ""),
                     "body": body.decode("utf-8", "replace")[:200000]})  # fmt: skip
    if request.method == "POST" and request.path == "/proxy/openai/v1/responses":
        head, tail = reply(len(requests))
        response = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await response.prepare(request)
        await response.write(head)
        if hold["seconds"]:
            await asyncio.sleep(hold["seconds"])
        await response.write(tail)
        await response.write_eof()
        return response
    return web.json_response({"error": {"message": "histarium probe proxy refuses this"}}, status=403)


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

    app = web.Application(client_max_size=16 * 1024 * 1024)
    app.router.add_route("*", "/{tail:.*}", fake_proxy)
    proxy_runner = web.AppRunner(app, access_log=None)
    await proxy_runner.setup()
    await web.TCPSite(proxy_runner, "0.0.0.0", 8080).start()

    events: list[dict[str, object]] = []
    screens: dict[str, bytearray] = {}

    async with aiohttp.ClientSession(args.runner) as http:
        runner = SealedRunner(http, secret)

        async def command(_http: aiohttp.ClientSession, payload: dict[str, object]) -> dict[str, object]:
            return (await runner.command(payload))[1]

        for _ in range(60):
            try:
                await http.get("/sessions")
                break
            except aiohttp.ClientError:
                await asyncio.sleep(0.5)
        events_ws = await runner.ws("/events")

        async def read_events() -> None:
            async for message in events_ws:
                if message.type is aiohttp.WSMsgType.TEXT:
                    events.append(json.loads(message.data))

        events_task = asyncio.create_task(read_events())

        async def open_session(session_id: str, *, resume: bool) -> tuple[SealedSocket, list]:
            start = {"type": "start_session", "session_id": session_id, "harness": "codex", "session_token": TOKEN,
                     "cols": 120, "rows": 40, "resume": resume}  # fmt: skip
            reply_ = await command(http, start)
            report(reply_.get("ok") is True, f"start_session (codex, resume={resume}) accepted", json.dumps(reply_))
            terminal = await runner.ws(f"/sessions/{session_id}/terminal")
            output = screens.setdefault(session_id, bytearray())
            exited: list[dict[str, object]] = []

            async def read_terminal() -> None:
                async for message in terminal:
                    if message.type is aiohttp.WSMsgType.BINARY:
                        output.extend(message.data)
                        if b"\x1b[6n" in message.data:  # the cursor position query xterm.js answers in the UI
                            await terminal.send_bytes(b"\x1b[1;1R")
                    elif message.type is aiohttp.WSMsgType.TEXT:
                        exited.append(json.loads(message.data))

            asyncio.create_task(read_terminal())
            return terminal, exited

        def kinds(session_id: str) -> list[str]:
            return [str(e["kind"]) for e in events if e["session_id"] == session_id]

        first = "probe" + secrets.token_hex(12)
        terminal, exited = await open_session(first, resume=False)
        report(await wait_for(lambda: len(screens[first]) > 200, 30), "Codex TUI produced output under the cage",
               f"{len(screens[first])} bytes")  # fmt: skip
        await asyncio.sleep(5)
        await terminal.send_bytes(f"Remember the word {MARKER}".encode())
        await asyncio.sleep(1)
        await terminal.send_bytes(b"\r")
        turned = await wait_for(lambda: "turn_finished" in kinds(first), 45)
        report(turned, "a turn completed (Stop hook)", ", ".join(kinds(first)))
        report("session_started" in kinds(first), "SessionStart hook arrived")
        prompts = [e.get("payload", {}).get("prompt") for e in events  # type: ignore[union-attr]
                   if e["session_id"] == first and e["kind"] == "prompt_submitted"]  # fmt: skip
        report(prompts == [f"Remember the word {MARKER}"], "UserPromptSubmit carried the prompt", str(prompts))
        model_calls = [r for r in requests if r["path"] == "/proxy/openai/v1/responses"]
        report(bool(model_calls), "model request went to the proxy's Responses route", f"{len(model_calls)} calls")
        connects = sorted({r["path"] for r in requests if r["method"] == "CONNECT"})  # forward-proxy attempts
        print(f"      CONNECTs to the forward proxy (denied in production; expected: raw.githubusercontent.com): "
              f"{connects or 'none'}")
        others = sorted({f"{r['method']} {r['path']}" for r in requests
                         if r not in model_calls and r["method"] != "CONNECT"})  # fmt: skip
        report(not others, "no other request reached the proxy (no refresh, ChatGPT backend or websocket)",
               ", ".join(others))  # fmt: skip
        tokens = {r["authorization"] for r in requests if r["method"] != "CONNECT"}
        report(tokens == {f"Bearer {TOKEN}"}, "the proxy saw only the session token as the bearer")

        hold["seconds"] = 30.0  # the next reply stalls: Esc must stop the turn
        before = len(kinds(first))
        await terminal.send_bytes(b"Count to a million")
        await asyncio.sleep(1)
        await terminal.send_bytes(b"\r")
        await wait_for(lambda: len(requests) > len(model_calls) + 1, 20)
        await asyncio.sleep(2)
        reply_ = await command(http, {"type": "interrupt", "session_id": first})
        interrupted = await wait_for(lambda: "waiting_for_input" in kinds(first)[before:], 15)
        report(reply_.get("ok") is True and interrupted, "interrupt (Esc) stopped the turn (Interrupt hook)")
        hold["seconds"] = 0.0
        report(not exited, "the session is still running after the interrupt", json.dumps(exited))

        await command(http, {"type": "stop_session", "session_id": first})
        report(await wait_for(lambda: bool(exited), 20), "exited frame received after stop")

        second = "probe" + secrets.token_hex(12)
        terminal2, exited2 = await open_session(second, resume=True)
        restored = await wait_for(lambda: MARKER.encode() in ANSI.sub(b"", bytes(screens[second])), 30)
        report(restored, "a resumed session shows the earlier conversation (/harness-state/codex)")
        await command(http, {"type": "stop_session", "session_id": second})
        await wait_for(lambda: bool(exited2), 20)
        report(bool(runner.proofs) and all(runner.proofs), "runner proved knowledge of the secret on every reply")
        events_task.cancel()
        await events_ws.close()

    for session_id, output in screens.items():
        screen = ANSI.sub(b"", bytes(output[-6000:])).decode("utf-8", errors="replace")
        lines = [line.rstrip() for line in screen.replace("\r", "\n").split("\n") if line.strip()]
        print(f"\n--- last terminal lines of {session_id} (ANSI stripped) ---")
        for line in lines[-15:]:
            print("    " + line[:160])
    print("--- hook events ---")
    for event in events:
        print(f"    {event['session_id'][:12]} seq={event['seq']} kind={event['kind']} payload={event.get('payload')}")
    await proxy_runner.cleanup()
    return 0 if all(ok for ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
