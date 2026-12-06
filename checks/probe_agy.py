"""Drive real Antigravity CLI (agy) through the session runner in a histarium-sandbox-base container (probe-image.sh).

Like ``probe_codex.py``: a second container from the same image on the probe's internal network as ``control-plane``,
both the runner's client (over the sealed channel, ``sealed_runner``) and a fake control plane on :8080, on one port
as the real one: Code Assist calls under ``/proxy/google`` (canned start-up answers with the hook experiment on, a
short streamed "ok" per turn, held on request so Esc can interrupt it), ``GET /histarium/userinfo-ca.pem`` and the
CONNECT proxy, which answers agy's token check (``www.googleapis.com/oauth2/v2/userinfo``) itself under the control
plane's userinfo CA (``userinfo.py``, mounted beside this script) and refuses every other host. No Google account or
credential is involved: agy holds only the probe's session token.

Checks: the runner fetched the CA and agy trusted it; agy's TUI runs under the cage; its hooks give session started,
the prompt and the finished turn; Code Assist saw only the session token as the bearer and no refused method; Esc
stops a turn (OSC 7501: waiting for input) and keeps the session; a second session with ``resume`` continues the
first conversation from ``/harness-state/antigravity``. Prints one PASS/FAIL line per check.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import secrets
import ssl
import sys
from pathlib import Path

from sealed_runner import SealedRunner, SealedSocket  # beside this script
from userinfo import SYNTHETIC_PROFILE, UserinfoCa  # the control plane's, mounted beside this script

TOKEN = "probe-" + secrets.token_urlsafe(36)
ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>]")
MARKER = "pelican-" + secrets.token_hex(3)
CA = UserinfoCa.load_or_create(Path("/tmp/userinfo-ca"), owner_uid=os.geteuid())
ALLOWED = {"loadCodeAssist", "fetchAdminControls", "fetchUserInfo", "retrieveUserQuotaSummary",
           "fetchAvailableModels", "listExperiments", "writeTrajectoryAcls", "streamGenerateContent",
           "generateContent", "recordTrajectoryAnalytics", "setUserSettings"}  # fmt: skip
ANSWERS: dict[str, object] = {
    "loadCodeAssist": {"currentTier": {"id": "free-tier"}, "cloudaicompanionProject": "default-cli-project"},
    "fetchUserInfo": {"userSettings": {"telemetryEnabled": False}},
    # agy needs a model with its enum and provider, a default, and a sort to pick its "plan model" from.
    "fetchAvailableModels": {"models": {"gemini-3-pro": {"displayName": "Gemini 3 Pro",
                                                         "model": "MODEL_GOOGLE_GEMINI_RIFTRUNNER",
                                                         "apiProvider": "API_PROVIDER_GOOGLE_GEMINI",
                                                         "supportsThinking": True, "maxTokens": 1000000,
                                                         "maxOutputTokens": 65536, "recommended": True}},
                             "defaultAgentModelId": "gemini-3-pro", "commandModelIds": ["gemini-3-pro"],
                             "agentModelSorts": [{"displayName": "Recommended",
                                                  "groups": [{"displayName": "Models", "modelIds": ["gemini-3-pro"]}]}]},
    "listExperiments": {"flags": [{"name": "enable-customization-kind-hooks", "boolValue": True},
                                  {"name": "enable-hook-status", "boolValue": True}]},
}  # fmt: skip

results: list[tuple[bool, str]] = []
calls: list[dict[str, str]] = []
connects: list[str] = []
userinfo: list[str] = []


def report(ok: bool, name: str, detail: str = "") -> None:
    results.append((ok, name))
    print(f"{'PASS' if ok else 'FAIL'}  {name}{('  (' + detail + ')') if detail else ''}", flush=True)


def chunk(text: str, finish: bool) -> bytes:
    candidate: dict[str, object] = {"content": {"role": "model", "parts": [{"text": text}]}}
    if finish:
        candidate["finishReason"] = "STOP"
    return b"data: " + json.dumps({"response": {"candidates": [candidate], "modelVersion": "gemini-3-pro"}}).encode() \
        + b"\r\n\r\n"


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        head = await reader.readuntil(b"\r\n\r\n")
        line, *header_lines = head.decode("latin-1").split("\r\n")
        method, target, _ = line.split(" ", 2)
        headers = {k.strip().lower(): v.strip() for k, _, v in (h.partition(":") for h in header_lines if h)}
        if method == "CONNECT":
            await connect(reader, writer, target)
            return
        body = await reader.readexactly(int(headers.get("content-length", "0") or 0))
        path = target.split("?")[0]
        if path == "/histarium/userinfo-ca.pem":
            ok = headers.get("authorization") == f"Bearer {TOKEN}"
            await respond(writer, 200 if ok else 401, CA.pem if ok else b"", "application/x-pem-file")
            return
        name = path.split("v1internal:", 1)[-1] if ":" in path else path.rsplit("/", 1)[-1]
        calls.append({"method": method, "name": name, "authorization": headers.get("authorization", ""),
                      "body": body.decode("utf-8", "replace")[:20000]})  # fmt: skip
        if name == "streamGenerateContent":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")
            writer.write(chunk("o", finish=False))
            await writer.drain()
            if "count to a million" in body.decode("utf-8", "replace").lower():
                await asyncio.sleep(30)
            writer.write(chunk("k", finish=True))
            await writer.drain()
        elif name in ALLOWED or name == "cascadeNuxes":
            await respond(writer, 200, json.dumps(ANSWERS.get(name, {})).encode(), "application/json")
        else:
            await respond(writer, 403, b'{"error":{"code":403,"message":"probe refuses","status":"PERMISSION_DENIED"}}',
                          "application/json")  # fmt: skip
    except (asyncio.IncompleteReadError, ConnectionError, ValueError):
        pass
    finally:
        writer.close()


async def respond(writer: asyncio.StreamWriter, status: int, body: bytes, ctype: str) -> None:
    writer.write(f"HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
                 f"Connection: close\r\n\r\n".encode() + body)  # fmt: skip
    await writer.drain()


async def connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, target: str) -> None:
    connects.append(target)
    if target != "www.googleapis.com:443":
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return
    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await writer.drain()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = CA.server_context().wrap_bio(incoming, outgoing, server_side=True)

    async def pump(step):  # type: ignore[no-untyped-def]
        while True:
            try:
                return step()
            except ssl.SSLWantReadError:
                if data := outgoing.read():
                    writer.write(data)
                    await writer.drain()
                data = await reader.read(65536)
                if not data:
                    raise ConnectionError("eof")
                incoming.write(data)

    await pump(tls.do_handshake)
    request = b""
    while b"\r\n\r\n" not in request:
        request += await pump(lambda: tls.read(65536))
    line = request.split(b"\r\n")[0].decode()
    userinfo.append(line)
    ok = line.startswith("GET /oauth2/v2/userinfo ")
    body = json.dumps(SYNTHETIC_PROFILE if ok else {"error": "refused"}).encode()
    tls.write(f"HTTP/1.1 {200 if ok else 403} X\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n"
              f"Connection: close\r\n\r\n".encode() + body)  # fmt: skip
    writer.write(outgoing.read())
    await writer.drain()


async def wait_for(predicate, timeout: float) -> bool:  # type: ignore[no-untyped-def]
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.25)
    return predicate()


async def main() -> int:
    import aiohttp

    parser = argparse.ArgumentParser()
    parser.add_argument("--runner", default="http://sandbox:7000")
    args = parser.parse_args()
    secret = os.environ.pop("HISTARIUM_RUNNER_SECRET")
    server = await asyncio.start_server(handle, "0.0.0.0", 8080)
    events: list[dict[str, object]] = []
    screens: dict[str, bytearray] = {}

    async with aiohttp.ClientSession(args.runner) as http:
        runner = SealedRunner(http, secret)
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
            start = {"type": "start_session", "session_id": session_id, "harness": "antigravity",
                     "session_token": TOKEN, "cols": 140, "rows": 40, "resume": resume}  # fmt: skip
            status, reply = await runner.command(start)
            report(status == 200 and reply.get("ok") is True, f"start_session (antigravity, resume={resume}) accepted",
                   json.dumps(reply))  # fmt: skip
            terminal = await runner.ws(f"/sessions/{session_id}/terminal")
            output = screens.setdefault(session_id, bytearray())
            exited: list[dict[str, object]] = []

            async def read_terminal() -> None:
                async for message in terminal:
                    if message.type is aiohttp.WSMsgType.BINARY:
                        output.extend(message.data)
                    elif message.type is aiohttp.WSMsgType.TEXT:
                        exited.append(json.loads(message.data))

            asyncio.create_task(read_terminal())
            return terminal, exited

        def kinds(session_id: str) -> list[str]:
            return [str(e["kind"]) for e in events if e["session_id"] == session_id]

        first = "probe" + secrets.token_hex(12)
        terminal, exited = await open_session(first, resume=False)
        report(await wait_for(lambda: len(screens[first]) > 200, 30), "agy's TUI produced output under the cage",
               f"{len(screens[first])} bytes")  # fmt: skip
        await asyncio.sleep(8)
        await terminal.send_bytes(f"Remember the word {MARKER}".encode())
        await asyncio.sleep(1)
        await terminal.send_bytes(b"\r")
        turned = await wait_for(lambda: "turn_finished" in kinds(first), 45)
        report(turned, "a turn completed (Stop hook)", ", ".join(kinds(first)))
        report("session_started" in kinds(first), "SessionStart hook arrived")
        prompts = [e.get("payload", {}).get("prompt") for e in events  # type: ignore[union-attr]
                   if e["session_id"] == first and e["kind"] == "prompt_submitted"]  # fmt: skip
        report(f"Remember the word {MARKER}" in prompts, "PreInvocation carried the prompt", str(prompts))
        report(any(line.startswith("GET /oauth2/v2/userinfo ") for line in userinfo),
               "agy's token check was answered under the userinfo CA (agy trusted it)", "; ".join(userinfo))
        generate = [c for c in calls if c["name"] == "streamGenerateContent"]
        report(bool(generate), "agent turns went to /proxy/google (CLOUD_CODE_URL)", f"{len(generate)} calls")
        refused = sorted({c["name"] for c in calls if c["name"] not in ALLOWED and c["name"] != "cascadeNuxes"})
        report(not refused, "agy called only the allowlisted Code Assist methods", ", ".join(refused))
        tokens = {c["authorization"] for c in calls}
        report(tokens == {f"Bearer {TOKEN}"}, "Code Assist saw only the session token as the bearer")
        print(f"      CONNECTs (refused except the token check): {sorted(set(connects))}")

        before = len(kinds(first))
        await terminal.send_bytes(b"Count to a million")
        await asyncio.sleep(1)
        await terminal.send_bytes(b"\r")
        await asyncio.sleep(4)
        _status, reply = await runner.command({"type": "interrupt", "session_id": first})
        interrupted = await wait_for(lambda: "waiting_for_input" in kinds(first)[before:], 15)
        report(reply.get("ok") is True and interrupted, "interrupt (Esc) stopped the turn (OSC 7501: idle, no Stop)",
               ", ".join(kinds(first)[before:]))  # fmt: skip
        report(not exited, "the session is still running after the interrupt", json.dumps(exited))
        await runner.command({"type": "stop_session", "session_id": first})
        report(await wait_for(lambda: bool(exited), 20), "exited frame received after stop")

        second = "probe" + secrets.token_hex(12)
        terminal2, exited2 = await open_session(second, resume=True)
        restored = await wait_for(lambda: MARKER.encode() in ANSI.sub(b"", bytes(screens[second])), 30)
        report(restored, "a resumed session shows the earlier conversation (/harness-state/antigravity)")
        await runner.command({"type": "stop_session", "session_id": second})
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
    server.close()
    return 0 if all(ok for ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
