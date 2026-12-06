from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import shutil
import sys
import tempfile
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from shared_data.common import Harness
from shared_data.runner_auth import (
    CHALLENGE_PATH,
    KIND_REQUEST,
    KIND_RESPONSE,
    WS_KIND_BINARY,
    WS_KIND_TEXT,
    WS_KINDS,
    ChannelError,
    RunnerChannel,
    format_authorization,
    request_mac,
)

from runner.adapters import HarnessInstall
from runner.config import RunnerConfig
from runner.server import MANAGER_KEY, create_app
from runner.sessions import SessionManager

SRC = Path(__file__).resolve().parents[1] / "src"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
SECRET = "s" * 24 + "-runner-secret-for-tests"
TOKEN = "session-token-" + "T" * 40


@pytest.fixture
def short_tmp() -> Iterator[Path]:
    """A short temp dir: Unix socket paths are limited to ~104 bytes on macOS."""
    path = Path(tempfile.mkdtemp(prefix="gr-", dir="/tmp")).resolve()
    yield path
    shutil.rmtree(path, ignore_errors=True)


def _write_script(path: Path, source: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{sys.executable} -I\n{source}")
    path.chmod(0o755)
    return path


@dataclass
class Layout:
    root: Path
    workspace: Path
    attachments: Path
    sessions_root: Path
    install: Path
    hook_helper: Path
    record: Path  # fake cage writes the Landlock policy it would have applied here
    outside: Path

    def records(self) -> list[dict[str, Any]]:
        if not self.record.exists():
            return []
        return [json.loads(line) for line in self.record.read_text().splitlines()]


@pytest.fixture
def layout(short_tmp: Path) -> Layout:
    root = short_tmp
    lay = Layout(
        root=root,
        workspace=root / "ws",
        attachments=root / "att",
        sessions_root=root / "s",
        install=root / "inst",
        hook_helper=root / "inst" / "bin" / "histarium-hook",
        record=root / "cage.jsonl",
        outside=root / "outside",
    )
    for path in (lay.workspace, lay.attachments, lay.outside):
        path.mkdir()
    (lay.workspace / "ok.txt").write_text("hello-from-workspace")
    (lay.outside / "secret.txt").write_text("canary-outside")
    _write_script(lay.install / "bin" / "claude", (FIXTURES / "fake_harness.py").read_text())
    _write_script(lay.install / "bin" / "codex", (FIXTURES / "fake_harness.py").read_text())
    _write_script(lay.install / "bin" / "agy", (FIXTURES / "fake_harness.py").read_text())
    (lay.root / "roots.pem").write_bytes(fake_certificate("system-root"))
    _write_script(lay.hook_helper, (SRC / "runner" / "hook_helper.py").read_text())
    return lay


def fake_cage_command(lay: Layout, *, abi: int = 6) -> tuple[str, ...]:
    """The real cage code with Landlock replaced by a recorder reporting ABI *abi* (macOS, kernels without it)."""
    script = lay.root / f"fake_cage_abi{abi}.py"
    script.write_text(
        f"""
import json, sys
sys.path.insert(0, {str(SRC)!r})
from runner import cage

def _record(read_write_paths, read_only_paths, no_access_paths=None, **features):
    with open({str(lay.record)!r}, "a") as handle:
        handle.write(json.dumps({{"rw": read_write_paths, "ro": read_only_paths, **features}}) + "\\n")

cage.landlock_abi = lambda: {abi!r}
cage.landlock.apply_landlock_policy = _record
cage.main(sys.argv[1:])
"""
    )
    return (sys.executable, "-I", str(script))


def make_config(lay: Layout, **overrides: Any) -> RunnerConfig:
    python_paths = tuple(
        Path(p) for p in {sys.prefix, sys.base_prefix, os.path.dirname(os.path.realpath(sys.executable))}
    )
    install = HarnessInstall(
        executable=lay.install / "bin" / "claude",
        read_only_paths=(lay.install, *python_paths),
        bin_dirs=(lay.install / "bin",),
    )
    codex = HarnessInstall(
        executable=lay.install / "bin" / "codex",
        read_only_paths=(lay.install, *python_paths),
        bin_dirs=(lay.install / "bin",),
    )
    agy = HarnessInstall(
        executable=lay.install / "bin" / "agy",
        read_only_paths=(lay.install, *python_paths),
        bin_dirs=(lay.install / "bin",),
    )
    values: dict[str, Any] = {
        "host": "127.0.0.1",
        "port": 0,
        "sessions_root": lay.sessions_root,
        "workspace": lay.workspace,
        "attachments": lay.attachments,
        "harness_state": lay.root / "hs",  # missing unless a test makes it: nothing persists by default
        "anthropic_base_url": "http://control-plane:8080/proxy/anthropic",
        "hook_helper": lay.hook_helper,
        "harness_installs": {Harness.CLAUDE_CODE: install, Harness.CODEX: codex, Harness.ANTIGRAVITY: agy},
        "system_ca_bundle": lay.root / "roots.pem",
        "cage_command": fake_cage_command(lay),
        "stop_grace_seconds": 1.0,
        "exit_drain_seconds": 0.5,
        "launch_timeout_seconds": 10.0,
    }
    values.update(overrides)
    return RunnerConfig(**values)


async def signed(
    client: TestClient[Any, Any],
    method: str,
    target: str,
    plaintext: bytes = b"",
    *,
    cnonce: str | None = None,
    secret: str = SECRET,
) -> tuple[dict[str, str], RunnerChannel, bytes]:
    """What the control plane does: fetch a nonce, seal the body, sign the request as sent. -> headers, channel,
    the body to send."""
    challenge = await client.post(CHALLENGE_PATH)
    assert challenge.status == 200
    nonce = (await challenge.json())["nonce"]
    cnonce = cnonce or "client-nonce-" + os.urandom(12).hex()
    channel = RunnerChannel(secret, nonce, cnonce, runner=False)
    body = channel.seal(plaintext, KIND_REQUEST) if plaintext else b""
    mac = request_mac(secret, nonce, method, target, body, cnonce=cnonce)
    return {"Authorization": format_authorization(nonce, mac, cnonce)}, channel, body


async def signed_headers(client: TestClient[Any, Any], method: str, target: str, *, cnonce: str | None = None,
                         secret: str = SECRET) -> dict[str, str]:  # fmt: skip
    return (await signed(client, method, target, cnonce=cnonce, secret=secret))[0]


@dataclass
class Reply:
    """An HTTP reply with its sealed body opened (an unsealed body, a 401 or 413, is kept as it came)."""

    status: int
    body: bytes
    headers: Any

    async def json(self) -> Any:
        return json.loads(self.body)

    async def read(self) -> bytes:
        return self.body


async def open_reply(response: aiohttp.ClientResponse, channel: RunnerChannel) -> Reply:
    raw = await response.read()
    try:
        body = channel.open(raw, (KIND_RESPONSE,), str(response.status).encode())[1]
    except ChannelError:
        assert response.status in (401, 413), (response.status, raw[:200])
        body = raw
    return Reply(response.status, body, response.headers)


class TestSocket:
    """A test client's sealed WebSocket: ``receive`` opens, ``send_bytes`` / ``send_str`` seal."""

    def __init__(self, ws: aiohttp.ClientWebSocketResponse, channel: RunnerChannel) -> None:
        self.ws = ws
        self.channel = channel

    @property
    def closed(self) -> bool:
        return self.ws.closed

    async def send_bytes(self, data: bytes) -> None:
        await self.ws.send_bytes(self.channel.seal(data, WS_KIND_BINARY))

    async def send_str(self, data: str) -> None:
        await self.ws.send_bytes(self.channel.seal(data.encode(), WS_KIND_TEXT))

    async def close(self) -> bool:
        return await self.ws.close()

    async def receive(self, timeout: float | None = None) -> aiohttp.WSMessage:
        message = await self.ws.receive(timeout=timeout)
        if message.type is not aiohttp.WSMsgType.BINARY:
            return message
        kind, data = self.channel.open(message.data, WS_KINDS)
        if kind == WS_KIND_TEXT:
            return aiohttp.WSMessage(aiohttp.WSMsgType.TEXT, data.decode(), None)
        return aiohttp.WSMessage(aiohttp.WSMsgType.BINARY, data, None)


def start_command(session_id: str, **overrides: Any) -> dict[str, Any]:
    command: dict[str, Any] = {
        "type": "start_session",
        "session_id": session_id,
        "harness": "claude-code",
        "session_token": TOKEN,
        "cols": 100,
        "rows": 30,
    }
    command.update(overrides)
    return command


@dataclass
class Runner:
    client: TestClient[Any, Any]
    layout: Layout
    config: RunnerConfig

    @property
    def manager(self) -> SessionManager:
        return self.client.server.app[MANAGER_KEY]

    async def post(self, path: str, data: bytes) -> Reply:
        headers, channel, body = await signed(self.client, "POST", path, data)
        return await open_reply(await self.client.post(path, data=body, headers=headers), channel)

    async def get(self, path: str) -> Reply:
        headers, channel, _body = await signed(self.client, "GET", path)
        return await open_reply(await self.client.get(path, headers=headers), channel)

    async def ws(self, path: str) -> TestSocket:
        headers, channel, _body = await signed(self.client, "GET", path)
        return TestSocket(await self.client.ws_connect(path, headers=headers), channel)

    async def listing(self) -> dict[str, Any]:
        result: dict[str, Any] = await (await self.get("/sessions")).json()
        return result

    async def command(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        response = await self.post("/commands", json.dumps(body).encode())
        return response.status, await response.json()

    async def start(self, session_id: str, **overrides: Any) -> dict[str, Any]:
        status, reply = await self.command(start_command(session_id, **overrides))
        assert status == 200, reply
        return reply

    async def terminal(self, session_id: str) -> Terminal:
        return Terminal(await self.ws(f"/sessions/{session_id}/terminal"))


@dataclass
class Terminal:
    ws: TestSocket
    output: bytearray = field(default_factory=bytearray)
    control: list[dict[str, Any]] = field(default_factory=list)

    async def send(self, line: str) -> None:
        await self.ws.send_bytes(line.encode() + b"\n")

    async def expect(self, pattern: str, timeout: float = 10.0) -> re.Match[str]:
        regex = re.compile(pattern)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            match = regex.search(self.output.decode("utf-8", errors="replace"))
            if match:
                return match
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise AssertionError(f"timed out waiting for {pattern!r}; output: {bytes(self.output[-2000:])!r}")
            message = await self.ws.receive(timeout=remaining)
            if message.type is aiohttp.WSMsgType.BINARY:
                self.output += message.data
            elif message.type is aiohttp.WSMsgType.TEXT:
                self.control.append(json.loads(message.data))
            else:
                raise AssertionError(f"socket closed while waiting for {pattern!r}: {message.type} {message.data}")

    async def until_closed(self, timeout: float = 10.0) -> aiohttp.WSMessage:
        """Read to the end; returns the close message."""
        while True:
            message = await self.ws.receive(timeout=timeout)
            if message.type is aiohttp.WSMsgType.BINARY:
                self.output += message.data
            elif message.type is aiohttp.WSMsgType.TEXT:
                self.control.append(json.loads(message.data))
            else:
                return message


@pytest.fixture
async def runner_factory(layout: Layout) -> AsyncIterator[Any]:
    clients: list[TestClient[Any, Any]] = []

    async def build(**overrides: Any) -> Runner:
        config = make_config(layout, **overrides)
        client = TestClient(TestServer(create_app(config, SECRET)))
        await client.start_server()
        clients.append(client)
        return Runner(client=client, layout=layout, config=config)

    yield build
    for client in clients:
        await client.close()


@pytest.fixture
async def runner(runner_factory: Any) -> Runner:
    built: Runner = await runner_factory()
    return built


def fake_certificate(name: str) -> bytes:
    """A PEM-shaped certificate (the runner checks only the shape of what the proxy hands out)."""
    body = base64.b64encode(f"histarium test certificate {name} ".encode() * 3).decode()
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n").encode()


@dataclass
class CaServer:
    """The proxy's ``GET /histarium/userinfo-ca.pem`` stand-in: what Antigravity sessions fetch at start."""

    url: str
    certificate: bytes
    requests: list[dict[str, str]] = field(default_factory=list)
    answer: tuple[int, bytes] | None = None  # override: (status, body)


@pytest.fixture
async def ca_server() -> AsyncIterator[CaServer]:
    from aiohttp import web

    state = CaServer(url="", certificate=fake_certificate("histarium-userinfo-ca"))

    async def handle(request: web.Request) -> web.Response:
        state.requests.append({"path": request.path, "authorization": request.headers.get("Authorization", "")})
        if state.answer is not None:
            return web.Response(status=state.answer[0], body=state.answer[1])
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return web.Response(status=401)
        return web.Response(body=state.certificate, content_type="application/x-pem-file")

    app = web.Application()
    app.router.add_get("/histarium/userinfo-ca.pem", handle)
    server = TestServer(app, host="127.0.0.1")
    await server.start_server()
    state.url = f"http://127.0.0.1:{server.port}"
    yield state
    await server.close()


@pytest.fixture
async def agy_runner(runner_factory: Any, ca_server: CaServer) -> Runner:
    built: Runner = await runner_factory(forward_proxy_url=ca_server.url)
    return built


__all__ = ["SECRET", "TOKEN", "CaServer", "Layout", "Runner", "Terminal", "fake_certificate", "make_config",
           "signed_headers", "start_command"]
