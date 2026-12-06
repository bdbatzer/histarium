"""The sandbox-facing port against hostile input (review findings H4, M6, L6 and the H3 rate-limit part).

- Memory and concurrency: per-sandbox concurrency, the buffered-body budget, the body limit and read timeout,
  connection caps, and head size and time bounds; each request closes its connection.
- Secret scanning: header values, JSON-escaped secrets, decompressed bodies; Content-Encoding is not forwarded.
- Header allowlists both ways and a re-encoded query.
- Refused requests and CONNECTs count toward the rate limits.
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import json
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from conftest import HELD_BYTES, ProxyUnderTest, make_config, make_definition, seed_session
from fakes import FakeLauncher, FakeUpstream
from shared_data.common import ModelProvider
from shared_data.operator_api import SecurityEventKind

from src.clients.launcher import LauncherClient
from src.config import DEFAULT_UPSTREAMS, SandboxFacingSettings
from src.providers import UpstreamCredential
from src.sandbox_facing.limits import PARSE_FACTOR, RequestBudget
from src.sandbox_facing.server import SandboxFacingServer
from src.store import AsyncStore

OAUTH = "sk-ant-oat01-REAL-UPSTREAM-TOKEN-0123456789"
AWS = "AKIAABCDEFGHIJKLMNOP"
RULE = {"name": "aws-key", "action": "block", "regex": "AKIA[0-9A-Z]{16}"}
SETTINGS = SandboxFacingSettings(host="127.0.0.1", port=0, watch_interval_seconds=0.05, connect_timeout_seconds=2.0,
                                 max_held_bytes_per_sandbox=HELD_BYTES)


async def _server(
    tmp_path: Path, launcher: FakeLauncher, upstream: FakeUpstream, **settings: Any
) -> SandboxFacingServer:
    config = make_config(
        tmp_path, upstreams={**DEFAULT_UPSTREAMS, ModelProvider.ANTHROPIC: upstream.url},
        sandbox_facing=replace(SETTINGS, **settings),
    )  # fmt: skip
    srv = ProxyUnderTest(
        config, credentials={ModelProvider.ANTHROPIC: UpstreamCredential(ModelProvider.ANTHROPIC, "oauth", OAUTH)},
        launcher=LauncherClient(launcher.socket_path),
    )  # fmt: skip
    await srv.start()
    return srv


@pytest.fixture
async def server(tmp_path: Path, launcher: FakeLauncher, upstream: FakeUpstream) -> AsyncIterator[SandboxFacingServer]:
    srv = await _server(tmp_path, launcher, upstream)
    yield srv
    await srv.stop()


def _url(server: SandboxFacingServer, path: str = "/proxy/anthropic/v1/messages") -> str:
    return f"http://127.0.0.1:{server.port}{path}"


def _auth(token: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}", "content-type": "application/json"}


async def _post(server: SandboxFacingServer, token: str, data: bytes | str, *, path: str | None = None,
                headers: dict[str, str] | None = None) -> aiohttp.ClientResponse:  # fmt: skip
    async with aiohttp.ClientSession() as http:
        async with http.post(_url(server, path or "/proxy/anthropic/v1/messages"), data=data,
                             headers={**_auth(token), **(headers or {})}) as resp:  # fmt: skip
            await resp.read()
            return resp


# -- M6: what the scanner sees ---------------------------------------------------------------------


async def test_secret_in_a_forwarded_header_is_blocked(server, store, upstream) -> None:
    token = await seed_session(store, make_definition(secret_rules=[RULE]))
    for name in ("user-agent", "anthropic-beta", "x-stainless-os"):
        resp = await _post(server, token, b'{"messages":[]}', headers={name: AWS})
        assert resp.status == 403, name
    assert upstream.requests == []


async def test_secret_in_a_dropped_header_never_reaches_upstream(server, store, upstream) -> None:
    token = await seed_session(store, make_definition(secret_rules=[RULE]))
    resp = await _post(server, token, b'{"messages":[]}', headers={"x-note": AWS, "x-forwarded-host": "evil"})
    assert resp.status == 200
    sent = {k.lower(): v for k, v in upstream.requests[-1]["headers"].items()}  # type: ignore[union-attr]
    assert "x-note" not in sent and "x-forwarded-host" not in sent


@pytest.mark.parametrize(
    "escaped",
    ['"\\u0041KIAABCDEFGHIJKLMNOP"', '"AKIA\\u0041BCDEFGHIJKLMNOP"', '"\\u0041\\u004b\\u0049\\u0041ABCDEFGHIJKLMNOP"'],
)
async def test_json_escaped_secret_is_blocked(server, store, upstream, escaped: str) -> None:
    token = await seed_session(store, make_definition(secret_rules=[RULE]))
    resp = await _post(server, token, '{"messages":[{"role":"user","content":' + escaped + "}]}")
    assert resp.status == 403
    assert upstream.requests == []


async def test_secret_in_an_escaped_key_is_blocked(server, store, upstream) -> None:
    token = await seed_session(store, make_definition(secret_rules=[RULE]))
    resp = await _post(server, token, '{"messages":[],"metadata":{"\\u0041KIAABCDEFGHIJKLMNOP":1}}')
    assert resp.status == 403


async def test_gzip_body_is_scanned_decompressed_and_forwarded_without_content_encoding(server, store, upstream):
    token = await seed_session(store, make_definition(secret_rules=[RULE]))
    secret = gzip.compress(json.dumps({"messages": [{"role": "user", "content": AWS}]}).encode())
    resp = await _post(server, token, secret, headers={"content-encoding": "gzip"})
    assert resp.status == 403 and upstream.requests == []
    clean = gzip.compress(b'{"messages":[{"role":"user","content":"hi"}]}')
    resp = await _post(server, token, clean, headers={"content-encoding": "gzip"})
    assert resp.status == 200
    sent = upstream.requests[-1]
    headers = {k.lower(): v for k, v in sent["headers"].items()}  # type: ignore[union-attr]
    assert "content-encoding" not in headers and sent["body"] == b'{"messages":[{"role":"user","content":"hi"}]}'


async def test_a_body_that_is_not_json_is_refused(server, store, upstream) -> None:
    token = await seed_session(store, make_definition(secret_rules=[RULE]))
    for body in (b"not json", b"[" * 100_000 + b"]" * 100_000):
        resp = await _post(server, token, body)
        assert resp.status == 400
    assert upstream.requests == []


# -- L6: header allowlists, query re-encoding ------------------------------------------------------


async def test_response_headers_are_allowlisted(server, store, upstream) -> None:
    token = await seed_session(store, make_definition(secret_rules=[RULE]))
    resp = await _post(server, token, b'{"messages":[]}')
    names = {k.lower() for k in resp.headers}
    assert "x-upstream" not in names and "set-cookie" not in names
    assert resp.headers["content-type"].startswith("application/json")


async def test_query_is_re_encoded(server, store, upstream) -> None:
    token = await seed_session(store, make_definition(secret_rules=[RULE]))
    resp = await _post(server, token, b'{"messages":[]}', path="/proxy/anthropic/v1/messages?beta=1;evil=2")
    assert resp.status == 200
    assert upstream.requests[-1]["path_qs"] == "/v1/messages?beta=1%3Bevil%3D2"


# -- H4: memory, concurrency, connections, heads ----------------------------------------------------


async def test_body_over_the_limit_is_refused(tmp_path, store, launcher, upstream) -> None:
    srv = await _server(tmp_path, launcher, upstream, max_body_bytes=1024)
    try:
        token = await seed_session(store, make_definition(secret_rules=[RULE]))
        assert (await _post(srv, token, json.dumps({"messages": [], "x": "y" * 2000}))).status == 413
        chunked = gzip.compress(json.dumps({"messages": [], "x": "y" * 50_000}).encode())  # small on the wire
        assert (await _post(srv, token, chunked, headers={"content-encoding": "gzip"})).status == 413
    finally:
        await srv.stop()


def test_request_budget_accounting() -> None:
    budget = RequestBudget(per_sandbox=2, total_bytes=100 * PARSE_FACTOR, held_per_sandbox=50)
    assert budget.enter("alpha") and budget.enter("alpha") and not budget.enter("alpha")
    assert budget.enter("beta")
    budget.leave("alpha")
    assert budget.enter("alpha")
    assert budget.reserve(60) and not budget.reserve(50)
    budget.release(60)
    assert budget.reserve(100) and budget.reserved_bytes == 100 * PARSE_FACTOR


def test_held_reply_bytes_are_bounded_per_sandbox_and_by_the_process_budget() -> None:
    budget = RequestBudget(per_sandbox=2, total_bytes=100, held_per_sandbox=60)
    assert budget.hold("alpha", 40) and budget.hold("alpha", 20) and not budget.hold("alpha", 1)  # the sandbox's 60
    assert budget.held_bytes("alpha") == 60 and budget.reserved_bytes == 60  # charged once each (no parse factor)
    assert budget.hold("beta", 40) and not budget.hold("beta", 1)  # the process budget (100) is shared
    assert not budget.reserve(1)  # held bytes count against request bodies too
    budget.unhold("alpha", 60)
    assert budget.held_bytes("alpha") == 0 and budget.reserved_bytes == 40 and budget.hold("beta", 20)


async def test_concurrent_requests_per_sandbox_are_capped(tmp_path, store, launcher, upstream) -> None:
    upstream.stream_chunks = 5
    upstream.chunk_interval = 0.1
    srv = await _server(tmp_path, launcher, upstream, max_concurrent_requests_per_sandbox=2)
    try:
        token = await seed_session(store, make_definition(secret_rules=[RULE]))
        statuses = await asyncio.gather(*(_post(srv, token, b'{"messages":[]}') for _ in range(5)))
        codes = sorted(r.status for r in statuses)
        assert codes.count(200) >= 2 and 429 in codes
        assert srv.ctx is not None and srv.ctx.budget.in_flight("alpha") == 0
    finally:
        await srv.stop()


async def test_buffered_bodies_share_a_memory_budget(tmp_path, store, launcher, upstream) -> None:
    upstream.stream_chunks = 5
    upstream.chunk_interval = 0.1
    body = json.dumps({"messages": [{"role": "user", "content": "x" * 300_000}]})
    srv = await _server(tmp_path, launcher, upstream, request_memory_budget_bytes=len(body) * PARSE_FACTOR * 2)
    try:
        token = await seed_session(store, make_definition(secret_rules=[RULE]))
        statuses = await asyncio.gather(*(_post(srv, token, body) for _ in range(4)))
        codes = sorted(r.status for r in statuses)
        assert 503 in codes and 200 in codes
        assert srv.ctx is not None and srv.ctx.budget.reserved_bytes == 0
    finally:
        await srv.stop()


async def test_slow_body_times_out(tmp_path, store, launcher, upstream) -> None:
    srv = await _server(tmp_path, launcher, upstream, body_read_timeout_seconds=0.3)
    try:
        token = await seed_session(store, make_definition(secret_rules=[RULE]))
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
        writer.write(
            b"POST /proxy/anthropic/v1/messages HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
            + f"Authorization: Bearer {token}\r\nContent-Length: 1000\r\n\r\n".encode() + b'{"messages":'
        )
        await writer.drain()
        head = await asyncio.wait_for(reader.readuntil(b"\r\n"), 3.0)
        assert b" 408 " in head
        writer.close()
    finally:
        await srv.stop()


async def test_slow_or_huge_request_heads_are_cut(tmp_path, store, launcher, upstream) -> None:
    srv = await _server(tmp_path, launcher, upstream, request_head_timeout_seconds=0.3)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
        writer.write(b"POST /proxy/anthropic/v1/messages HTTP/1.1\r\nHost: x\r\n")  # never finished
        await writer.drain()
        assert await asyncio.wait_for(reader.read(), 3.0) == b""
        writer.close()
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
        writer.write(b"GET /health HTTP/1.1\r\n" + b"X-Pad: " + b"a" * 70_000 + b"\r\n")
        await writer.drain()
        assert b" 431 " in await asyncio.wait_for(reader.read(), 3.0)
        writer.close()
    finally:
        await srv.stop()


async def test_every_response_closes_its_connection(server) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
    writer.write(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\nGET /health HTTP/1.1\r\nHost: x\r\n\r\n")
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 3.0)  # EOF after the first answer
    assert data.count(b"HTTP/1.1 200") == 1
    writer.close()


async def test_connections_per_peer_are_capped(tmp_path, store, launcher, upstream) -> None:
    srv = await _server(tmp_path, launcher, upstream, max_connections_per_peer=3, request_head_timeout_seconds=5.0)
    try:
        held = [await asyncio.open_connection("127.0.0.1", srv.port) for _ in range(3)]
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
        assert await asyncio.wait_for(reader.read(), 3.0) == b""  # closed at once
        writer.close()
        for _reader, w in held:
            w.close()
        await asyncio.sleep(0.1)
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)  # room again
        writer.write(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        assert b"200" in await asyncio.wait_for(reader.read(), 3.0)
        writer.close()
    finally:
        await srv.stop()


def test_memory_limit_is_applied_in_a_child_process(tmp_path: Path) -> None:
    import subprocess
    import sys

    code = (
        "from src.sandbox_facing.__main__ import limit_memory\n"
        "import resource, sys\n"
        "ok = limit_memory(512 * 1024 * 1024)\n"
        "print(ok, resource.getrlimit(resource.RLIMIT_AS)[0] if ok else -1)\n"
    )
    root = Path(__file__).resolve().parents[1]
    out = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, check=True,
                         env={"PYTHONPATH": f"{root}:{root.parent}", "PATH": "/usr/bin:/bin"})  # fmt: skip
    ok, limit = out.stdout.split()
    if sys.platform.startswith("linux"):
        assert ok == "True" and int(limit) == 512 * 1024 * 1024


# -- H3: refused requests and CONNECTs count -----------------------------------------------------------


async def test_refused_requests_count_toward_the_session_rate_limit(tmp_path, store, launcher, upstream) -> None:
    srv = await _server(tmp_path, launcher, upstream, requests_per_minute=5)
    try:
        token = await seed_session(store, make_definition(secret_rules=[RULE]))
        statuses = [(await _post(srv, token, b"{}", path="/proxy/anthropic/v1/models")).status for _ in range(20)]
        assert statuses[:5] == [403] * 5 and set(statuses[5:]) == {429}
        kinds = [e.kind for _, e in await store.run(lambda s: s.security_events_after(0))]
        assert kinds.count(SecurityEventKind.PROVIDER_DENIED) == 5
    finally:
        await srv.stop()


async def test_connects_count_toward_their_own_rate_limit(tmp_path, store, launcher, upstream) -> None:
    srv = await _server(tmp_path, launcher, upstream, connects_per_minute=3)
    try:
        token = await seed_session(store, make_definition(secret_rules=[RULE]))
        auth = base64.b64encode(f"histarium:{token}".encode()).decode()
        statuses = []
        for _ in range(6):
            reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
            writer.write(f"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n"), 3.0)
            statuses.append(int(head.split(b" ")[1]))
            writer.close()
        assert statuses == [403, 403, 403, 429, 429, 429]
    finally:
        await srv.stop()


async def test_store_is_untouched_by_a_sandbox_with_no_token(server, store: AsyncStore) -> None:
    for _ in range(100):
        async with aiohttp.ClientSession() as http:
            async with http.post(_url(server), data=b"{}") as resp:
                assert resp.status in (401, 429)
    kinds = [e.kind for _, e in await store.run(lambda s: s.security_events_after(0))]
    assert kinds == []  # the sandbox cannot be named without a token: nothing reaches the event feed
