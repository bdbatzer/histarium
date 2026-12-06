"""Review N1, B1, B2, L-a: what hostile and maximal ``record_exchange`` traffic costs the operator, measured.

The operator's RPC server runs alone in a fresh process per shape (``hostile_frame_probe.py``), with the real
admission, cost accounting, part sequences, ``assemble`` and recorder; this test builds the frames in its own
process and sends them, so the server process's peak-RSS growth is its own work only. The event-loop gap comes
from a 2 ms ticker in the server process. Shapes a JSON parser amplifies go at the envelope's size limit and must
be refused cheaply; shapes the cost formula once missed (one blob named by every item, a request of tiny blocks)
must be charged for what they hold; the largest exchanges one sandbox may record must be recorded within it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from conftest import socket_dir
from shared_data.common import Harness
from shared_data.control_plane_rpc import (
    ENVELOPE_MAX_BYTES,
    ITEMS_MAX,
    BlobRef,
    ParsedItem,
    ParsedRequest,
    RecordExchange,
    encode_envelope,
)

from src.rpc.client import RpcClient, RpcRefused, RpcUnavailable
from src.rpc.framing import LENGTH, encode_frame
from src.sandbox_facing.recording import Exchange, encode_exchange

ROOT = Path(__file__).resolve().parents[1]
EXCHANGE = "e" * 32
HEAD = ('{"method": "record_exchange", "exchange_id": "' + EXCHANGE + '", "sandbox": "alpha", "session_id": '
        '"session-0001", "harness": "claude-code", "request_at": "2026-12-02T10:00:00Z", "request": {"model": "m", '
        '"tool_names": "", "first_text_sha256": "' + "0" * 64 + '", "items": [{"kind": "text", "text": ')  # fmt: skip
TAIL = "}]}}"


def _filled(unit: str) -> bytes:
    room = ENVELOPE_MAX_BYTES - len(HEAD) - len(TAIL) - 2
    return (HEAD + "[" + ",".join([unit] * (room // (len(unit) + 1))) + "]" + TAIL).encode()


def _nested() -> bytes:
    room = ENVELOPE_MAX_BYTES - len(HEAD) - len(TAIL)
    depth = room // 4
    return (HEAD + "[" * depth + ",".join(['"a"'] * ((room - depth) // 4)) + TAIL).encode()[:ENVELOPE_MAX_BYTES]


def _items_of(item: str) -> bytes:
    """A request and a response of as many copies of *item* as fit the envelope."""
    room = (ENVELOPE_MAX_BYTES - 400) // 2
    items = ",".join([item] * (room // (len(item) + 1)))
    return ('{"method": "record_exchange", "exchange_id": "' + EXCHANGE + '", "sandbox": "alpha", "session_id": '
            '"session-0001", "harness": "claude-code", "request_at": "2026-12-02T10:00:00Z", "request": {"model": '
            '"m", "tool_names": "", "first_text_sha256": "' + "0" * 64 + '", "items": [' + items + ']}, "response": '
            '{"model": "m", "items": [' + items + "]}}").encode()  # fmt: skip


def _shared_blob(blob_bytes: int, refs: int) -> list[tuple[bytes, list[bytes]]]:
    """*refs* items all naming one blob that starts with an astral character (review B1)."""
    text = "\U0001f600" + "a" * (blob_bytes - 4)
    raw = text.encode()
    items = tuple(ParsedItem(kind="text", role="user", text=0) for _ in range(refs))
    request = ParsedRequest(model="m", items=items, tool_names="Bash", first_text_sha256="0" * 64)
    exchange = RecordExchange(exchange_id=os.urandom(16).hex(), sandbox="alpha", session_id="session-0001",
                              harness=Harness.CLAUDE_CODE, request_at=datetime.now(UTC), request=request,
                              blobs=(BlobRef(sha256=hashlib.sha256(raw).hexdigest(), size=len(raw)),))  # fmt: skip
    return [(encode_envelope(exchange), [raw])]


def _honest(messages: list[dict[str, Any]]) -> list[tuple[bytes, list[bytes]]]:
    """What the honest proxy sends for a request of these messages."""
    body = json.dumps({"model": "claude-test", "tools": [{"name": "Bash"}], "messages": messages}).encode()
    exchange = Exchange(sandbox="alpha", session_id="session-0001", harness=Harness.CLAUDE_CODE,
                        provider="anthropic", request_body=body, request_at=datetime.now(UTC))  # fmt: skip
    encoded = encode_exchange(exchange, lambda text: text)
    assert encoded is not None
    return encoded[1]


def _blocks(count: int) -> list[tuple[bytes, list[bytes]]]:
    return _honest([{"role": "user", "content": [{"type": "text", "text": "x"} for _ in range(count)]}])


def _texts(count: int, size: int, char: str = "t") -> list[tuple[bytes, list[bytes]]]:
    return _honest([{"role": "user" if n % 2 == 0 else "assistant", "content": f"{n} " + char * size}
                    for n in range(count)])  # fmt: skip


def _unreferenced(parts: int) -> list[tuple[bytes, list[bytes]]]:
    """Fifth review, blocker 1: envelopes whose 2 x 12 MiB blobs nothing refers to (held, never charged)."""
    from shared_data.control_plane_rpc import BLOB_MAX_BYTES, SequenceTotals

    exchange_id = os.urandom(16).hex()
    blobs = [os.urandom(BLOB_MAX_BYTES), os.urandom(BLOB_MAX_BYTES)]
    refs = tuple(BlobRef(sha256=hashlib.sha256(b).hexdigest(), size=len(b)) for b in blobs)
    totals = SequenceTotals(items=parts, envelope_bytes=parts * 4096, content_bytes=0) if parts > 1 else None
    request = ParsedRequest.model_construct(model="m", items=(), tool_names="", first_text_sha256="0" * 64,
                                            stream_hint=None, last_items=0, thread=None)  # fmt: skip
    frames = []
    for part in range(min(parts, 4)):
        exchange = RecordExchange.model_construct(  # unvalidated: what a compromised proxy could send
            method="record_exchange", exchange_id=exchange_id, part=part, parts=parts, totals=totals,
            sandbox="alpha", session_id="session-0001", harness=Harness.CLAUDE_CODE, request_at=datetime.now(UTC),
            response_at=None, request=request, response=None, blobs=refs,
        )  # fmt: skip
        frames.append((exchange.model_dump_json(exclude_defaults=True).encode(), blobs))
    return frames


RAW = "raw"
Frames = list[tuple[bytes, list[bytes]]]
# name: (frames, peak RSS growth limit in MiB, longest loop gap in s, what must happen)
SHAPES: dict[str, tuple[Callable[[], bytes | Frames], int, float, str]] = {
    "empty_objects": (lambda: _filled("{}"), 96, 0.15, "invalid"),
    "ones": (lambda: _filled("1"), 96, 0.15, "invalid"),
    "empty_strings": (lambda: _filled('""'), 96, 0.15, "invalid"),
    "nulls": (lambda: _filled("null"), 96, 0.15, "invalid"),
    "nested_then_strings": (_nested, 96, 0.15, "invalid"),
    "empty_items": (lambda: _items_of("{}"), 96, 0.15, "invalid"),  # review L-a
    "minimal_items": (lambda: _items_of('{"kind": "text"}'), 96, 0.15, "invalid"),
    "one_blob_named_by_every_item": (lambda: _shared_blob(16 * 1024, ITEMS_MAX), 64, 0.15, "gap"),  # review B1
    "one_small_blob_named_by_every_item": (lambda: _shared_blob(2 * 1024, ITEMS_MAX), 96, 0.15, "recorded"),
    "40000_one_char_blocks": (lambda: _blocks(40_000), 192, 0.25, "recorded"),  # review B2: within one share
    "80000_one_char_blocks": (lambda: _blocks(80_000), 96, 0.15, "gap"),  # beyond one share: refused at part 0
    "full_share_in_parts": (lambda: _texts(4000, 2500), 192, 0.25, "recorded"),
    "astral_text_8mib": (lambda: _texts(2, 1024 * 1024, "\U0001f600"), 192, 0.25, "recorded"),
    "unreferenced_blobs": (lambda: _unreferenced(1), 32, 0.15, "invalid record"),  # fifth review, blocker 1
    "4096_parts_of_unreferenced_blobs": (lambda: _unreferenced(4096), 32, 0.15, "invalid record"),
}


async def _send(path: Path, frames: bytes | Frames) -> str:
    """Send the shape; what the server made of it: invalid, refused, or every part accepted."""
    if isinstance(frames, bytes):
        reader, writer = await asyncio.open_unix_connection(str(path))
        writer.write(encode_frame(frames))
        await writer.drain()
        size = LENGTH.unpack(await reader.readexactly(4))[0]
        answer = await reader.readexactly(size)
        writer.close()
        return "invalid" if b"invalid_request" in answer else answer.decode()
    client = RpcClient(path, server_uid=os.getuid(), timeout=60)
    try:
        for envelope, blobs in frames:
            await client.record(envelope, blobs, timeout=120)
    except RpcRefused as exc:
        return f"refused: {exc}"
    except RpcUnavailable as exc:
        return f"unavailable: {exc}"
    return "accepted"


@pytest.mark.parametrize("shape", list(SHAPES))
def test_hostile_and_maximal_exchanges_cost_bounded_memory_and_loop_time(shape: str, tmp_path: Path) -> None:
    build, memory, gap, expected = SHAPES[shape]
    frames = build()
    path = socket_dir(tmp_path) / "rpc.sock"
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), str(ROOT.parent), str(ROOT / "tests")])}
    server = subprocess.Popen([sys.executable, str(ROOT / "tests" / "hostile_frame_probe.py"), str(path),
                               str(tmp_path / "state")], cwd=ROOT, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True)  # fmt: skip
    try:
        assert server.stdout is not None and server.stdin is not None
        assert server.stdout.readline().strip() == "ready"
        outcome = asyncio.run(_send(path, frames))
        server.stdin.write("measure\n")
        server.stdin.flush()
        result = json.loads(server.stdout.readline())
    finally:
        server.kill()
        server.wait()
    print(f"{shape}: {outcome[:60]} {result}")
    if expected == "invalid":
        assert outcome == "invalid" and result["invalid_frames"] == 1
    elif expected == "invalid record":  # refused at the envelope: its blobs are never read, nothing is held
        assert outcome.startswith("refused: invalid_request") and result["invalid_frames"] == 1
    elif expected == "gap":
        assert outcome.startswith("refused") and "too large to record" in outcome
        assert len(result["gaps"]) == 1  # in the sandbox's feed and run timeline
    else:
        assert outcome == "accepted" and result["gaps"] == []
    assert result["queued_bytes"] == 0  # nothing stays reserved
    assert result["rss_mib"] < memory, result
    assert result["max_gap"] < gap, result
