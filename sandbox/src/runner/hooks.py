"""Per-session hook endpoint: a Unix socket that turns ``histarium-hook`` messages into ``HookEventReport``s.

The socket lives in the session's runner-only directory, so the event is bound
to the session that owns the socket, never to anything the message says. The
runner stamps ``seq`` and ``reported_at`` itself. Hook content is hostile input:
it is size-bounded, strictly validated and reduced to a few display fields, and
it never changes what the runner does.

As defense in depth (not a security control: every process in the sandbox
shares one uid and one trust domain), a connection is accepted only from a
process in the harness's PTY session, or, on Linux, a descendant of the
harness. That stops a process from another session forging this session's
events just by connecting to its socket.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import struct
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from pydantic import TypeAdapter, ValidationError
from shared_data.sessions import (
    HOOK_PAYLOAD_MAX_VALUE_LENGTH,
    HOOK_PROMPT_MAX_CHARS,
    HarnessAgentId,
    HookEventKind,
    HookEventReport,
    clean_display_text,
)

logger = logging.getLogger(__name__)

HOOK_MESSAGE_MAX_BYTES = 32 * 1024
HOOK_READ_TIMEOUT_SECONDS = 2.0
HOOK_MAX_CONCURRENT_CONNECTIONS = 8
_MAX_ANCESTRY_DEPTH = 64

# Fields copied from the helper's message into the report payload.
_PAYLOAD_FIELDS = ("hook_event_name", "notification_type", "message", "agent_type")

_AGENT_ID_ADAPTER: TypeAdapter[str] = TypeAdapter(HarnessAgentId)

_SOL_LOCAL = 0  # macOS
_LOCAL_PEERPID = 0x002  # macOS


def peer_pid(sock: socket.socket) -> int | None:
    """The connecting process's pid, from the kernel (never from the message)."""
    try:
        if sys.platform == "linux":
            creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, _uid, _gid = struct.unpack("3i", creds)
            return pid or None
        if sys.platform == "darwin":
            return struct.unpack("i", sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERPID, 4))[0] or None
    except OSError:
        return None
    return None


def proc_stat(pid: int) -> tuple[int, int, int] | None:
    """Linux: (ppid, pgrp, session) of *pid* from /proc, or None (avoids getsid(2), absent from tight seccomp lists)."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    # Fields after the parenthesised command name: state ppid pgrp session ...
    fields = stat[stat.rfind(")") + 2 :].split()
    if len(fields) < 4:
        return None
    return int(fields[1]), int(fields[2]), int(fields[3])


def _session_of(pid: int) -> int | None:
    if sys.platform == "linux":
        stat = proc_stat(pid)
        return stat[2] if stat is not None else None
    try:
        return os.getsid(pid)
    except OSError:
        return None


def pid_in_session(pid: int, session_leader: int) -> bool:
    """True if *pid* is in the PTY session led by *session_leader*, or (Linux) descends from it."""
    if _session_of(pid) == session_leader:
        return True
    if sys.platform != "linux":
        return False
    current = pid
    for _ in range(_MAX_ANCESTRY_DEPTH):
        stat = proc_stat(current)
        if stat is None or stat[0] <= 1:
            return False
        current = stat[0]
        if current == session_leader:
            return True
    return False


def parse_hook_message(raw: bytes, *, session_id: str, seq: int) -> HookEventReport | None:
    """Build a report from one helper message, or return None if it is invalid."""
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    try:
        kind = HookEventKind(data.get("kind"))
    except ValueError:
        return None
    payload: dict[str, str] = {}
    for key in _PAYLOAD_FIELDS:
        value = data.get(key)
        if isinstance(value, str):
            payload[key] = value[:HOOK_PAYLOAD_MAX_VALUE_LENGTH]
    prompt = data.get("prompt")
    if kind is HookEventKind.PROMPT_SUBMITTED and isinstance(prompt, str):
        # The helper already cleaned it, but it runs inside the session: clean and bound it again.
        cleaned = clean_display_text(prompt[: HOOK_MESSAGE_MAX_BYTES], HOOK_PROMPT_MAX_CHARS)
        if cleaned:
            payload["prompt"] = cleaned
    agent_id = data.get("agent_id")
    try:
        return HookEventReport(
            type="hook_event",
            session_id=session_id,
            seq=seq,
            kind=kind,
            reported_at=datetime.now(timezone.utc),
            harness_agent_id=_valid_agent_id(agent_id),
            payload=payload,
        )
    except ValidationError:
        return None


def _valid_agent_id(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return _AGENT_ID_ADAPTER.validate_python(value)
    except ValidationError:
        return None


class HookEndpoint:
    """The Unix-socket server for one session's hook events."""

    def __init__(
        self,
        *,
        path: Path,
        session_id: str,
        session_leader: Callable[[], int | None],
        emit: Callable[[bytes], HookEventReport | None],
    ) -> None:
        self._path = path
        self._session_id = session_id
        self._session_leader = session_leader
        self._emit = emit  # builds the report with the next seq and publishes it
        self._server: asyncio.AbstractServer | None = None
        self._slots = asyncio.Semaphore(HOOK_MAX_CONCURRENT_CONNECTIONS)

    async def start(self) -> None:
        self._server = await asyncio.start_unix_server(self._handle, path=str(self._path))
        os.chmod(self._path, 0o600)

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._slots.locked():
            writer.close()
            return
        async with self._slots:
            try:
                await self._serve(reader, writer)
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        leader = self._session_leader()
        pid = peer_pid(sock) if sock is not None else None
        if leader is None or pid is None or not pid_in_session(pid, leader):
            logger.info("session %s: hook connection from outside the session rejected", self._session_id)
            return
        raw = await asyncio.wait_for(reader.read(HOOK_MESSAGE_MAX_BYTES + 1), HOOK_READ_TIMEOUT_SECONDS)
        while raw and not raw.endswith(b"\n") and len(raw) <= HOOK_MESSAGE_MAX_BYTES:
            more = await asyncio.wait_for(reader.read(HOOK_MESSAGE_MAX_BYTES + 1 - len(raw)), HOOK_READ_TIMEOUT_SECONDS)
            if not more:
                break
            raw += more
        if not raw or len(raw) > HOOK_MESSAGE_MAX_BYTES:
            return
        if self._emit(raw) is not None:
            writer.write(b"ok\n")
            await writer.drain()
