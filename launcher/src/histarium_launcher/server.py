"""Unix-socket front end: framing, size and time limits, peer checks. No Docker logic here.

One connection carries one exchange (``shared_data/launcher.py``): the client
sends one JSON object (at most ``LAUNCHER_MAX_MESSAGE_BYTES`` bytes, the
terminating newline not counted) and gets one ``LauncherResponse`` line back.

- The socket is created mode 0660 with the control-plane group; access is
  granted by file permissions. On Linux the peer's pid/uid/gid
  (``SO_PEERCRED``) are logged; peer uid 0 is refused unless
  ``allow_root_peer`` is set, and ``allowed_peer_uids``, if configured, is
  enforced.
- ``thaw`` (the operator's Resume after a freeze) is accepted only when
  ``SO_PEERCRED`` says the peer is the operator container's uid
  (``operator_uid``); any other peer, or a platform without ``SO_PEERCRED``,
  gets ``peer_not_allowed`` and nothing is touched.
- A request must arrive within ``REQUEST_READ_TIMEOUT``; an oversized,
  malformed, incomplete or late request gets ``invalid_request``. The
  rejected bytes are never logged or echoed.
- Every connection is read and parsed before any limit applies, so idle
  connections can delay nothing beyond their own read timeout. At most
  ``MAX_LIFECYCLE_EXCHANGES`` start/stop/status exchanges run at once; extra
  ones get ``busy``. ``freeze`` and ``kill`` are never capped.
- A client that disconnects after sending a valid request does not abort the
  action: it runs to completion (a half-done start or kill is worse than an
  unread answer) and the undeliverable response is logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import socket
import stat
import struct
from pathlib import Path

from shared_data.launcher import (
    LAUNCHER_MAX_MESSAGE_BYTES,
    REASON_MESSAGES,
    LauncherAction,
    LauncherReason,
    LauncherResponse,
    SandboxState,
    parse_launcher_request,
    refusal,
)

from .actions import Launcher

logger = logging.getLogger(__name__)

REQUEST_READ_TIMEOUT = 5.0
RESPONSE_WRITE_TIMEOUT = 5.0
MAX_LIFECYCLE_EXCHANGES = 32
SECURITY_ACTIONS = frozenset({LauncherAction.FREEZE, LauncherAction.KILL})
SOCKET_MODE = 0o660


class SocketPathError(RuntimeError):
    """Something other than a stale socket occupies the socket path."""


def bind_socket(path: Path, gid: int) -> socket.socket:
    """Bind a listening Unix socket at *path* (mode 0660, group *gid*), replacing a stale socket."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(st.st_mode):
            raise SocketPathError(f"{path} exists and is not a socket")
        os.unlink(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        sock.bind(os.fspath(path))
    except BaseException:
        sock.close()
        raise
    finally:
        os.umask(old_umask)
    os.chown(path, -1, gid)
    os.chmod(path, SOCKET_MODE)
    sock.setblocking(False)
    return sock


def peer_credentials(writer: asyncio.StreamWriter) -> tuple[int, int, int] | None:
    """(pid, uid, gid) of the connected peer, or None where ``SO_PEERCRED`` is unavailable."""
    option = getattr(socket, "SO_PEERCRED", None)
    sock = writer.get_extra_info("socket")
    if option is None or sock is None:
        return None
    raw = sock.getsockopt(socket.SOL_SOCKET, option, struct.calcsize("iII"))
    pid, uid, gid = struct.unpack("iII", raw)  # struct ucred: pid_t, uid_t, gid_t
    return pid, uid, gid


def _invalid() -> LauncherResponse:
    return LauncherResponse(
        action=None, sandbox=None, ok=False, state=SandboxState.UNKNOWN, reason=LauncherReason.INVALID_REQUEST,
        message=REASON_MESSAGES[LauncherReason.INVALID_REQUEST],
    )


class LauncherServer:
    def __init__(
        self,
        launcher: Launcher,
        *,
        operator_uid: int,
        allowed_peer_uids: tuple[int, ...] = (),
        allow_root_peer: bool = False,
        read_timeout: float = REQUEST_READ_TIMEOUT,
        max_lifecycle_exchanges: int = MAX_LIFECYCLE_EXCHANGES,
    ) -> None:
        self._launcher = launcher
        self._allowed_uids = frozenset(allowed_peer_uids)
        self._operator_uid = operator_uid
        self._allow_root_peer = allow_root_peer
        self._read_timeout = read_timeout
        self._max_lifecycle = max_lifecycle_exchanges
        self._lifecycle_active = 0
        self._server: asyncio.Server | None = None

    async def start(self, sock: socket.socket) -> None:
        self._server = await asyncio.start_unix_server(
            self._handle, sock=sock, limit=LAUNCHER_MAX_MESSAGE_BYTES + 1
        )

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._exchange(reader, writer)
        except Exception:
            logger.exception("unexpected error handling a connection")
        finally:
            await _close(writer)

    async def _exchange(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = peer_credentials(writer)
        peer_fields = {"peer_pid": peer[0], "peer_uid": peer[1], "peer_gid": peer[2]} if peer else {}
        if peer is not None and peer[1] == 0 and not self._allow_root_peer:
            logger.warning("peer uid 0 refused (allow_root_peer is false); closing", extra=peer_fields)
            return
        if self._allowed_uids and (peer is None or peer[1] not in self._allowed_uids):
            logger.warning("peer uid not allowed; closing", extra=peer_fields)
            return
        reason: str | None = None
        try:
            line = await asyncio.wait_for(reader.readuntil(b"\n"), self._read_timeout)
        except asyncio.LimitOverrunError:
            reason = "oversized"
        except asyncio.IncompleteReadError:
            reason = "incomplete"
        except TimeoutError:
            reason = "timeout"
        if reason is not None:
            logger.warning("invalid request", extra={"reason": reason, **peer_fields})
            await self._reply(writer, _invalid())
            return
        try:
            request = parse_launcher_request(line[:-1])
        except ValueError:
            logger.warning("invalid request", extra={"reason": "malformed", **peer_fields})
            await self._reply(writer, _invalid())
            return
        logger.info("request", extra={"action": request.action.value, "sandbox": request.sandbox, **peer_fields})
        if request.action is LauncherAction.THAW and (peer is None or peer[1] != self._operator_uid):
            logger.warning("thaw refused: the peer is not the operator container", extra={"sandbox": request.sandbox,
                                                                                          **peer_fields})  # fmt: skip
            await self._reply(writer, refusal(request.action, request.sandbox, SandboxState.UNKNOWN,
                                              LauncherReason.PEER_NOT_ALLOWED))  # fmt: skip
            return
        capped = request.action not in SECURITY_ACTIONS
        if capped and self._lifecycle_active >= self._max_lifecycle:
            logger.warning("too many concurrent lifecycle exchanges", extra={"action": request.action.value})
            busy = refusal(request.action, request.sandbox, SandboxState.UNKNOWN, LauncherReason.BUSY)
            await self._reply(writer, busy)
            return
        if capped:
            self._lifecycle_active += 1
        try:
            response = await self._launcher.handle(request)
        finally:
            if capped:
                self._lifecycle_active -= 1
        if not await self._reply(writer, response):
            logger.warning("client went away before the response; action completed",
                           extra={"action": request.action.value, "sandbox": request.sandbox})  # fmt: skip

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, response: LauncherResponse) -> bool:
        try:
            writer.write(response.model_dump_json().encode() + b"\n")
            await asyncio.wait_for(writer.drain(), RESPONSE_WRITE_TIMEOUT)
        except (ConnectionError, TimeoutError, OSError):
            return False
        return True


async def _close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(ConnectionError, OSError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), 1.0)
