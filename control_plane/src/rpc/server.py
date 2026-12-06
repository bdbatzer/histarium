"""The operator's RPC socket: the only way the proxy gets anything done (``shared_data/control_plane_rpc.py``).

``RpcServer`` listens on ``<shared_dir>/operator.sock`` (mode 0660; the directory is the operator's, setgid
``histarium-proxy``, and read-only in the proxy container). Per connection:

1. The peer's uid must be the proxy's (``[uids] proxy``); anything else is closed at once and logged. A
   process in the operator container itself (same uid as the server) is refused too.
2. One frame within ``REQUEST_TIMEOUT``: at most ``RPC_SMALL_FRAME_BYTES``, or for ``record_exchange``'s envelope
   ``ENVELOPE_MAX_BYTES``. The envelope is admitted or refused (``RecordSink.admit``: its sandbox's rate limit, a
   live session, room in the recorder's queue charged at its real cost), answered ``Proceed``, and only then are
   its blobs read: raw length-prefixed frames, hashed while they are read and checked against the envelope, never
   JSON-parsed (``shared_data/control_plane_rpc.py``). One exchange is taken at a time; another meanwhile is
   refused at once (``unavailable``), never queued. What a parse can cost is bounded by the envelope's size,
   whatever its shape (review N1).
   Every invalid frame (too large, not valid, a blob that is not what the envelope said) is counted before any
   further work: while ``INVALID_LIMIT`` were seen in ``INVALID_WINDOW`` seconds, bulk frames are refused unread
   (stops are always served), and the first time the limit is reached ``on_malformed`` raises one security event
   (a healthy proxy never sends one; review N1).
3. Strict parsing (``parse_rpc_request``; every list and string bounded); an invalid request gets
   ``RpcError("invalid_request")``.
4. Admission by class: ``cut_off`` and ``ack_cutoff`` are always served (they end connections and stops);
   holds share ``MAX_HOLDS`` slots and everything else ``MAX_ORDINARY``, so long holds can never starve a stop
   (review L7). At most ``MAX_CONNECTIONS`` connections are open at once.
5. The handler (``service.OperatorRpc``) answers; ``hold`` lasts until the operator decides, and the proxy
   closing the connection cancels the held request (``gone``).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import shutil
import stat
import time
from collections import deque
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, ValidationError
from shared_data.control_plane_rpc import (
    ENVELOPE_MAX_BYTES,
    RPC_SMALL_FRAME_BYTES,
    AckCutoff,
    CutOff,
    Done,
    Hold,
    Proceed,
    RecordExchange,
    RpcError,
    parse_rpc_request,
)

from .framing import LENGTH, encode_frame, writer_peer_uid

logger = logging.getLogger(__name__)

REQUEST_TIMEOUT = 10.0
BLOBS_TIMEOUT = 60.0  # to read all of an admitted exchange's blobs
BLOB_CHUNK = 64 * 1024
RECORD_SLOT_WAIT = 2.0  # seconds an envelope may wait for the one at work
RECORD_SLOT_WAITERS = 4  # envelopes that may wait at once (each holds its parsed envelope meanwhile)
MAX_CONNECTIONS = 1024
MAX_HOLDS = 128
MAX_ORDINARY = 256
INVALID_LIMIT = 10  # invalid frames in INVALID_WINDOW before bulk frames are refused unread (and an alarm)
INVALID_WINDOW = 60.0
SOCKET_MODE = 0o660

Handler = Callable[[BaseModel, asyncio.Event], Awaitable[BaseModel]]  # request, the caller gone
Malformed = Callable[[str], Awaitable[None]]


class RecordSink(Protocol):
    """Where ``record_exchange`` goes (``service.OperatorRpc``): admitted before its blobs are read, then delivered."""

    async def admit(self, request: RecordExchange, envelope_size: int) -> Any: ...  # a reservation, or an RpcError

    async def deliver(self, reservation: Any, blobs: list[bytes]) -> BaseModel: ...

    def release(self, reservation: Any) -> None: ...


class _Invalid(Exception):
    """A frame that is not what the protocol allows (counted; answered ``invalid_request``)."""


class RecordInvalid(_Invalid):
    """``RecordSink.admit``: an envelope that breaks the protocol (a part out of order, of another exchange)."""


def bind_unix_socket_path(path: Path) -> None:
    """Clear *path* before binding: a stale socket, or anything planted there (file, symlink, directory).

    The directory is this process's own (the RPC socket's is the operator's, the relay's the proxy's), so whatever
    is in the way goes, logged, instead of the service failing to start on every restart. A symlink is removed,
    never followed.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        logger.warning("removing a directory where the socket %s belongs", path)
        shutil.rmtree(path)
        return
    if not stat.S_ISSOCK(st.st_mode):
        logger.warning("removing a non-socket where the socket %s belongs", path)
    path.unlink()


class RpcServer:
    def __init__(self, path: Path, *, client_uid: int, handler: Handler, records: RecordSink | None = None,
                 on_malformed: Malformed | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:  # fmt: skip
        self.path = path
        self._client_uid = client_uid
        self._handler = handler
        self._records = records
        self._on_malformed = on_malformed
        self._clock = clock
        self._server: asyncio.Server | None = None
        self._slots = asyncio.Semaphore(MAX_CONNECTIONS)
        self._record_slot = asyncio.Semaphore(1)
        self._record_waiters = 0
        self._holds = asyncio.Semaphore(MAX_HOLDS)
        self._ordinary = asyncio.Semaphore(MAX_ORDINARY)
        self._invalid: deque[float] = deque()
        self._alarmed = False
        self.refused_peers = 0
        self.invalid_frames = 0

    async def start(self) -> None:
        bind_unix_socket_path(self.path)
        self._server = await asyncio.start_unix_server(self._serve, path=str(self.path), limit=64 * 1024)
        os.chmod(self.path, SOCKET_MODE)
        logger.info("operator RPC listening on %s (proxy uid %d only)", self.path, self._client_uid)

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        uid = writer_peer_uid(writer)
        if uid != self._client_uid:
            self.refused_peers += 1
            logger.warning("operator RPC: refused a connection from uid %s (only the proxy's uid %d may connect)",
                           uid, self._client_uid)  # fmt: skip
            writer.close()
            return
        if self._slots.locked():
            await self._reply(writer, RpcError(error="unavailable", detail="too many connections"))
            return
        async with self._slots:
            try:
                await self._exchange(reader, writer)
            except (ConnectionError, asyncio.IncompleteReadError):
                pass
            except Exception:
                logger.exception("operator RPC handler failed")
                with contextlib.suppress(Exception):
                    await self._reply(writer, RpcError(error="unavailable", detail="internal error"))
            finally:
                writer.close()

    def _invalid_recently(self) -> int:
        cutoff = self._clock() - INVALID_WINDOW
        while self._invalid and self._invalid[0] <= cutoff:
            self._invalid.popleft()
        if not self._invalid:
            self._alarmed = False  # a quiet window ends the outage: a new one raises a new alarm
        return len(self._invalid)

    async def _count_invalid(self, writer: asyncio.StreamWriter, detail: str) -> None:
        """Charge an invalid frame before anything else, answer it, and raise the alarm once per outage."""
        self.invalid_frames += 1
        self._invalid_recently()
        self._invalid.append(self._clock())
        logger.warning("operator RPC: invalid frame from the proxy: %s", detail)
        await self._reply(writer, RpcError(error="invalid_request", detail=detail[:200]))
        if len(self._invalid) >= INVALID_LIMIT and not self._alarmed:
            self._alarmed = True
            if self._on_malformed is not None:
                await self._on_malformed(f"{len(self._invalid)} invalid frames in {int(INVALID_WINDOW)} s ({detail})")

    async def _exchange(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT):
                (size,) = LENGTH.unpack(await reader.readexactly(LENGTH.size))
                if size > ENVELOPE_MAX_BYTES:
                    raise _Invalid("frame too large")
                if size > RPC_SMALL_FRAME_BYTES and self._invalid_recently() >= INVALID_LIMIT:
                    await self._reply(writer, RpcError(error="unavailable", detail="too many invalid frames"))
                    return
                raw = await reader.readexactly(size)
            try:
                request = parse_rpc_request(raw)
            except ValidationError:
                raise _Invalid("request did not validate") from None
            del raw
            if size > RPC_SMALL_FRAME_BYTES and not isinstance(request, RecordExchange):
                raise _Invalid("frame too large for this method")
        except _Invalid as exc:
            await self._count_invalid(writer, str(exc))
            return
        except (TimeoutError, asyncio.IncompleteReadError):
            await self._reply(writer, RpcError(error="invalid_request", detail="timeout or truncated frame"))
            return
        if isinstance(request, RecordExchange):
            await self._record(reader, writer, request, size)
            return
        await self._answer(reader, writer, request, size)

    async def _record(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, request: RecordExchange,
                      size: int) -> None:  # fmt: skip
        """Admit the envelope, then read its blobs as raw bytes (hashed as they arrive), then deliver."""
        if self._records is None:
            await self._reply(writer, RpcError(error="refused", detail="nothing records exchanges here"))
            return
        # One envelope at a time; a few may wait a moment for their turn (review 7: several busy sandboxes take
        # turns instead of racing each other's retries), more are refused at once.
        if self._record_slot.locked() and self._record_waiters >= RECORD_SLOT_WAITERS:
            await self._reply(writer, RpcError(error="unavailable", detail="another exchange is in progress"))
            return
        self._record_waiters += 1
        try:
            async with asyncio.timeout(RECORD_SLOT_WAIT):
                await self._record_slot.acquire()
        except TimeoutError:
            await self._reply(writer, RpcError(error="unavailable", detail="another exchange is in progress"))
            return
        finally:
            self._record_waiters -= 1
        try:
            await self._record_in_slot(reader, writer, request, size)
        finally:
            self._record_slot.release()

    async def _record_in_slot(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                              request: RecordExchange, size: int) -> None:  # fmt: skip
        assert self._records is not None
        try:
            reservation = await self._records.admit(request, size)
        except RecordInvalid as exc:
            await self._count_invalid(writer, str(exc))
            return
        if isinstance(reservation, (RpcError, Done)):  # refused, or nothing to record into
            await self._reply(writer, reservation)
            return
        delivered = False
        try:
            await self._reply(writer, Proceed())
            try:
                async with asyncio.timeout(BLOBS_TIMEOUT):
                    blobs = [await self._read_blob(reader, ref.sha256, ref.size) for ref in request.blobs]
            except _Invalid as exc:
                await self._count_invalid(writer, str(exc))
                return
            except (TimeoutError, asyncio.IncompleteReadError):  # a stall mid-blob is invalid too (review L-c)
                await self._count_invalid(writer, "blobs timed out or were cut short")
                return
            delivered = True  # from here the sink owns the reservation, and releases it on every failure
            try:
                reply = await self._records.deliver(reservation, blobs)
            except Exception:
                logger.exception("operator RPC: an admitted exchange could not be queued for the recorder")
                reply = RpcError(error="unavailable", detail="the exchange could not be queued")
        finally:
            if not delivered:
                self._records.release(reservation)
        await self._reply(writer, reply)

    @staticmethod
    async def _read_blob(reader: asyncio.StreamReader, sha256: str, size: int) -> bytes:
        (length,) = LENGTH.unpack(await reader.readexactly(LENGTH.size))
        if length != size:
            raise _Invalid("a blob is not as long as the envelope says")
        digest = hashlib.sha256()
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            chunk = await reader.readexactly(min(BLOB_CHUNK, remaining))
            digest.update(chunk)
            chunks.append(chunk)
            remaining -= len(chunk)
        if digest.hexdigest() != sha256:
            raise _Invalid("a blob does not hash to what the envelope says")
        return b"".join(chunks)

    async def _answer(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, request: BaseModel,
                      size: int) -> None:  # fmt: skip
        if isinstance(request, (CutOff, AckCutoff)):
            await self._reply(writer, await self._handler(request, asyncio.Event()))
            return
        slots = self._holds if isinstance(request, Hold) else self._ordinary
        if slots.locked():
            await self._reply(writer, RpcError(error="unavailable", detail="too many requests of this kind"))
            return
        async with slots:
            gone = asyncio.Event()
            watcher = asyncio.create_task(self._watch_eof(reader, gone)) if isinstance(request, Hold) else None
            try:
                reply = await self._handler(request, gone)
            finally:
                if watcher is not None:
                    watcher.cancel()
        await self._reply(writer, reply)

    @staticmethod
    async def _watch_eof(reader: asyncio.StreamReader, gone: asyncio.Event) -> None:
        with contextlib.suppress(ConnectionError):
            await reader.read(1)  # the proxy sends nothing more; EOF (or data) means it gave up
        gone.set()

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, reply: BaseModel) -> None:
        writer.write(encode_frame(reply.model_dump_json().encode()))
        with contextlib.suppress(ConnectionError):
            await writer.drain()
