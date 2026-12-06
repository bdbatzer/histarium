"""The proxy's side of the operator RPC: one connection per call, the server's uid checked before sending."""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

from pydantic import BaseModel, ValidationError
from shared_data.control_plane_rpc import RPC_SMALL_FRAME_BYTES, Done, Hold, HoldDone, Proceed, RpcError

from .framing import LENGTH, FrameError, encode_frame, read_frame, writer_peer_uid

DEFAULT_TIMEOUT = 5.0


class RpcUnavailable(RuntimeError):
    """The operator could not be reached, is not who it should be, or did not answer in time."""


class RpcRefused(RuntimeError):
    """The operator answered with an error (``RpcError``)."""

    def __init__(self, error: RpcError) -> None:
        super().__init__(f"{error.error}: {error.detail}")
        self.error = error


class RpcClient:
    def __init__(self, path: Path, *, server_uid: int, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.path = path
        self._server_uid = server_uid
        self._timeout = timeout

    async def _connect(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            reader, writer = await asyncio.open_unix_connection(str(self.path), limit=64 * 1024)
        except OSError as exc:
            raise RpcUnavailable(f"cannot connect to the operator: {exc.strerror or exc}") from None
        uid = writer_peer_uid(writer)
        if uid != self._server_uid:
            writer.close()
            raise RpcUnavailable(f"the RPC socket belongs to uid {uid}, not the operator's ({self._server_uid})")
        return reader, writer

    @staticmethod
    def _parse[R: BaseModel](raw: bytes, reply: type[R]) -> R:
        try:
            return reply.model_validate_json(raw)
        except ValidationError:
            pass
        try:
            error = RpcError.model_validate_json(raw)
        except ValidationError:
            raise RpcUnavailable("the operator sent an invalid reply") from None
        raise RpcRefused(error)

    async def call[R: BaseModel](
        self, request: BaseModel | bytes, reply: type[R], *, timeout: float | None = None
    ) -> R:
        data = request if isinstance(request, bytes) else request.model_dump_json().encode()
        try:
            async with asyncio.timeout(timeout or self._timeout):
                reader, writer = await self._connect()
                try:
                    writer.write(encode_frame(data))
                    await writer.drain()
                    raw = await read_frame(reader, RPC_SMALL_FRAME_BYTES)
                finally:
                    writer.close()
        except TimeoutError:
            raise RpcUnavailable("the operator did not answer in time") from None
        except (FrameError, ConnectionError) as exc:
            raise RpcUnavailable(f"the operator connection failed: {exc}") from None
        return self._parse(raw, reply)

    async def record(self, envelope: bytes, blobs: list[bytes], *, timeout: float) -> bool:
        """``record_exchange``: the envelope, the operator's go-ahead (``Proceed``), the blobs as raw frames, then
        the answer: True. False when the operator has nothing to record it into (no live run): send nothing more
        of that exchange. Raises ``RpcRefused`` when the operator refuses at either step."""
        try:
            async with asyncio.timeout(timeout):
                reader, writer = await self._connect()
                try:
                    writer.write(encode_frame(envelope))
                    await writer.drain()
                    first = await read_frame(reader, RPC_SMALL_FRAME_BYTES)
                    try:
                        Done.model_validate_json(first)
                        return False  # nothing to record into: no blobs wanted
                    except ValidationError:
                        self._parse(first, Proceed)
                    for blob in blobs:
                        writer.write(LENGTH.pack(len(blob)))
                        writer.write(blob)
                        await writer.drain()
                    raw = await read_frame(reader, RPC_SMALL_FRAME_BYTES)
                finally:
                    writer.close()
        except TimeoutError:
            raise RpcUnavailable("the operator did not answer in time") from None
        except (FrameError, ConnectionError) as exc:
            raise RpcUnavailable(f"the operator connection failed: {exc}") from None
        self._parse(raw, Done)
        return True

    async def hold(self, request: Hold, gone: asyncio.Event) -> HoldDone:
        """Hold *request* until the operator decides; when *gone* is set first, close (the operator cancels it)."""
        reader, writer = await self._connect()
        try:
            writer.write(encode_frame(request.model_dump_json().encode()))
            await writer.drain()
            answer = asyncio.ensure_future(read_frame(reader, RPC_SMALL_FRAME_BYTES))
            waiter = asyncio.ensure_future(gone.wait())
            try:
                await asyncio.wait((answer, waiter), return_when=asyncio.FIRST_COMPLETED)
            finally:
                waiter.cancel()
            if not answer.done():
                answer.cancel()
                with contextlib.suppress(asyncio.CancelledError, FrameError):
                    await answer
                return HoldDone(outcome="canceled")
            try:
                raw = answer.result()
            except (FrameError, ConnectionError) as exc:
                raise RpcUnavailable(f"the operator connection failed: {exc}") from None
            return self._parse(raw, HoldDone)
        finally:
            writer.close()
