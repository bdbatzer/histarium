"""Async client for the host sandbox launcher's Unix socket (``shared_data/launcher.py``).

One connection per exchange: write one ``LauncherRequest`` line, read one
``LauncherResponse`` line, close. Every step has a timeout; ``start`` and
``stop`` get long ones (the launcher builds, verifies or stops a container),
``freeze``, ``thaw`` and ``status`` short ones (the control plane never sends ``kill``; it sends ``thaw`` only
for the operator's Resume, and the launcher accepts it only from the operator container's uid).
Any transport failure, timeout, oversized or invalid answer, or an answer for another action or sandbox raises
``LauncherUnavailable``: the caller learns nothing about the sandbox's state
from a failed exchange. A valid answer with ``ok: false`` is returned as is
(the launcher still reports the state it observed).
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

from pydantic import ValidationError
from shared_data.launcher import LauncherAction, LauncherRequest, LauncherResponse

MAX_RESPONSE_BYTES = 4096
CONNECT_TIMEOUT = 5.0
DEFAULT_TIMEOUTS: Mapping[LauncherAction, float] = MappingProxyType(
    {
        LauncherAction.START: 180.0,
        LauncherAction.STOP: 120.0,
        LauncherAction.FREEZE: 30.0,
        LauncherAction.THAW: 30.0,
        LauncherAction.STATUS: 15.0,
    }
)


class LauncherUnavailable(RuntimeError):
    """The launcher could not be reached or gave no valid answer. The message carries no sandbox data."""


class LauncherClient:
    def __init__(
        self,
        socket_path: Path,
        *,
        connect_timeout: float = CONNECT_TIMEOUT,
        timeouts: Mapping[LauncherAction, float] = DEFAULT_TIMEOUTS,
    ) -> None:
        self.socket_path = socket_path
        self._connect_timeout = connect_timeout
        self._timeouts = dict(timeouts)

    async def request(self, action: LauncherAction, sandbox: str) -> LauncherResponse:
        request = LauncherRequest(action=action, sandbox=sandbox)  # validates the slug before any I/O
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.socket_path), limit=MAX_RESPONSE_BYTES),
                self._connect_timeout,
            )
        except (OSError, TimeoutError) as exc:
            raise LauncherUnavailable(f"cannot connect to the launcher: {type(exc).__name__}") from None
        try:
            async with asyncio.timeout(self._timeouts[action]):
                writer.write(request.model_dump_json().encode("utf-8") + b"\n")
                await writer.drain()
                line = await reader.readline()
        except (OSError, TimeoutError, ValueError, asyncio.LimitOverrunError) as exc:
            raise LauncherUnavailable(f"launcher exchange failed: {type(exc).__name__}") from None
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1.0)
            except (OSError, TimeoutError):
                pass
        if not line.endswith(b"\n"):
            raise LauncherUnavailable("launcher closed the connection without an answer")
        try:
            response = LauncherResponse.model_validate_json(line.rstrip(b"\n"))
        except ValidationError:
            raise LauncherUnavailable("launcher answer is not a valid response") from None
        if response.action is not action or response.sandbox != sandbox:
            raise LauncherUnavailable("launcher answered for another action or sandbox")
        return response

    async def start(self, sandbox: str) -> LauncherResponse:
        return await self.request(LauncherAction.START, sandbox)

    async def stop(self, sandbox: str) -> LauncherResponse:
        return await self.request(LauncherAction.STOP, sandbox)

    async def freeze(self, sandbox: str) -> LauncherResponse:
        return await self.request(LauncherAction.FREEZE, sandbox)

    async def status(self, sandbox: str) -> LauncherResponse:
        return await self.request(LauncherAction.STATUS, sandbox)
