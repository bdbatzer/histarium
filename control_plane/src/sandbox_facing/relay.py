"""The runner relay: how the operator reaches each sandbox's session runner without joining a sandbox network.

The operator container is never attached to a sandbox network (roadmap step 4c), so nothing a sandbox can
address belongs to it. Its runner connections (HTTP commands, the terminal and events WebSockets, port 7000)
go through this relay in the proxy, which is on every sandbox network anyway:

1. The relay listens on a Unix socket (``relay_socket``, mode 0660, group ``histarium-cp``, mounted read-only
   into the operator container) and admits only the operator's uid (``SO_PEERCRED``).
2. It reads one HTTP request head (at most ``HEAD_LIMIT`` bytes within ``HEAD_TIMEOUT``) and takes the sandbox
   from its ``Host`` header, which must be exactly the runner host of ``runner_url_template`` for a valid
   sandbox name (``histarium-sbx-<name>:7000``); anything else is refused.
3. It connects to that host (Docker's DNS on the sandbox's own network) and refuses the connection unless it
   runs over a sandbox network (``binding.sandbox_network_problem``: never the egress network), so a missing
   sandbox can never send the operator's request to the outside.
4. It forwards the head and then relays bytes both ways until either side closes.

It is a byte relay and holds no runner secret: the operator authenticates to the runner end to end (the HMAC
challenge and the runner's proof, ``clients/runner.py``) and everything after the headers is sealed
(``shared_data.runner_auth.RunnerChannel``: request and reply bodies, every WebSocket message, with sequence
numbers), so a compromised proxy can neither read (session tokens, keystrokes, terminal output) nor forge,
replay or reorder anything here: it can only refuse or cut connections.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from collections.abc import Awaitable, Callable
from pathlib import Path
from urllib.parse import urlsplit

from shared_data.common import is_slug

from ..rpc.framing import writer_peer_uid
from ..rpc.server import bind_unix_socket_path
from .binding import sandbox_network_problem

logger = logging.getLogger(__name__)

HEAD_LIMIT = 16 * 1024
HEAD_TIMEOUT = 10.0
CONNECT_TIMEOUT = 5.0
CHUNK = 64 * 1024
SOCKET_MODE = 0o660

Connect = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]
Problem = Callable[[str, str], str | None]


async def _open(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(host, port)


def runner_host_parser(template: str) -> Callable[[str], str | None]:
    """A function from a ``Host`` header to the sandbox it names (None unless it is exactly a runner host)."""
    marker = "zhistariumsandboxnamez"
    parts = urlsplit(template.format(sandbox=marker))
    host = parts.hostname or ""
    prefix, _, suffix = host.partition(marker)
    port = parts.port or 80

    def parse(header: str) -> str | None:
        name_part, sep, port_text = header.strip().rpartition(":")
        if not sep or port_text != str(port) or not name_part.startswith(prefix) or not name_part.endswith(suffix):
            return None
        name = name_part[len(prefix) : len(name_part) - len(suffix)]
        return name if is_slug(name) else None

    return parse


class RunnerRelay:
    def __init__(
        self,
        path: Path,
        *,
        operator_uid: int,
        runner_url_template: str,
        connect: Connect = _open,
        problem: Problem = sandbox_network_problem,
    ) -> None:
        self.path = path
        self._operator_uid = operator_uid
        self._parse = runner_host_parser(runner_url_template)
        self._template = runner_url_template
        self._connect = connect
        self._problem = problem
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self.refused = 0

    async def start(self) -> None:
        bind_unix_socket_path(self.path)
        self._server = await asyncio.start_unix_server(self._serve, path=str(self.path), limit=HEAD_LIMIT)
        os.chmod(self.path, SOCKET_MODE)
        logger.info("runner relay listening on %s (operator uid %d only)", self.path, self._operator_uid)

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            await self._relay(reader, writer)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            if task is not None:
                self._tasks.discard(task)
            writer.close()

    def _refuse(self, writer: asyncio.StreamWriter, why: str) -> None:
        self.refused += 1
        logger.warning("runner relay refused a connection: %s", why)
        writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    async def _relay(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        uid = writer_peer_uid(writer)
        if uid != self._operator_uid:
            self.refused += 1
            logger.warning("runner relay: refused uid %s (only the operator's uid %d)", uid, self._operator_uid)
            return
        try:
            async with asyncio.timeout(HEAD_TIMEOUT):
                head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.LimitOverrunError, asyncio.IncompleteReadError, ValueError, TimeoutError):
            self._refuse(writer, "no complete request head")
            return
        host = None
        for line in head.decode("latin-1").split("\r\n")[1:]:
            name, sep, value = line.partition(":")
            if sep and name.strip().lower() == "host":
                host = value.strip()
                break
        sandbox = self._parse(host) if host is not None else None
        if sandbox is None:
            self._refuse(writer, "the Host header is not a sandbox runner")
            return
        target = urlsplit(self._template.format(sandbox=sandbox))
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT):
                up_reader, up_writer = await self._connect(target.hostname or "", target.port or 80)
        except (OSError, TimeoutError) as exc:
            self._refuse(writer, f"runner of {sandbox} unreachable ({type(exc).__name__})")
            return
        local, peer = up_writer.get_extra_info("sockname"), up_writer.get_extra_info("peername")
        problem = self._problem(str(local[0]), str(peer[0])) if local and peer else "no socket addresses"
        if problem is not None:
            up_writer.close()
            self._refuse(writer, f"runner of {sandbox} is not on a sandbox network: {problem}")
            return
        try:
            up_writer.write(head)
            await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))
        finally:
            up_writer.close()


async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    try:
        while data := await src.read(CHUNK):
            dst.write(data)
            await dst.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        with contextlib.suppress(OSError, RuntimeError):
            if dst.can_write_eof():
                dst.write_eof()
