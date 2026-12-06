"""Which sandbox a connection to the sandbox-facing port came from, by the network it arrived on.

How the mapping is learned (roadmap step 4c: the proxy learns it itself; the operator container is on no
sandbox network): every sandbox has its own Docker ``--internal`` network, and the proxy container is attached
to each one (alias ``control-plane``), so it has a distinct address on every sandbox network. For each sandbox
that ``access.db`` says is running (with access enabled), the proxy resolves the sandbox container's name
(``histarium-sbx-<name>``, the host of ``runner_url_template``) through Docker's embedded DNS and asks the kernel
which local address routes to it (a UDP ``connect``, which sends nothing). That local address names the
network, the resolved address is the sandbox's. A pair is kept only if it is on a sandbox network
(``netinfo.sandbox_peer_problem``: not loopback, not the egress address, the peer on the local address's
subnet), so a forged DNS answer can never bind a sandbox to the egress network. Only Docker decides these
addresses; nothing the sandbox says is involved.

How it is applied: for a connection accepted on the sandbox-facing port, the local address (``getsockname``)
names the network it arrived on and therefore the sandbox; the peer address must also equal that sandbox's
container address. Only the sandbox and the proxy are on that network (the launcher attaches nothing else;
isolated gateway mode gives the host no address on it). Every session token must then belong to the same
sandbox, so a token copied out of one sandbox is useless from another. An unknown local address refreshes the
mapping, and so does a token whose sandbox differs from the one the map names (``confirm``: after a restart
Docker may hand an old address to another sandbox), at most once per ``REFRESH_INTERVAL``. On Linux, interface
addresses that cannot be read refuse every pair (fail closed); elsewhere (development) they are not checked.

``network_binding = false`` in the config disables the check (tests and local development, where everything
arrives on loopback); production keeps it on.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from ..netinfo import egress_address, local_networks, sandbox_peer_problem
from ..store import AsyncAccess

logger = logging.getLogger(__name__)

REFRESH_INTERVAL = 1.0

Resolve = Callable[[str], Awaitable[list[str]]]
Route = Callable[[str], str | None]
Problem = Callable[[str, str], str | None]


def _ip_of(address: Any) -> str | None:
    """The normalized IP of a socket address tuple (IPv4-mapped IPv6 becomes IPv4)."""
    if not isinstance(address, tuple) or not address:
        return None
    try:
        ip = ipaddress.ip_address(str(address[0]).split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


async def resolve_ipv4(host: str) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def route_source(peer: str) -> str | None:
    """The local address the kernel would use to reach *peer* (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((peer, 9))
            return str(probe.getsockname()[0])
    except OSError:
        return None


def sandbox_network_problem(local: str, peer: str) -> str | None:
    networks = local_networks()
    if networks is None and sys.platform.startswith("linux"):
        return "the interface addresses could not be read"
    return sandbox_peer_problem(local, peer, egress=egress_address(), networks=networks)


@dataclass(frozen=True)
class Arrival:
    sandbox: str | None  # the sandbox whose network this connection arrived on, if any
    peer: str  # for logs and the auth-failure rate limit
    local: str | None = None  # the local address it arrived on


class NetworkBinding:
    def __init__(
        self,
        access: AsyncAccess,
        *,
        enabled: bool,
        host_for: Callable[[str], str],
        resolve: Resolve | None = None,
        route: Route | None = None,
        problem: Problem | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._access = access
        self.enabled = enabled
        self._host_for = host_for
        self._resolve = resolve or resolve_ipv4
        self._route = route or route_source
        self._problem = problem or sandbox_network_problem
        self._clock = clock
        self._by_local: dict[str, tuple[str, str]] = {}  # local address -> (sandbox, sandbox address)
        self._refreshed_at: float | None = None
        self._lock = asyncio.Lock()

    async def arrival(self, sockname: Any, peername: Any) -> Arrival:
        peer = _ip_of(peername) or "unknown"
        if not self.enabled:
            return Arrival(None, peer)
        local = _ip_of(sockname)
        if local is None:
            return Arrival(None, peer)
        known = self._by_local.get(local)
        if known is None or known[1] != peer:
            await self._refresh()
            known = self._by_local.get(local)
        if known is None or known[1] != peer:
            return Arrival(None, peer, local)
        return Arrival(known[0], peer, local)

    async def _refresh(self) -> None:
        async with self._lock:
            now = self._clock()
            if self._refreshed_at is not None and now - self._refreshed_at < REFRESH_INTERVAL:
                return
            self._refreshed_at = now
            names = await self._access.run(lambda a: a.running_sandboxes())
            mapping: dict[str, tuple[str, str]] = {}
            for name in names:
                try:
                    addresses = await self._resolve(self._host_for(name))
                except OSError:
                    continue  # not resolvable (stopping, or not attached yet)
                for address in addresses:
                    local = self._route(address)
                    if local is None:
                        continue
                    problem = self._problem(local, address)
                    if problem is not None:
                        logger.warning("network binding for %s refused: %s", name, problem)
                        continue
                    mapping[local] = (name, address)
            self._by_local = mapping

    async def confirm(self, arrival: Arrival, sandbox: str) -> bool:
        """True if traffic for *sandbox* may use this connection; a mismatch is checked against a fresh map."""
        if not self.enabled or arrival.sandbox == sandbox:
            return True
        if arrival.local is None:
            return False
        await self._refresh()
        return self._by_local.get(arrival.local) == (sandbox, arrival.peer)
