"""The operator listener: bound to the operator container's own network only (review finding H1, step 4c).

Since roadmap step 4c the operator runs in a container of its own that the launcher never attaches to a
sandbox network (it refuses to: ``launcher/``), so a sandbox has no address of it to reach. The listener still
keeps to that one network:

1. **Bind only the egress address.** ``[operator] host = "egress"`` (the default) binds the container's address
   on its own network (``netinfo.egress_address``), found at startup. An explicit loopback address is allowed
   for development and tests; a wildcard is refused by the config.
2. **Startup self-check** (``check_listener``) on the socket actually bound: the process logs and exits
   (``python -m src.operator_app`` returns 2, the container restarts) if it is bound to a wildcard or to
   anything that is neither loopback nor the egress address, or if the container has a second network
   interface (``check_interfaces``: it would be a network the operator container must not be on).
3. **Per-connection check in the app** (``ListenerPolicy``, used by ``guard.OperatorGuard``): a request whose
   local address is not the bound address is refused with 403 before any route runs.

How the host publish reaches it: Docker publishes a port through the container's endpoint on its network
(the operator's own bridge), so the host's ``127.0.0.1:8090`` forwards to ``<egress address>:8090``, exactly
the address bound here; Tailscale Serve on the host proxies to ``127.0.0.1:8090``.
"""

from __future__ import annotations

import ipaddress
import logging
import socket

from ..netinfo import egress_address, local_networks

logger = logging.getLogger(__name__)

EGRESS = "egress"


class ListenerError(RuntimeError):
    """The operator listener would be (or is) reachable from somewhere it must not be."""


def resolve_host(host: str) -> str:
    """The address to bind for ``[operator] host``: ``egress`` means the egress-network address."""
    if host != EGRESS:
        return host
    address = egress_address()
    if address is None:
        raise ListenerError("no egress-network address found (the container has no default route)")
    return address


def check_listener(address: str, *, egress: str | None) -> str | None:
    """Why serving the operator API on *address* is unsafe; None if it is fine."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return f"{address!r} is not an IP address"
    if ip.is_unspecified:
        return "bound to every address"
    if ip.is_loopback:
        return None
    if egress is None:
        return f"{ip} cannot be confirmed as the egress-network address (no default route)"
    if str(ip) != egress:
        return f"{ip} is not the egress-network address {egress}"
    return None


def check_interfaces(networks: list[ipaddress.IPv4Interface] | None) -> str | None:
    """Why the container's interfaces show it on a network it must not be on (more than its own); None if fine."""
    if networks is None:
        return None  # not Linux (development): cannot be checked
    others = [n for n in networks if not n.ip.is_loopback]
    if len(others) > 1:
        return f"the operator container is on {len(others)} networks ({', '.join(map(str, others))}); only its own"
    return None


def open_listener(host: str, port: int) -> socket.socket:
    """Bind the operator socket and run the self-checks on what was actually bound. Raises ``ListenerError``."""
    problem = check_interfaces(local_networks())
    if problem is not None:
        raise ListenerError(problem)
    address = resolve_host(host)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, port))
        bound = str(sock.getsockname()[0])
        problem = check_listener(bound, egress=egress_address())
        if problem is not None:
            raise ListenerError(problem)
        sock.listen(128)
        sock.setblocking(False)
    except OSError as exc:
        sock.close()
        raise ListenerError(f"cannot bind {address}:{port}: {exc.strerror}") from None
    except ListenerError:
        sock.close()
        raise
    return sock


def _ip(value: object) -> str | None:
    if not isinstance(value, (tuple, list)) or not value:
        return None
    try:
        ip = ipaddress.ip_address(str(value[0]).split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


class ListenerPolicy:
    """Refuses connections that arrive on another local address than the bound listener."""

    def __init__(self, *, bound_address: str | None) -> None:
        self._bound = bound_address

    async def problem(self, server: object, client: object) -> str | None:
        local = _ip(server)
        if self._bound is not None and local is not None and local != _ip((self._bound,)):
            return "wrong_listener"
        return None
