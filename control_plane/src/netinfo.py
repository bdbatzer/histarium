"""A control-plane container's own network addresses: which one is its own (egress) network, which are sandboxes'.

The container joins one ordinary bridge network for its own egress (``deploy``)
and, from the launcher, one ``--internal`` network per running sandbox. Docker
gives a container its default route through a network that has a gateway, and
internal networks never have one, so:

- ``egress_address()`` is the source address the kernel picks for a packet to
  the outside, i.e. the container's address on the egress network. It is found
  with a UDP ``connect`` to a TEST-NET address, which sends nothing.
- Every other non-loopback address of the container is on a sandbox network.

``local_networks()`` lists the container's IPv4 interface networks (Linux,
``SIOCGIFADDR``/``SIOCGIFNETMASK``); it returns ``None`` where that is not
available (macOS development), and callers then skip the subnet check.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import sys

_PROBE_TARGET = ("192.0.2.1", 9)  # TEST-NET-1, discard port: never contacted (UDP connect only routes)
_SIOCGIFADDR = 0x8915
_SIOCGIFNETMASK = 0x891B


def egress_address() -> str | None:
    """The container's address on its default-route (egress) network, or None without a default route."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(_PROBE_TARGET)
            address = str(probe.getsockname()[0])
    except OSError:
        return None
    ip = ipaddress.ip_address(address)
    return None if ip.is_unspecified or ip.is_loopback else address


def local_networks() -> list[ipaddress.IPv4Interface] | None:
    """IPv4 address and prefix of every interface (Linux only; None elsewhere or on failure)."""
    if not sys.platform.startswith("linux"):
        return None
    import fcntl

    found: list[ipaddress.IPv4Interface] = []
    try:
        names = [name for _index, name in socket.if_nameindex()]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for name in names:
                request = struct.pack("256s", name.encode()[:15])
                try:
                    address = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, request)[20:24])
                    netmask = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), _SIOCGIFNETMASK, request)[20:24])
                except OSError:
                    continue  # no IPv4 address on this interface
                found.append(ipaddress.IPv4Interface(f"{address}/{netmask}"))
    except OSError:
        return None
    return found


def own_addresses() -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    """Every address of this container that can be found (egress and interfaces), for the forward proxy."""
    found: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    egress = egress_address()
    if egress is not None:
        found.add(ipaddress.ip_address(egress))
    for network in local_networks() or []:
        found.add(network.ip)
    return tuple(sorted(found, key=str))


def sandbox_peer_problem(
    local: str,
    peer: str,
    *,
    egress: str | None,
    networks: list[ipaddress.IPv4Interface] | None,
) -> str | None:
    """Why a runner connection (local address, peer address) is not on a sandbox network; None if it is.

    Used before the network binding is learned from a proven runner connection
    (``SessionSupervisor``): the local address must be one of the control
    plane's sandbox-network addresses (not loopback, not the egress address)
    and the peer must be another host on that same network.
    """
    try:
        local_ip = ipaddress.ip_address(local.split("%", 1)[0])
        peer_ip = ipaddress.ip_address(peer.split("%", 1)[0])
    except ValueError:
        return "not an IP address"
    if isinstance(local_ip, ipaddress.IPv6Address) and local_ip.ipv4_mapped is not None:
        local_ip = local_ip.ipv4_mapped
    if isinstance(peer_ip, ipaddress.IPv6Address) and peer_ip.ipv4_mapped is not None:
        peer_ip = peer_ip.ipv4_mapped
    if local_ip.is_loopback or peer_ip.is_loopback or local_ip.is_unspecified or peer_ip.is_unspecified:
        return "loopback or unspecified address"
    if egress is not None and str(local_ip) == egress:
        return "the connection runs over the control plane's egress network"
    if local_ip == peer_ip:
        return "the peer is the control plane itself"
    if networks is not None:
        mine = [n for n in networks if n.ip == local_ip]
        if not mine:
            return "the local address is not one of the control plane's interfaces"
        if not any(peer_ip in n.network for n in mine):
            return "the peer is not on the same network as the local address"
    return None
