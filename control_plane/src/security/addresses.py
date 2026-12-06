"""Destination address policy for connections the control plane makes on a sandbox's behalf.

The forward proxy resolves an allowed hostname once, checks every resolved
address here, and connects only to an address that passed (never re-resolving,
so DNS rebinding between check and connect is impossible). An answer that
contains any forbidden address is refused as a whole.

Forbidden: anything that is not globally routable unicast, which covers
loopback, RFC 1918 private ranges, link-local (including the 169.254.169.254
metadata address), CGNAT ``100.64.0.0/10`` (Tailscale's IPv4 range),
multicast, unspecified, reserved and documentation ranges, unique-local IPv6
(``fc00::/7``, including Tailscale's ``fd7a:115c:a1e0::/48``), deprecated
site-local ``fec0::/10``, plus the control plane's own addresses (every
interface address, found at startup: ``netinfo.py``). IPv4-mapped and NAT64/6to4-embedded IPv4
addresses are judged by the IPv4 address they carry.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_EXTRA_FORBIDDEN: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT, Tailscale
    ipaddress.ip_network("169.254.0.0/16"),  # link-local, cloud metadata
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),  # benchmarking
    ipaddress.ip_network("fc00::/7"),  # unique local (Tailscale fd7a:115c:a1e0::/48)
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fec0::/10"),  # deprecated site-local (still routed internally by some networks)
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IMDS over IPv6
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def parse_ip(value: str) -> IPAddress | None:
    """Parse an IP literal (optionally in brackets, with an IPv6 zone); None if it is not one."""
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.split("%", 1)[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def looks_like_ip_literal(host: str) -> bool:
    """True for IP literals in any spelling the resolver might accept (``127.1``, ``0x7f000001``, ``::1``)."""
    if parse_ip(host) is not None or ":" in host:
        return True
    labels = host.rstrip(".").split(".")
    return bool(labels) and all(label.isdigit() or label.lower().startswith("0x") for label in labels if label)


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address.sixtofour is not None:
        return address.sixtofour
    if address in _NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address.teredo is not None:
        return address.teredo[1]
    return None


def forbidden_reason(address: IPAddress, *, own_addresses: Iterable[IPAddress] = ()) -> str | None:
    """Why the proxy must not connect to *address*, or None if it may."""
    if isinstance(address, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(address)
        if embedded is not None:
            reason = forbidden_reason(embedded, own_addresses=own_addresses)
            return f"embedded IPv4: {reason}" if reason else None
        if address.scope_id:
            return "scoped IPv6 address"
    if address in set(own_addresses):
        return "control-plane address"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local or metadata"
    if address.is_multicast:
        return "multicast"
    if address.is_unspecified:
        return "unspecified"
    if address.is_reserved:
        return "reserved"
    for network in _EXTRA_FORBIDDEN:
        if address.version == network.version and address in network:
            return "private, CGNAT/tailnet or special-purpose range"
    if address.is_private or not address.is_global:
        return "not globally routable"
    return None
