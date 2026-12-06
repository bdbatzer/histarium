"""TLS ClientHello records for tests: real ones from Python's ssl module, and hand-built ones."""

from __future__ import annotations

import ssl
import struct


def real_client_hello(server_hostname: str | None) -> bytes:
    """The first TLS record a real client (Python's ssl, OpenSSL) sends for *server_hostname* (None: no SNI)."""
    context = ssl.create_default_context()
    if server_hostname is None:
        context.check_hostname = False
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=server_hostname)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def _vec(data: bytes, size: int) -> bytes:
    return len(data).to_bytes(size, "big") + data


def sni(*names: str, name_type: int = 0) -> tuple[int, bytes]:
    entries = b"".join(bytes([name_type]) + _vec(name.encode(), 2) for name in names)
    return 0x0000, _vec(entries, 2)


def built_client_hello(extensions: list[tuple[int, bytes]] | None, *, record_length_delta: int = 0) -> bytes:
    """A minimal ClientHello in one record; ``record_length_delta`` < 0 cuts the record (a fragmented hello)."""
    body = b"\x03\x03" + b"\x00" * 32 + _vec(b"", 1) + _vec(b"\x13\x01", 2) + _vec(b"\x00", 1)
    if extensions is not None:
        body += _vec(b"".join(struct.pack(">H", kind) + _vec(data, 2) for kind, data in extensions), 2)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    cut = handshake[: len(handshake) + record_length_delta] if record_length_delta < 0 else handshake
    return b"\x16\x03\x01" + len(cut).to_bytes(2, "big") + cut


HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
CHANGE_CIPHER_SPEC = b"\x14\x03\x03\x00\x01\x01"


def server_hello(*, retry: bool) -> bytes:
    """A minimal ServerHello record; *retry*: a HelloRetryRequest (its random is the RFC 8446 constant)."""
    body = b"\x03\x03" + (HRR_RANDOM if retry else b"\x11" * 32) + _vec(b"", 1) + b"\x13\x01\x00" + _vec(b"", 2)
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
