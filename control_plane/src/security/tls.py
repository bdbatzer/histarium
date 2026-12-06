"""The TLS ClientHello at the start of a CONNECT tunnel: which site the client asks for (its SNI).

The forward proxy approves a hostname, resolves it, checks the addresses and connects to one; on a shared
CDN the same address serves many sites, so a client could name a different site in TLS than in its CONNECT.
``server_name`` reads the first TLS record of the tunnel and returns the one ``host_name`` in its
``server_name`` extension; the proxy relays the tunnel only if that equals the approved host. Everything it
cannot vouch for is refused, never passed through: bytes that are not a TLS handshake record, a record that
is not exactly one complete ClientHello (a hello fragmented over records, or anything after it in the
record), a malformed hello, a hello without SNI or with several names, and Encrypted Client Hello, final or one
of its drafts (whose outer SNI does not name the real site).

A TLS 1.3 server may answer the first ClientHello with a HelloRetryRequest (a ServerHello whose random is
``HRR_RANDOM``), after which the client sends a second ClientHello, possibly after one ChangeCipherSpec record.
``server_first`` tells the proxy whether the server's first record is one; the proxy then checks the second
ClientHello the same way before anything more is relayed in either direction.

What this cannot see: the HTTP ``Host`` inside the encrypted tunnel. A server that routes by ``Host`` rather
than SNI (domain fronting on some CDNs) can still be asked for another site it serves
(``docs/security-overview.md`` section 4.2).
"""

from __future__ import annotations

RECORD_HEADER_BYTES = 5
MAX_RECORD_BYTES = 16 * 1024  # TLSPlaintext.length limit (RFC 8446 section 5.1)
CONTENT_HANDSHAKE = 0x16
HANDSHAKE_CLIENT_HELLO = 0x01
EXT_SERVER_NAME = 0x0000
EXT_ENCRYPTED_CLIENT_HELLO = 0xFE0D
ECH_CODEPOINTS = frozenset({EXT_ENCRYPTED_CLIENT_HELLO, 0xFFCE, 0xFF02, 0xFFA0})  # the final one, ESNI and drafts
CONTENT_CHANGE_CIPHER_SPEC = 0x14
CONTENT_ALERT = 0x15
HANDSHAKE_SERVER_HELLO = 0x02
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")  # RFC 8446 4.1.3
NAME_TYPE_HOST_NAME = 0


class HelloRefused(ValueError):
    """The tunnel's first bytes are not a ClientHello whose server name can be checked (the reason)."""


def change_cipher_spec(header: bytes, body: bytes) -> bool:
    """Whether a record is the one-byte ChangeCipherSpec a TLS 1.3 client may send before its second hello."""
    return header[0] == CONTENT_CHANGE_CIPHER_SPEC and header[1] == 0x03 and body == b"\x01"


def server_record_length(header: bytes) -> int:
    """The body length of the server's first record: a handshake or an alert, nothing else."""
    if len(header) != RECORD_HEADER_BYTES or header[0] not in (CONTENT_HANDSHAKE, CONTENT_ALERT) or header[1] != 0x03:
        raise HelloRefused("the server did not answer with a TLS handshake")
    length = int.from_bytes(header[3:5], "big")
    if not 2 <= length <= MAX_RECORD_BYTES:
        raise HelloRefused("the server's TLS record length is invalid")
    return length


def server_first(header: bytes, body: bytes) -> bool:
    """Whether the server's first record (``server_record_length`` checked) is a HelloRetryRequest."""
    if header[0] == CONTENT_ALERT:
        return False
    if body[0] != HANDSHAKE_SERVER_HELLO:
        raise HelloRefused("the server's first handshake message is not a ServerHello")
    if len(body) < 4 + 2 + 32:
        raise HelloRefused("the server's ServerHello is too short to tell whether it asks for a second hello")
    return body[6:38] == HRR_RANDOM


def record_length(header: bytes) -> int:
    """The body length of the first TLS record, from its 5-byte header; refuses anything but a handshake."""
    if len(header) != RECORD_HEADER_BYTES or header[0] != CONTENT_HANDSHAKE or header[1] != 0x03:
        raise HelloRefused("the tunnel did not start with a TLS handshake")
    length = int.from_bytes(header[3:5], "big")
    if not 4 <= length <= MAX_RECORD_BYTES:
        raise HelloRefused("the TLS record length is invalid")
    return length


class _Reader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def take(self, count: int) -> bytes:
        if count < 0 or self._pos + count > len(self._data):
            raise HelloRefused("the ClientHello is malformed")
        chunk = self._data[self._pos : self._pos + count]
        self._pos += count
        return chunk

    def take_all(self) -> bytes:
        return self.take(len(self._data) - self._pos)

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def vector(self, length_size: int) -> _Reader:
        return _Reader(self.take(self.number(length_size)))

    @property
    def done(self) -> bool:
        return self._pos == len(self._data)


def server_name(record_body: bytes) -> str:
    """The SNI host name (lower case) of a TLS record that holds exactly one complete ClientHello."""
    record = _Reader(record_body)
    if record.number(1) != HANDSHAKE_CLIENT_HELLO:
        raise HelloRefused("the first TLS message is not a ClientHello")
    length = record.number(3)
    if length != len(record_body) - 4:
        raise HelloRefused("the ClientHello is fragmented over TLS records or followed by other data")
    hello = record
    hello.take(2 + 32)  # legacy_version, random
    if len(hello.vector(1).take_all()) > 32:  # legacy_session_id
        raise HelloRefused("the ClientHello is malformed")
    suites = hello.vector(2)
    if suites.done:
        raise HelloRefused("the ClientHello is malformed")
    if hello.vector(1).done:  # legacy_compression_methods
        raise HelloRefused("the ClientHello is malformed")
    if hello.done:
        raise HelloRefused("the ClientHello names no server (no extensions)")
    extensions = hello.vector(2)
    if not hello.done:
        raise HelloRefused("the ClientHello is malformed")
    seen: set[int] = set()
    names: list[str] | None = None
    while not extensions.done:
        kind = extensions.number(2)
        data = extensions.vector(2)
        if kind in seen:
            raise HelloRefused("the ClientHello repeats an extension")
        seen.add(kind)
        if kind in ECH_CODEPOINTS:
            raise HelloRefused("Encrypted Client Hello is not allowed (the real server name is hidden)")
        if kind == EXT_SERVER_NAME:
            names = _host_names(data)
    if names is None:
        raise HelloRefused("the ClientHello names no server (no SNI)")
    return names[0]


def _host_names(data: _Reader) -> list[str]:
    entries = data.vector(2)
    if not data.done:
        raise HelloRefused("the ClientHello's server name is malformed")
    names: list[str] = []
    while not entries.done:
        kind = entries.number(1)
        raw = entries.vector(2).take_all()
        if kind != NAME_TYPE_HOST_NAME:
            raise HelloRefused("the ClientHello's server name is not a host name")
        if not raw or not raw.isascii():
            raise HelloRefused("the ClientHello's server name is malformed")
        names.append(raw.decode("ascii").lower())
    if len(names) != 1:
        raise HelloRefused("the ClientHello must name exactly one server")
    return names
