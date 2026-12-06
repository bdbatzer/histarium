"""Reading the SNI of a tunnel's ClientHello; everything that cannot be vouched for is refused."""

from __future__ import annotations

import pytest
from tls_hello import built_client_hello, real_client_hello, sni

from src.security.tls import HelloRefused, record_length, server_name


def _name(record: bytes) -> str:
    return server_name(record[5 : 5 + record_length(record[:5])])


def test_a_real_client_hello_names_its_server():
    assert _name(real_client_hello("pypi.org")) == "pypi.org"
    assert _name(built_client_hello([sni("PyPI.org")])) == "pypi.org"


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        (real_client_hello(None), "no SNI"),
        (built_client_hello([]), "no SNI"),
        (built_client_hello(None), "no extensions"),
        (built_client_hello([sni("pypi.org"), (0xFE0D, b"\x00" * 8)]), "Encrypted Client Hello"),
        (built_client_hello([sni("pypi.org"), (0xFFCE, b"\x00" * 8)]), "Encrypted Client Hello"),  # ESNI
        (built_client_hello([sni("pypi.org"), (0xFF02, b"\x00" * 8)]), "Encrypted Client Hello"),  # a draft
        (built_client_hello([sni("pypi.org"), (0xFFA0, b"\x00" * 8)]), "Encrypted Client Hello"),
        (built_client_hello([sni("pypi.org", "evil.example")]), "exactly one server"),
        (built_client_hello([sni("pypi.org", name_type=1)]), "not a host name"),
        (built_client_hello([sni("pypi.org"), sni("evil.example")]), "repeats an extension"),
        (built_client_hello([sni("pypi.org")], record_length_delta=-3), "fragmented"),
        (built_client_hello([(0x0000, b"\x00\x20\x00\x00\x03abc")]), "malformed"),
    ],
)
def test_hellos_that_cannot_be_checked_are_refused(record: bytes, reason: str):
    with pytest.raises(HelloRefused, match=reason):
        _name(record)


@pytest.mark.parametrize("first", [b"GET / HTTP/1.1\r\n", b"\x17\x03\x03\x00\x10", b"\x16\x02\x00\x00\x10",
                                   b"\x16\x03\x01\x40\x01", b"\x16\x03\x01\x00\x00"])  # fmt: skip
def test_bytes_that_are_not_a_handshake_record_are_refused(first: bytes):
    with pytest.raises(HelloRefused):
        record_length(first[:5])
