from __future__ import annotations

import hashlib
import hmac

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from shared_data.runner_auth import (
    KIND_REQUEST,
    KIND_RESPONSE,
    MAX_SEQUENCE,
    SEAL_OVERHEAD,
    WS_KIND_BINARY,
    WS_KIND_TEXT,
    WS_KINDS,
    ChannelError,
    RunnerChannel,
    format_authorization,
    parse_authorization,
    request_mac,
    runner_proof,
)

SECRET = "k" * 40
NONCE = "n" * 43
CNONCE = "c" * 16


def test_request_mac_is_hmac_sha256_over_the_documented_message() -> None:
    body = b'{"type": "interrupt"}'
    message = b"\n".join(
        [
            b"histarium-runner-request-v1",
            NONCE.encode(),
            CNONCE.encode(),
            b"POST",
            b"/commands",
            hashlib.sha256(body).hexdigest().encode(),
        ]
    )
    expected = hmac.new(SECRET.encode(), message, hashlib.sha256).hexdigest()
    assert request_mac(SECRET, NONCE, "post", "/commands", body, cnonce=CNONCE) == expected


def test_macs_differ_by_every_input_and_by_purpose() -> None:
    base = request_mac(SECRET, NONCE, "GET", "/sessions", cnonce=CNONCE)
    assert base != request_mac(SECRET, NONCE, "POST", "/sessions", cnonce=CNONCE)
    assert base != request_mac(SECRET, NONCE, "GET", "/events", cnonce=CNONCE)
    assert base != request_mac(SECRET, NONCE, "GET", "/sessions", b"x", cnonce=CNONCE)
    assert base != request_mac(SECRET, "m" * 43, "GET", "/sessions", cnonce=CNONCE)
    assert base != request_mac("j" * 40, NONCE, "GET", "/sessions", cnonce=CNONCE)
    assert base != request_mac(SECRET, NONCE, "GET", "/sessions", cnonce="d" * 16)  # the cnonce is covered (N6)
    assert runner_proof(SECRET, NONCE, "c" * 16) not in {base, request_mac(SECRET, NONCE, "GET", "c" * 16, cnonce=CNONCE)}


def test_authorization_header_round_trip() -> None:
    mac = request_mac(SECRET, NONCE, "GET", "/sessions", cnonce=CNONCE)
    assert parse_authorization(format_authorization(NONCE, mac, "c" * 16)) == (NONCE, mac, "c" * 16)
    assert parse_authorization(f"Histarium-HMAC nonce={NONCE},mac={mac}") is None  # a cnonce is required
    assert parse_authorization(format_authorization(NONCE, mac.upper(), "c" * 16)) is None
    assert parse_authorization("Bearer " + SECRET) is None


def _pair(cnonce: str = "c" * 16) -> tuple[RunnerChannel, RunnerChannel]:
    return RunnerChannel(SECRET, NONCE, cnonce, runner=False), RunnerChannel(SECRET, NONCE, cnonce, runner=True)


def test_the_library_passes_the_rfc_known_answers() -> None:
    """The primitives are the ``cryptography`` package's: ChaCha20-Poly1305 (RFC 8439 2.8.2), HKDF (RFC 5869 A.1)."""
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plaintext = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
                 b"sunscreen would be it.")  # fmt: skip
    sealed = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    assert sealed[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2"
    assert sealed[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"  # the tag covers every byte
    okm = HKDF(algorithm=hashes.SHA256(), length=42, salt=bytes(range(13)), info=bytes(range(0xF0, 0xFA)))
    assert okm.derive(b"\x0b" * 22).hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_the_channel_is_exactly_the_documented_construction() -> None:
    """Known answers for fixed inputs, recomputed here from the library primitives as the docstring describes."""
    client, runner = _pair()
    request = client.seal(b"hello runner", KIND_REQUEST)
    reply = runner.seal(b'{"ok": true}', KIND_RESPONSE, b"200")
    assert request.hex() == "51c5487a8cbcd218e282e12043c74ab3b96fc834978e2718c8aa8e2e54"
    assert reply.hex() == "52796100cd989a48e7e1379804df9bf5a2440b4de8315a3ddb14368119"

    connection = hashlib.sha256(b"histarium-runner-connection-v2\n" + NONCE.encode() + b"\n" + b"c" * 16).digest()

    def key(direction: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=connection,
                    info=b"histarium-runner-channel-v2 key " + direction).derive(SECRET.encode())  # fmt: skip

    def ad(direction: bytes, kind: bytes, context: bytes) -> bytes:
        return b"histarium-runner-channel-v2\n" + direction + connection + kind + len(context).to_bytes(4, "big") + context

    first = bytes(12)  # sequence number 0
    assert request == b"Q" + ChaCha20Poly1305(key(b"client-to-runner")).encrypt(
        first, b"hello runner", ad(b"client-to-runner", b"Q", b""))
    assert reply == b"R" + ChaCha20Poly1305(key(b"runner-to-client")).encrypt(
        first, b'{"ok": true}', ad(b"runner-to-client", b"R", b"200"))
    second = client.seal(b"x", WS_KIND_BINARY)
    assert second == b"B" + ChaCha20Poly1305(key(b"client-to-runner")).encrypt(
        (1).to_bytes(12, "big"), b"x", ad(b"client-to-runner", b"B", b""))
    assert key(b"client-to-runner") != key(b"runner-to-client")


def test_the_channel_hides_and_authenticates_both_directions() -> None:
    client, runner = _pair()
    token = b'{"session_token": "gst_secret-token-value"}'
    sealed = client.seal(token, KIND_REQUEST)
    assert b"gst_secret" not in sealed and len(sealed) == len(token) + SEAL_OVERHEAD
    assert runner.open(sealed, (KIND_REQUEST,)) == (KIND_REQUEST, token)
    reply = runner.seal(b'{"ok": true}', KIND_RESPONSE, b"200")
    assert client.open(reply, (KIND_RESPONSE,), b"200") == (KIND_RESPONSE, b'{"ok": true}')
    assert runner.open(client.seal(b"", WS_KIND_TEXT), WS_KINDS) == (WS_KIND_TEXT, b"")  # empty, still authenticated
    big = bytes(range(256)) * 300
    assert client.open(runner.seal(big, WS_KIND_BINARY), WS_KINDS) == (WS_KIND_BINARY, big)


def test_a_relay_can_only_deny() -> None:
    client, runner = _pair()
    first, second = client.seal(b"keystroke 1", WS_KIND_BINARY), client.seal(b"keystroke 2", WS_KIND_BINARY)
    with pytest.raises(ChannelError):
        runner.open(second, WS_KINDS)  # reordered, or a message dropped in the middle
    assert runner.open(first, WS_KINDS)[1] == b"keystroke 1"
    with pytest.raises(ChannelError):
        runner.open(first, WS_KINDS)  # replayed
    assert runner.open(second, WS_KINDS)[1] == b"keystroke 2"
    for index in (1, -1):  # a ciphertext byte, a tag byte
        flipped = bytearray(client.seal(b"rm -rf /", WS_KIND_BINARY))
        flipped[index] ^= 1
        with pytest.raises(ChannelError):
            runner.open(bytes(flipped), WS_KINDS)  # modified
    client, runner = _pair()
    sealed = client.seal(b"echo hi", WS_KIND_BINARY)
    with pytest.raises(ChannelError):
        runner.open(sealed[:-1], WS_KINDS)  # truncated
    with pytest.raises(ChannelError):
        runner.open(b"T" + sealed[1:], WS_KINDS)  # a binary frame passed off as text: the type is authenticated
    with pytest.raises(ChannelError):
        runner.open(sealed, (KIND_REQUEST,))  # not a type this place expects
    assert runner.open(sealed, WS_KINDS)[1] == b"echo hi"  # nothing above consumed a sequence number
    reply = runner.seal(b"{}", KIND_RESPONSE, b"200")
    with pytest.raises(ChannelError):
        client.open(reply, (KIND_RESPONSE,), b"404")  # the status is bound to the reply
    with pytest.raises(ChannelError):  # another exchange's keys (another nonce, another cnonce, another secret)
        RunnerChannel(SECRET, "m" * 43, "c" * 16, runner=True).open(_pair()[0].seal(b"x", KIND_REQUEST),
                                                                    (KIND_REQUEST,))  # fmt: skip
    with pytest.raises(ChannelError):
        _pair("d" * 16)[1].open(_pair()[0].seal(b"x", KIND_REQUEST), (KIND_REQUEST,))
    with pytest.raises(ChannelError):
        RunnerChannel("j" * 40, NONCE, "c" * 16, runner=True).open(_pair()[0].seal(b"x", KIND_REQUEST),
                                                                   (KIND_REQUEST,))  # fmt: skip
    with pytest.raises(ChannelError):  # a message reflected back to its sender (the other direction's key)
        _pair()[0].open(_pair()[0].seal(b"x", WS_KIND_BINARY), WS_KINDS)
    with pytest.raises(ChannelError):
        runner.open(b"short", WS_KINDS)


def test_sequence_numbers_never_wrap() -> None:
    client, runner = _pair()
    client._out.seq = MAX_SEQUENCE  # noqa: SLF001
    runner._in.seq = MAX_SEQUENCE  # noqa: SLF001
    last = client.seal(b"last", WS_KIND_BINARY)
    assert runner.open(last, WS_KINDS)[1] == b"last"
    with pytest.raises(ChannelError, match="exhausted"):
        client.seal(b"one more", WS_KIND_BINARY)  # nonce 0 again would reuse a nonce under the key
    with pytest.raises(ChannelError, match="exhausted"):
        runner.open(last, WS_KINDS)


def test_unknown_message_types_are_not_sealed() -> None:
    with pytest.raises(ValueError):
        _pair()[0].seal(b"x", b"Z")
