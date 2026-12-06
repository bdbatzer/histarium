"""Control plane <-> session runner authentication: HMAC challenge-response, never a bearer secret.

The launcher generates one random secret per sandbox start (at least
``RUNNER_SECRET_MIN_LENGTH`` characters) and gives it to the runner
(``HISTARIUM_RUNNER_SECRET``) and to the control plane. The secret itself never
crosses the network, so something that impersonates the runner learns nothing
from the control plane's requests, and a captured request cannot be replayed.

Exchange, for every HTTP request and WebSocket upgrade:

1. ``POST /auth/challenge`` (unauthenticated, empty body) returns
   ``{"nonce": "<base64url>", "expires_in": 30}``. The nonce is random,
   expires after ``NONCE_TTL_SECONDS`` and is single use; the runner keeps at
   most a few outstanding nonces per peer address.
2. The real request carries
   ``Authorization: Histarium-HMAC nonce=<nonce>,mac=<hex>,cnonce=<cnonce>``
   where ``mac = request_mac(secret, nonce, method, target, body, cnonce=...)``:
   HMAC-SHA256 over a domain tag, the nonce, the cnonce, the upper-case method,
   the request target exactly as sent (path and query) and the SHA-256 of the
   body (of nothing for GET and WebSocket upgrades). The cnonce is covered too
   (review N6), so nothing of the header can be changed on the way. The runner consumes the nonce before checking
   the MAC, so every nonce gets exactly one attempt.
3. Runner proof: every request carries a ``cnonce`` (random, chosen by the
   control plane; a request without one is refused), and the runner adds the
   response header ``Histarium-Runner-Proof: <hex>`` = ``runner_proof(secret,
   nonce, cnonce)`` to the reply (also to the 101 of a WebSocket upgrade). The
   control plane checks it before sending session tokens or keystrokes, which
   detects a process impersonating the runner. The two MACs use different
   domain tags, so neither can be reflected as the other.
4. Sealed channel (roadmap step 4c): the control plane reaches the runner
   through the proxy container's byte relay, which must learn nothing and
   change nothing. Both ends seal everything after the request line and
   headers: the request body (so the relay never sees a session token), the
   response body (bound to its status code), and every WebSocket message in
   both directions. A relay can only refuse or cut the connection: denial of
   service, nothing else. The MAC of step 2 covers the sealed body as sent.

   The construction is standard and comes from the ``cryptography`` package
   (pinned and hash-locked in the sandbox's and the control plane's
   ``uv.lock``); nothing here is home-made:

   - *connection id* = SHA-256 over a domain tag, the nonce and the cnonce;
   - one key per direction (control plane to runner, runner to control plane)
     = HKDF-SHA256(secret, salt = connection id, info = tag and direction),
     32 bytes, so the two directions never share a key;
   - each message: ChaCha20-Poly1305 (RFC 8439) with the 96-bit nonce made of
     that direction's sequence number (4 zero bytes, then 8 bytes big-endian),
     starting at 0 and increasing by one per message, so a nonce is never
     reused under a key; a sequence number past 2**64 - 1 is refused, never
     wrapped. Messages must be opened in the order they were sealed, each
     exactly once, so nothing can be replayed, reordered, dropped in the
     middle or injected;
   - associated data = a domain tag, the direction, the connection id, the
     message type and its context (a reply's status code). The message type
     (``KIND_REQUEST``, ``KIND_RESPONSE``, ``WS_KIND_BINARY``,
     ``WS_KIND_TEXT``) travels as the sealed message's first byte, in clear
     but authenticated: a reply cannot pass for a request, nor a text frame for
     a binary one;
   - wire form: the type byte, the ciphertext, the 16-byte Poly1305 tag
     (``SEAL_OVERHEAD`` = 17 bytes).

Any authentication failure is a bare 401 with ``WWW-Authenticate: Histarium-HMAC``.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Collection

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RUNNER_SECRET_MIN_LENGTH = 32
AUTH_SCHEME = "Histarium-HMAC"
CHALLENGE_PATH = "/auth/challenge"
PROOF_HEADER = "Histarium-Runner-Proof"
NONCE_TTL_SECONDS = 30
NONCE_BYTES = 32

_REQUEST_TAG = b"histarium-runner-request-v1"
_PROOF_TAG = b"histarium-runner-proof-v1"
_CONNECTION_TAG = b"histarium-runner-connection-v2"
_KEY_TAG = b"histarium-runner-channel-v2 key "
_AD_TAG = b"histarium-runner-channel-v2"
_TAG_BYTES = 16  # the Poly1305 tag
SEAL_OVERHEAD = 1 + _TAG_BYTES  # the message-type byte and the tag


def aiohttp_limit(payload_max: int) -> int:
    """The aiohttp size limit (``max_msg_size``, ``client_max_size``) that admits a sealed message of *payload_max*
    plaintext bytes: aiohttp refuses a message whose size equals its limit, so the limit is one above the largest."""
    return payload_max + SEAL_OVERHEAD + 1

MAX_SEQUENCE = 2**64 - 1  # the last sequence number a direction may use; never wrapped
# The message types (the sealed message's first byte, authenticated as associated data).
KIND_REQUEST = b"Q"  # a request body (control plane to runner)
KIND_RESPONSE = b"R"  # a response body (runner to control plane), with the status code as context
WS_KIND_BINARY = b"B"  # a WebSocket message that was a binary frame
WS_KIND_TEXT = b"T"  # a WebSocket message that was a text frame
WS_KINDS = frozenset({WS_KIND_BINARY, WS_KIND_TEXT})
_KINDS = frozenset({KIND_REQUEST, KIND_RESPONSE, *WS_KINDS})
_CLIENT_TO_RUNNER = b"client-to-runner"
_RUNNER_TO_CLIENT = b"runner-to-client"
_TOKEN = r"[A-Za-z0-9_-]{16,128}"
_AUTH_RE = re.compile(
    rf"^{AUTH_SCHEME} nonce=(?P<nonce>{_TOKEN}),\s*mac=(?P<mac>[0-9a-f]{{64}}),\s*cnonce=(?P<cnonce>{_TOKEN})$"
)


def _mac(secret: str, *parts: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), b"\n".join(parts), hashlib.sha256).hexdigest()


def request_mac(secret: str, nonce: str, method: str, target: str, body: bytes = b"", *, cnonce: str) -> str:
    """The client's proof for one request. *target* is the path and query exactly as sent."""
    return _mac(
        secret,
        _REQUEST_TAG,
        nonce.encode("ascii"),
        cnonce.encode("ascii"),
        method.upper().encode("ascii"),
        target.encode("utf-8"),
        hashlib.sha256(body).hexdigest().encode("ascii"),
    )


def runner_proof(secret: str, nonce: str, cnonce: str) -> str:
    """The runner's proof that it knows the secret, bound to the server and client nonces."""
    return _mac(secret, _PROOF_TAG, nonce.encode("ascii"), cnonce.encode("ascii"))


def format_authorization(nonce: str, mac: str, cnonce: str) -> str:
    return f"{AUTH_SCHEME} nonce={nonce},mac={mac},cnonce={cnonce}"


def parse_authorization(value: str) -> tuple[str, str, str] | None:
    """Return (nonce, mac, cnonce) from an ``Authorization`` header, or None if malformed (or without cnonce)."""
    match = _AUTH_RE.fullmatch(value.strip())
    if match is None:
        return None
    return match["nonce"], match["mac"], match["cnonce"]


class ChannelError(ValueError):
    """A sealed message failed authentication (tampered, replayed, reordered, truncated or for another key)."""


def connection_id(nonce: str, cnonce: str) -> bytes:
    """The exchange's identity: both nonces, hashed under a domain tag."""
    return hashlib.sha256(b"\n".join((_CONNECTION_TAG, nonce.encode("ascii"), cnonce.encode("ascii")))).digest()


def _direction_key(secret: str, connection: bytes, direction: bytes) -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=connection, info=_KEY_TAG + direction)
    return hkdf.derive(secret.encode("utf-8"))


def _nonce(seq: int) -> bytes:
    return b"\x00\x00\x00\x00" + seq.to_bytes(8, "big")


class _Direction:
    """One direction of a channel: its key and its sequence number."""

    def __init__(self, secret: str, connection: bytes, name: bytes) -> None:
        self.name = name
        self.aead = ChaCha20Poly1305(_direction_key(secret, connection, name))
        self.seq = 0

    def next_nonce(self) -> bytes:
        if self.seq > MAX_SEQUENCE:
            raise ChannelError("sequence numbers exhausted for this direction")
        return _nonce(self.seq)


class RunnerChannel:
    """Authenticated encryption for one authenticated exchange (an HTTP request and its reply, or one WebSocket).

    *runner* says which end this is. ``seal`` encrypts the next outgoing message of type *kind*; ``open`` checks
    and decrypts the next incoming one, which must be of one of *kinds*, and returns ``(kind, plaintext)``.
    *context* is bound to the message but neither sent nor encrypted (a reply's status code). Construction and
    reasons: this module's docstring, section 4.
    """

    def __init__(self, secret: str, nonce: str, cnonce: str, *, runner: bool) -> None:
        self.connection = connection_id(nonce, cnonce)
        to_runner = _Direction(secret, self.connection, _CLIENT_TO_RUNNER)
        to_client = _Direction(secret, self.connection, _RUNNER_TO_CLIENT)
        self._out, self._in = (to_client, to_runner) if runner else (to_runner, to_client)

    def _ad(self, direction: _Direction, kind: bytes, context: bytes) -> bytes:
        return b"".join((_AD_TAG, b"\n", direction.name, self.connection, kind, len(context).to_bytes(4, "big"),
                         context))  # fmt: skip

    def seal(self, plaintext: bytes, kind: bytes, context: bytes = b"") -> bytes:
        if kind not in _KINDS:
            raise ValueError("unknown message type")
        out = self._out
        nonce = out.next_nonce()
        sealed = kind + out.aead.encrypt(nonce, plaintext, self._ad(out, kind, context))
        out.seq += 1
        return sealed

    def open(self, sealed: bytes, kinds: Collection[bytes], context: bytes = b"") -> tuple[bytes, bytes]:
        if len(sealed) < SEAL_OVERHEAD:
            raise ChannelError("sealed message too short")
        kind = sealed[:1]
        if kind not in kinds:
            raise ChannelError("unexpected message type")
        incoming = self._in
        nonce = incoming.next_nonce()
        try:
            plaintext = incoming.aead.decrypt(nonce, sealed[1:], self._ad(incoming, kind, context))
        except InvalidTag:
            raise ChannelError("sealed message failed authentication") from None
        incoming.seq += 1
        return kind, plaintext
