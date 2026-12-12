"""Web Push from the operator: message encryption (RFC 8291, ``aes128gcm`` of RFC 8188) and VAPID (RFC 8292).

The push service (Google's, Mozilla's, Apple's, Microsoft's) only relays: the payload is encrypted to the
browser's key, so the service sees the size and the time, never the content. The content is a ``PushNotice``
anyway (a kind and where, never what).

Only the push services in ``PUSH_SERVICE_HOSTS`` are ever contacted: a subscription endpoint elsewhere is refused
when the browser registers it, so a forged subscription cannot make the operator send requests to arbitrary hosts.

The VAPID key is the operator's own (``<state_dir>/web-push-key.pem``, 0600), made on first start with
``[web_push]`` configured. Replacing it ends every subscription (browsers bind theirs to the key).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import struct
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger(__name__)

RECORD_SIZE = 4096
MAX_PAYLOAD_BYTES = 3000  # well within one record and every push service's limit (4 KiB)
VAPID_LIFETIME_SECONDS = 12 * 3600  # RFC 8292: at most 24 hours
SEND_TIMEOUT_SECONDS = 15.0
PUSH_SERVICE_HOSTS = (
    "fcm.googleapis.com",  # Chrome, Edge on Android, Chromium browsers
    "updates.push.services.mozilla.com",  # Firefox
    "web.push.apple.com",  # Safari and home-screen web apps on iOS, iPadOS and macOS
)
PUSH_SERVICE_SUFFIXES = (".push.apple.com", ".notify.windows.com")  # Apple's regional hosts; Edge on Windows


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def is_push_service(endpoint: str) -> bool:
    """True for an https URL on a known push service, without credentials, port or fragment."""
    try:
        parts = urlsplit(endpoint)
        port = parts.port
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or parts.username or parts.password or port not in (None, 443) or parts.fragment:
        return False
    return host in PUSH_SERVICE_HOSTS or any(host.endswith(suffix) and len(host) > len(suffix)
                                             for suffix in PUSH_SERVICE_SUFFIXES)  # fmt: skip


def _public_bytes(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


@dataclass(frozen=True)
class DerivedKeys:
    """RFC 8291 section 3.4 and RFC 8188 section 2.2 (kept apart so the RFC's example values can be checked)."""

    cek: bytes
    nonce: bytes


def derive_keys(*, ecdh_secret: bytes, auth_secret: bytes, ua_public: bytes, as_public: bytes, salt: bytes
                ) -> DerivedKeys:  # fmt: skip
    prk_key = _hmac(auth_secret, ecdh_secret)
    ikm = _hmac(prk_key, b"WebPush: info\x00" + ua_public + as_public + b"\x01")
    prk = _hmac(salt, ikm)
    cek = _hmac(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = _hmac(prk, b"Content-Encoding: nonce\x00\x01")[:12]
    return DerivedKeys(cek=cek, nonce=nonce)


def encrypt(plaintext: bytes, *, ua_public: bytes, auth_secret: bytes,
            as_private: ec.EllipticCurvePrivateKey | None = None, salt: bytes | None = None) -> bytes:  # fmt: skip
    """One ``aes128gcm`` record for the browser with public key *ua_public*: header, then ciphertext.

    *as_private* and *salt* are fresh per message; they are parameters only for the RFC's test vector.
    """
    if len(plaintext) > MAX_PAYLOAD_BYTES:
        raise ValueError("push payload too large")
    as_private = as_private or ec.generate_private_key(ec.SECP256R1())
    salt = salt or os.urandom(16)
    as_public = _public_bytes(as_private.public_key())
    ua_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
    secret = as_private.exchange(ec.ECDH(), ua_key)
    keys = derive_keys(ecdh_secret=secret, auth_secret=auth_secret, ua_public=ua_public, as_public=as_public,
                       salt=salt)  # fmt: skip
    ciphertext = AESGCM(keys.cek).encrypt(keys.nonce, plaintext + b"\x02", None)  # 0x02: the last (only) record
    return salt + struct.pack("!IB", RECORD_SIZE, len(as_public)) + as_public + ciphertext


class VapidKey:
    """The operator's application server key (ES256)."""

    def __init__(self, private: ec.EllipticCurvePrivateKey, contact: str) -> None:
        self._private = private
        self.contact = contact
        self.public = _public_bytes(private.public_key())

    @classmethod
    def load_or_create(cls, path: Path, contact: str) -> VapidKey:
        """Read the PEM at *path*, or make one (0600, never replacing a file that appeared meanwhile)."""
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            private = ec.generate_private_key(ec.SECP256R1())
            data = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption())  # fmt: skip
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            logger.info("made a new Web Push key at %s", path)
        key = serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
            raise ValueError(f"{path} is not a P-256 private key")
        return cls(key, contact)

    @property
    def public_b64(self) -> str:
        return b64url(self.public)

    def authorization(self, endpoint: str, *, now: float | None = None) -> str:
        """The ``Authorization: vapid t=<JWT>, k=<key>`` header for a request to *endpoint*'s origin."""
        parts = urlsplit(endpoint)
        claims = {"aud": f"{parts.scheme}://{parts.netloc}", "exp": int((now or time.time()) + VAPID_LIFETIME_SECONDS),
                  "sub": self.contact}  # fmt: skip
        header = b64url(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
        body = b64url(json.dumps(claims, separators=(",", ":")).encode())
        signing_input = f"{header}.{body}".encode("ascii")
        r, s = decode_dss_signature(self._private.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        signature = b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        return f"vapid t={header}.{body}.{signature}, k={self.public_b64}"


class Delivery(StrEnum):
    SENT = "sent"
    GONE = "gone"  # 404 / 410: the browser unsubscribed or the subscription expired; forget it
    FAILED = "failed"  # anything else; the notice is dropped (notifications never hold anything up)


class Urgency(StrEnum):
    NORMAL = "normal"
    HIGH = "high"


@dataclass(frozen=True)
class Target:
    endpoint: str
    p256dh: str
    auth: str


async def send(session: aiohttp.ClientSession, key: VapidKey, target: Target, payload: bytes, *,
               ttl_seconds: int, urgency: Urgency) -> Delivery:  # fmt: skip
    """Encrypt *payload* for *target* and post it to its push service."""
    if not is_push_service(target.endpoint):
        return Delivery.GONE  # stored before a host was dropped from the list
    body = encrypt(payload, ua_public=b64url_decode(target.p256dh), auth_secret=b64url_decode(target.auth))
    headers = {
        "Authorization": key.authorization(target.endpoint),
        "Content-Encoding": "aes128gcm",
        "Content-Type": "application/octet-stream",
        "TTL": str(ttl_seconds),
        "Urgency": urgency.value,
    }
    try:
        async with session.post(target.endpoint, data=body, headers=headers, allow_redirects=False,
                                timeout=aiohttp.ClientTimeout(total=SEND_TIMEOUT_SECONDS)) as response:  # fmt: skip
            status = response.status
            detail = (await response.content.read(300)).decode("utf-8", "replace") if status >= 300 else ""
    except (aiohttp.ClientError, TimeoutError) as exc:
        logger.warning("Web Push to %s failed: %s", urlsplit(target.endpoint).hostname, exc.__class__.__name__)
        return Delivery.FAILED
    if 200 <= status < 300:
        return Delivery.SENT
    if status in (404, 410):
        return Delivery.GONE
    logger.warning("Web Push to %s refused (HTTP %d): %s", urlsplit(target.endpoint).hostname, status,
                   " ".join(detail.split())[:200])  # fmt: skip
    return Delivery.FAILED
