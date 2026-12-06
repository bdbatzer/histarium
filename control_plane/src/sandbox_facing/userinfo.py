"""Antigravity's token check, answered by the forward proxy: a narrow, deliberate TLS interception.

agy 1.5.23 validates its token with ``GET https://www.googleapis.com/oauth2/v2/userinfo`` before every prompt, a
host ``CLOUD_CODE_URL`` does not move, and fails every prompt ("Eligibility check failed") when that request fails.
The token it holds is a stand-in (its session token), which Google would refuse, and the real Google token never
enters a sandbox. So, for Antigravity sessions only, the forward proxy terminates ``CONNECT www.googleapis.com:443``
itself (``forward_proxy.ForwardProxy``):

- the TLS server certificate is a leaf for ``www.googleapis.com`` signed by the **userinfo CA**, which agy trusts
  through ``SSL_CERT_FILE`` (the system roots plus this CA; ``sandbox/src/runner/userinfo_ca.py``);
- exactly one request is answered, ``GET /oauth2/v2/userinfo``, with a synthetic profile
  (``agent@histarium.invalid``: never the operator's account); any other method or path gets 403 and an
  ``egress_denied`` event; nothing is ever forwarded and no connection to Google is made;
- every other Google host, and this host for every other harness, is handled as before (refused unless it is one
  of the sandbox's ``extra_domains``).

The CA is the proxy's alone. Its key is generated on the proxy's first start and kept in its own state,
``<proxy_state_dir>/userinfo-ca/ca.key`` (0600, owned by the proxy's uid, in a 0700 directory): the operator
container mounts only ``<proxy_state_dir>/relay`` and no sandbox mounts any of it. It persists across proxy restarts
so running agy sessions keep trusting it. It may sign only ``www.googleapis.com``: an X.509 name constraint
(critical, permitted DNS subtree ``www.googleapis.com``, which Go's verifier enforces; excluded IP subtrees
``0.0.0.0/0`` and ``::/0``), path length 0. The leaf lives
in memory only (a new one, valid 7 days, at start and whenever it is within a day of expiring). A key or certificate
file that is missing alone, not the proxy's, not private, a symlink, or not the expected CA stops the proxy.

``GET /histarium/userinfo-ca.pem`` on the sandbox-facing port hands the CA certificate (public) to an Antigravity
session's runner, authenticated with that session's token (``model_proxy.handle_userinfo_ca``).
"""

from __future__ import annotations

import contextlib
import datetime as dt
import ipaddress
import os
import secrets
import ssl
import stat
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

USERINFO_HOST = "www.googleapis.com"
USERINFO_PATH = "/oauth2/v2/userinfo"
SYNTHETIC_PROFILE = {
    "id": "000000000000000000000",
    "email": "agent@histarium.invalid",
    "verified_email": True,
    "name": "Histarium agent",
    "given_name": "Histarium",
    "family_name": "agent",
    "picture": "",
}
CA_COMMON_NAME = "Histarium userinfo CA (www.googleapis.com only)"
CA_LIFETIME = dt.timedelta(days=3650)
LEAF_LIFETIME = dt.timedelta(days=7)
LEAF_RENEW_BEFORE = dt.timedelta(days=1)
MAX_FILE_BYTES = 16 * 1024


class UserinfoCaError(RuntimeError):
    """The userinfo CA's files are unusable (the message never includes key material)."""


@dataclass(frozen=True)
class _Leaf:
    context: ssl.SSLContext
    not_after: dt.datetime


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _read_private(path: Path, owner_uid: int, *, secret: bool) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise UserinfoCaError(f"cannot open {path.name}: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UserinfoCaError(f"{path.name} is not a regular file")
        if info.st_uid != owner_uid:
            raise UserinfoCaError(f"{path.name} must be owned by the proxy's uid ({owner_uid})")
        if secret and info.st_mode & 0o077:
            raise UserinfoCaError(f"{path.name} must be mode 0600")
        data = os.read(fd, MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_FILE_BYTES:
        raise UserinfoCaError(f"{path.name} is too large")
    return data


def _write_new(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _name_constraint() -> x509.NameConstraints:
    """Only ``www.googleapis.com``, and no IP address at all (a verifier that would accept an IP SAN under a DNS-only
    permitted subtree still refuses it)."""
    return x509.NameConstraints(
        permitted_subtrees=[x509.DNSName(USERINFO_HOST)],
        excluded_subtrees=[x509.IPAddress(ipaddress.IPv4Network("0.0.0.0/0")),
                           x509.IPAddress(ipaddress.IPv6Network("::/0"))],
    )  # fmt: skip


class UserinfoCa:
    """The userinfo CA (key in the proxy's state) and the in-memory leaf it signs for ``www.googleapis.com``."""

    def __init__(self, directory: Path, key: ec.EllipticCurvePrivateKey, certificate: x509.Certificate) -> None:
        self._directory = directory
        self._key = key
        self.certificate = certificate
        self._leaf: _Leaf | None = None

    @property
    def pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    @classmethod
    def load_or_create(cls, directory: Path, *, owner_uid: int) -> UserinfoCa:
        """The CA in *directory* (``<proxy_state_dir>/userinfo-ca``), made on first use. Raises ``UserinfoCaError``."""
        directory.parent.mkdir(mode=0o700, parents=True, exist_ok=True)  # the proxy's state dir (deploy makes it)
        with contextlib.suppress(FileExistsError):
            os.mkdir(directory, 0o700)
        info = os.lstat(directory)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner_uid or info.st_mode & 0o077:
            raise UserinfoCaError(f"{directory} must be a 0700 directory owned by the proxy's uid")
        key_path, cert_path = directory / "ca.key", directory / "ca.pem"
        present = (os.path.lexists(key_path), os.path.lexists(cert_path))
        if present == (False, False):
            key = ec.generate_private_key(ec.SECP256R1())
            certificate = _ca_certificate(key)
            _write_new(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()), 0o600)  # fmt: skip
            _write_new(cert_path, certificate.public_bytes(serialization.Encoding.PEM), 0o644)
            return cls(directory, key, certificate)
        if present != (True, True):
            raise UserinfoCaError(f"{directory} holds only one of ca.key and ca.pem; remove it to make a new CA")
        try:
            loaded = serialization.load_pem_private_key(_read_private(key_path, owner_uid, secret=True), password=None)
            certificate = x509.load_pem_x509_certificate(_read_private(cert_path, owner_uid, secret=False))
        except ValueError:
            raise UserinfoCaError(f"{directory} holds no readable key and certificate") from None
        if not isinstance(loaded, ec.EllipticCurvePrivateKey) or loaded.public_key() != certificate.public_key():
            raise UserinfoCaError("ca.key and ca.pem do not belong together")
        key = loaded
        try:
            constraints = certificate.extensions.get_extension_for_class(x509.NameConstraints)
            basic = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        except x509.ExtensionNotFound:
            raise UserinfoCaError("ca.pem is not Histarium's name-constrained userinfo CA") from None
        if constraints.value != _name_constraint() or not constraints.critical or basic.value.path_length != 0:
            raise UserinfoCaError("ca.pem is not Histarium's name-constrained userinfo CA (one made before the IP "
                                  "exclusions? remove the userinfo-ca directory: the proxy makes a new one)")
        if certificate.not_valid_after_utc <= _now() + LEAF_LIFETIME:
            raise UserinfoCaError("the userinfo CA expires within a week; remove its directory to make a new one")
        return cls(directory, key, certificate)

    def server_context(self) -> ssl.SSLContext:
        """A TLS server context with a current leaf for ``www.googleapis.com`` (HTTP/1.1 only)."""
        leaf = self._leaf
        if leaf is None or leaf.not_after - LEAF_RENEW_BEFORE <= _now():
            leaf = self._leaf = self._new_leaf()
        return leaf.context

    def _new_leaf(self) -> _Leaf:
        key = ec.generate_private_key(ec.SECP256R1())
        now = _now()
        certificate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, USERINFO_HOST)]))
            .issuer_name(self.certificate.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1))
            .not_valid_after(now + LEAF_LIFETIME)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(USERINFO_HOST)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False),
                           critical=True)  # fmt: skip
            .sign(self._key, hashes.SHA256())
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(["http/1.1"])
        # ssl loads a chain only from a file: written 0600 in the proxy's own CA directory, unlinked at once.
        scratch = self._directory / f".leaf-{secrets.token_hex(8)}.pem"
        _write_new(scratch, certificate.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), 0o600)
        try:
            context.load_cert_chain(scratch)
        finally:
            os.unlink(scratch)
        return _Leaf(context, now + LEAF_LIFETIME)


def _ca_certificate(key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
    now = _now()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + CA_LIFETIME)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)  # fmt: skip
        .add_extension(_name_constraint(), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
