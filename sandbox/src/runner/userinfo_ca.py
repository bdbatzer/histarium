"""The control plane's userinfo CA for Antigravity sessions: fetched from the proxy, bundled with the system roots.

agy validates its (stand-in) token with ``GET https://www.googleapis.com/oauth2/v2/userinfo``. The control plane's
forward proxy answers exactly that request for agy sessions itself, under a leaf certificate from a CA whose key
never leaves the proxy container and which may sign only ``www.googleapis.com`` (an X.509 name constraint). The
runner fetches that CA's certificate from the proxy at each agy session start (``GET
<forward proxy>/histarium/userinfo-ca.pem``, authenticated with the session's token) and writes the system roots
plus it to the file ``SSL_CERT_FILE`` names (``adapters.antigravity.ca_bundle_path``). A missing or malformed
answer fails the start (``launch_failed``): agy without it fails every prompt.

The certificate is public; the runner checks only that the answer is one bounded PEM certificate. The bundle is in
the session's HOME, which the harness can change: it can only make its own TLS trust something else.
"""

from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path

import aiohttp

CA_PATH = "/histarium/userinfo-ca.pem"
MAX_PEM_BYTES = 16 * 1024
MAX_SYSTEM_BUNDLE_BYTES = 4 * 1024 * 1024
FETCH_TIMEOUT_SECONDS = 10.0
_ONE_CERTIFICATE = re.compile(
    rb"\A-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]{64,12000}-----END CERTIFICATE-----\r?\n?\Z"
)


class CaUnavailable(Exception):
    """The proxy did not hand out its userinfo CA (the message says why; never a token)."""


async def fetch_ca(forward_proxy_url: str, session_token: str) -> bytes:
    url = forward_proxy_url.rstrip("/") + CA_PATH
    headers = {"Authorization": f"Bearer {session_token}"}
    try:
        async with asyncio.timeout(FETCH_TIMEOUT_SECONDS), aiohttp.ClientSession() as http:
            async with http.get(url, headers=headers, allow_redirects=False) as response:
                body = await response.content.read(MAX_PEM_BYTES + 1)
                status = response.status
    except (aiohttp.ClientError, TimeoutError) as exc:
        raise CaUnavailable(f"the control plane's CA could not be fetched ({type(exc).__name__})") from None
    if status != 200:
        raise CaUnavailable(f"the control plane answered HTTP {status} for its CA")
    if len(body) > MAX_PEM_BYTES or not _ONE_CERTIFICATE.match(body):
        raise CaUnavailable("the control plane's CA answer is not one PEM certificate")
    return body if body.endswith(b"\n") else body + b"\n"


def write_bundle(path: Path, system_bundle: Path, ca_pem: bytes) -> None:
    """Write the system roots plus *ca_pem* to *path* (0644 in the session HOME, never following a link)."""
    with open(system_bundle, "rb") as handle:
        roots = handle.read(MAX_SYSTEM_BUNDLE_BYTES + 1)
    if len(roots) > MAX_SYSTEM_BUNDLE_BYTES or b"-----BEGIN CERTIFICATE-----" not in roots:
        raise CaUnavailable(f"{system_bundle} is not a CA bundle")
    if not roots.endswith(b"\n"):
        roots += b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(roots + ca_pem)
