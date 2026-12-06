"""One line saying why an upstream could not be reached (DNS, connect, TLS, timeout), for the operator.

Used by the provider status check and the sign-in flows (``signin/``) and by ChatGPT refreshes. These are
system problems: they are shown to the operator and logged, never raised as security events.
"""

from __future__ import annotations

from urllib.parse import urlsplit

import aiohttp

MAX_REASON = 300


def describe_network_error(exc: BaseException, url: str) -> str:
    host = urlsplit(url).hostname or url
    if isinstance(exc, aiohttp.ClientConnectorDNSError):
        text = f"DNS lookup for {host} failed"
    elif isinstance(exc, aiohttp.ClientConnectorCertificateError):
        text = f"TLS certificate of {host} was not accepted: {exc.certificate_error}"
    elif isinstance(exc, aiohttp.ClientSSLError):
        text = f"TLS handshake with {host} failed"
    elif isinstance(exc, aiohttp.ClientConnectorError):
        text = f"cannot connect to {host}: {exc.os_error.strerror or type(exc.os_error).__name__}"
    elif isinstance(exc, TimeoutError | aiohttp.ServerTimeoutError):
        text = f"{host} did not answer in time"
    else:
        text = f"request to {host} failed ({type(exc).__name__})"
    return text[:MAX_REASON]
