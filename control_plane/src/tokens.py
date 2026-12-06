"""Opaque per-session proxy tokens.

A token is ``gst_`` plus 32 random bytes in base64url (47 characters), which
satisfies ``shared_data.sessions.StartSession.session_token``. Only its SHA-256
is stored; the raw value exists once, when the supervisor issues it and passes
it to the runner. 256 bits of entropy make a plain (unsalted) hash safe: there
is nothing to brute-force.

The harness presents it where its provider expects a credential (Claude Code:
``Authorization: Bearer`` from ``CLAUDE_CODE_OAUTH_TOKEN``, or ``x-api-key``),
and on the forward proxy as ``Proxy-Authorization`` (Basic, any user name and
the token as password, as ``HTTPS_PROXY=http://histarium:<token>@control-plane:8080``
produces; or Bearer).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets

TOKEN_PREFIX = "gst_"
TOKEN_PATTERN = re.compile(r"gst_[A-Za-z0-9_-]{43}")
MAX_PRESENTED_LENGTH = 512


def mint_session_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def looks_like_token(value: str) -> bool:
    return TOKEN_PATTERN.fullmatch(value) is not None


def bearer_value(header: str | None) -> str | None:
    """The credential from ``Authorization: Bearer <x>``, or None."""
    if not header or len(header) > MAX_PRESENTED_LENGTH:
        return None
    scheme, _, value = header.strip().partition(" ")
    if scheme.lower() != "bearer":
        return None
    value = value.strip()
    return value or None


def proxy_authorization_token(header: str | None) -> str | None:
    """The session token from ``Proxy-Authorization`` (Basic with the token as password, or Bearer)."""
    if not header or len(header) > MAX_PRESENTED_LENGTH:
        return None
    scheme, _, value = header.strip().partition(" ")
    if scheme.lower() == "bearer":
        return value.strip() or None
    if scheme.lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(value.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    _user, sep, password = decoded.partition(":")
    return password if sep and password else None
