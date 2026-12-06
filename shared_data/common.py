"""Primitives shared by every Histarium contract module.

Base model
    ``ContractModel`` is the base of every contract: ``extra="forbid"`` (unknown
    fields are errors), ``frozen=True`` (instances are immutable values),
    ``strict=True`` (no type coercion: ``"4"`` is not an int, ``1`` is not a
    bool) and ``hide_input_in_errors=True`` (validation errors never echo the
    rejected input, which may be a token or a secret-rule literal).

    Strict mode accepts JSON-native forms only when parsing JSON. Wire messages
    are therefore parsed with ``Model.model_validate_json(raw)``; Python callers
    construct models with real enum members and tuples.

Identifiers
    ``Slug`` names a project/sandbox. It is used in Docker container and network
    names and in host paths, so it is lowercase ASCII, path-safe and short.
    ``OpaqueId`` names sessions, approval requests and events; it is path-safe
    because the session runner derives per-session directories from it.

Harnesses and providers
    ``Harness`` is the closed set of CLI harnesses Histarium can cage, and
    ``ModelProvider`` the closed set of upstream model providers. Which
    providers a sandbox may reach is never configured directly; it is derived
    from its harnesses by ``definitions.allowed_providers``.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime
from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints


class ContractModel(BaseModel):
    """Base for every shared contract: strict, closed and immutable."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        hide_input_in_errors=True,
        validate_default=True,
    )


# ---------------------------------------------------------------------------
# Identifiers and bounded scalars
# ---------------------------------------------------------------------------

SLUG_MAX_LENGTH = 32
SLUG_PATTERN = r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$"
_SLUG_RE = re.compile(SLUG_PATTERN)

Slug = Annotated[str, StringConstraints(pattern=SLUG_PATTERN, max_length=SLUG_MAX_LENGTH)]
"""Project/sandbox name: 1-32 chars of ``[a-z0-9-]``, no leading or trailing hyphen."""

OPAQUE_ID_PATTERN = r"^[a-z0-9][a-z0-9-]{6,62}[a-z0-9]$"
OpaqueId = Annotated[str, StringConstraints(pattern=OPAQUE_ID_PATTERN)]
"""Session, request and event ids: 8-64 chars of ``[a-z0-9-]``; safe as a path component."""

SessionId = OpaqueId
RequestId = OpaqueId
EventId = OpaqueId

NAME_PATTERN = r"^[a-z][a-z0-9_-]{0,63}$"
Name = Annotated[str, StringConstraints(pattern=NAME_PATTERN)]
"""Short operator-chosen name (secret rules, MCP tools): 1-64 chars, starts with a letter."""

MODEL_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$"
ModelId = Annotated[str, StringConstraints(pattern=MODEL_ID_PATTERN)]
"""Upstream model identifier such as ``claude-opus-5-5`` or ``gpt-5.5``."""

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


def _require_aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return value


Timestamp = Annotated[datetime, AfterValidator(_require_aware)]
"""Timezone-aware datetime; naive datetimes are rejected."""

NonNegativeInt = Annotated[int, Field(ge=0, le=2**53 - 1)]


def is_slug(value: str) -> bool:
    """Return True if *value* is a valid project/sandbox slug (no side effects)."""
    return len(value) <= SLUG_MAX_LENGTH and _SLUG_RE.fullmatch(value) is not None


def new_opaque_id() -> str:
    """Mint a random id that satisfies ``OpaqueId`` (32 lowercase hex chars)."""
    return secrets.token_hex(16)


# ---------------------------------------------------------------------------
# Harnesses and providers
# ---------------------------------------------------------------------------


class Harness(StrEnum):
    CLAUDE_CODE = "claude-code"
    CODEX = "codex"
    ANTIGRAVITY = "antigravity"


class ModelProvider(StrEnum):
    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    GOOGLE = "google"


# ---------------------------------------------------------------------------
# DNS hostnames (sandbox egress allowlist entries and egress approvals)
# ---------------------------------------------------------------------------

HOSTNAME_MAX_LENGTH = 253
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Names that resolve to the host, the local network, a tailnet, cloud metadata or
# nowhere. Matched as the whole name or as a suffix (``x.internal``). This is a
# config-time guard only: the forward proxy must still check resolved addresses,
# because any public name can be pointed at a private address.
BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    "localhost",
    "local",
    "internal",
    "intranet",
    "lan",
    "home",
    "home.arpa",
    "corp",
    "private",
    "localdomain",
    "arpa",  # reverse-DNS zones (in-addr.arpa, ip6.arpa)
    "test",
    "example",
    "invalid",
    "onion",
    "ts.net",  # Tailscale MagicDNS
    "tailscale.net",
    "beta.tailscale.net",
    # Public wildcard DNS services that answer with an IP embedded in the name.
    "nip.io",
    "sslip.io",
    "xip.io",
    "localtest.me",
    "lvh.me",
)


def normalize_hostname(value: str) -> str:
    """Validate a DNS hostname and return it lowercased, or raise ``ValueError``.

    Accepted: two or more LDH labels (letters, digits, hyphens; punycode ``xn--``
    is fine), each 1-63 chars, 253 chars total, with an alphabetic top-level label.
    Rejected: IP literals in any spelling, wildcards, ports, schemes, paths,
    trailing dots, non-ASCII, single-label names and the names in
    ``BLOCKED_HOSTNAME_SUFFIXES``. Error messages name the rule, not the input.
    """
    if not isinstance(value, str):
        raise ValueError("hostname must be a string")
    if not value or len(value) > HOSTNAME_MAX_LENGTH:
        raise ValueError(f"hostname must be 1-{HOSTNAME_MAX_LENGTH} characters")
    if not value.isascii():
        raise ValueError("hostname must be ASCII (use punycode for internationalized names)")
    host = value.lower()
    if any(ch in host for ch in "*:/@[] \t\r\n"):
        raise ValueError("hostname must not contain wildcards, ports, schemes, paths or whitespace")
    if host.endswith("."):
        raise ValueError("hostname must not end with a dot")
    labels = host.split(".")
    if len(labels) < 2:
        raise ValueError("hostname must have at least two labels")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise ValueError("hostname labels must be 1-63 letters, digits or hyphens, not starting or ending with '-'")
    if not labels[-1].isalpha() and not labels[-1].startswith("xn--"):
        # Rejects dotted-decimal, octal and hex IPv4 spellings such as 127.1 or 0x7f.0.0.1.
        raise ValueError("hostname top-level label must be alphabetic (IP literals are not allowed)")
    for suffix in BLOCKED_HOSTNAME_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            raise ValueError(f"hostname under '.{suffix}' is not allowed (local, internal or tailnet name)")
    return host


Hostname = Annotated[str, AfterValidator(normalize_hostname)]
"""A validated, lowercased public DNS hostname. See ``normalize_hostname``."""

Port = Annotated[int, Field(ge=1, le=65535)]


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------


class EventSource(StrEnum):
    """Who observed an event. Assigned by the receiver, never taken from the sender's message."""

    CONTROL_PLANE = "control_plane"  # observed or decided by the operator side of the control plane
    PROXY = "proxy"  # observed by the sandbox-facing proxy and reported over its RPC (it parses sandbox traffic)
    LAUNCHER = "launcher"  # observed by the host sandbox launcher from the container engine
    SANDBOX_REPORTED = "sandbox_reported"  # claimed by the session runner or a harness hook; untrusted
