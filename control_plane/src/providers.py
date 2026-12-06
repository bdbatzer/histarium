"""Model providers: the upstream credentials the control plane holds, and what the model proxy may forward.

Upstream credentials
    Each provider has one credential per server, of one of two kinds:

    - an API key the operator installs in ``<credentials_dir>/<provider>.env``
      (``/etc/histarium/credentials``, mounted read-only into the control plane
      only, never into a sandbox): exactly one ``KEY=value`` line from
      ``CREDENTIAL_KEYS`` (``ANTHROPIC_API_KEY=``, ``OPENAI_API_KEY=``). The file
      must be a regular file (not a symlink), at most 16 KiB, and neither
      world-readable nor group/world-writable;
    - or the control plane's own sign-in, made from the operator UI
      (``signin/``) and kept in ``<shared_dir>/credentials/`` (written by the
      operator, read by the proxy) because the control plane writes it: the Claude sign-in (``anthropic_login.py``, the
      OAuth token ``claude setup-token`` would make) and the ChatGPT login for
      Codex (``chatgpt_login.py``, whose refresh token rotates; requests go to
      the ChatGPT backend).

    Both kinds for one provider at once stop start-up. A provider with neither
    has its requests refused with 503 until the operator signs in. Google has one
    mode only, the control plane's own Google sign-in for Antigravity CLI
    (``google_login.py``): a ``google.env`` stops start-up (Gemini API keys are roadmap 7b). Codex in the
    sandbox is configured the same way for both OpenAI kinds (an API-key
    stand-in holding its session token).

Endpoint allowlist
    ``PROVIDER_SPECS`` lists, per provider, the exact ``(METHOD, path)`` pairs
    (``shared_data.definitions.PROVIDER_ENDPOINTS``, which the launcher's
    ``check`` command prints too) and query parameters the proxy forwards; everything else is refused before
    anything goes upstream. Anthropic allows only what Claude Code 2.1.325
    needs for inference with ``CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1``
    (``docs/harness-notes.md`` 1.2): ``POST /v1/messages`` and
    ``POST /v1/messages/count_tokens``, with the ``beta`` query parameter.
    OpenAI allows ``POST /v1/responses`` only: all Codex CLI 0.169.0 sends with
    the adapter's config (``docs/harness-notes.md``, section 2; compaction is a
    Responses call too). With the ChatGPT login it is sent to
    ``<chatgpt.upstream>/responses`` (``CHATGPT_PATHS``). Google allows exactly the Code Assist methods
    Antigravity CLI 1.5.23 calls (``PROVIDER_ENDPOINTS``, with the ``alt`` and ``page_size`` query parameters);
    its two telemetry calls are answered by the proxy itself (``LOCAL_ANSWERS``) and never forwarded.
    The allowlist restricts endpoints; what a request may ask the
    provider to run (tool types, feature headers) is ``provider_features.py``.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from shared_data.common import ModelProvider
from shared_data.definitions import PROVIDER_ENDPOINTS, PROVIDER_LOCAL_ENDPOINTS

CredentialKind = Literal["oauth", "api_key", "chatgpt"]
MAX_CREDENTIAL_FILE_BYTES = 16 * 1024

CREDENTIAL_KEYS: Mapping[ModelProvider, Mapping[str, CredentialKind]] = MappingProxyType(
    {
        ModelProvider.ANTHROPIC: MappingProxyType({"ANTHROPIC_API_KEY": "api_key"}),
        ModelProvider.OPENAI: MappingProxyType({"OPENAI_API_KEY": "api_key"}),
    }
)
SIGN_IN_ONLY = frozenset({ModelProvider.GOOGLE})  # one credential mode: the control plane's own sign-in, no key file


class CredentialError(ValueError):
    """A credential file exists but is unsafe or malformed. Messages never include the value."""


@dataclass(frozen=True)
class UpstreamCredential:
    provider: ModelProvider
    kind: CredentialKind
    value: str = field(repr=False)


@dataclass(frozen=True)
class QueryParameter:
    """A query parameter one path takes: its value must match *pattern* whole; *required*: it must be there."""

    pattern: re.Pattern[str]
    required: bool = False


@dataclass(frozen=True)
class ProviderSpec:
    provider: ModelProvider
    allowed: frozenset[tuple[str, str]]
    allowed_query_keys: frozenset[str] = frozenset()  # on every path, any value (when path_queries is None)
    path_queries: Mapping[str, Mapping[str, QueryParameter]] | None = None  # per path, exact (no other key, no repeat)
    oauth_beta: str | None = None  # anthropic-beta flag the upstream needs with an OAuth token
    chatgpt_paths: Mapping[str, str] = field(default_factory=dict)  # sandbox path -> path under chatgpt.upstream

    def allows(self, method: str, path: str) -> bool:
        return (method.upper(), path) in self.allowed

    def query_allowed(self, path: str, query: Mapping[str, str], keys: list[str]) -> bool:
        """Whether a request's query (*keys* in order, repeats included; *query* their values) may be forwarded."""
        if self.path_queries is None:
            return all(key in self.allowed_query_keys for key in keys)
        parameters = self.path_queries.get(path, {})
        if len(keys) != len(set(keys)):
            return False
        for key in keys:
            parameter = parameters.get(key)
            if parameter is None or not parameter.pattern.fullmatch(query[key]):
                return False
        return all(key in query for key, parameter in parameters.items() if parameter.required)


PROVIDER_SPECS: Mapping[ModelProvider, ProviderSpec] = MappingProxyType(
    {
        ModelProvider.ANTHROPIC: ProviderSpec(
            provider=ModelProvider.ANTHROPIC,
            allowed=PROVIDER_ENDPOINTS[ModelProvider.ANTHROPIC],
            allowed_query_keys=frozenset({"beta"}),
            oauth_beta="oauth-2025-04-20",
        ),
        ModelProvider.OPENAI: ProviderSpec(
            provider=ModelProvider.OPENAI,
            allowed=PROVIDER_ENDPOINTS[ModelProvider.OPENAI],
            chatgpt_paths=MappingProxyType({"/v1/responses": "/responses"}),
        ),
        ModelProvider.GOOGLE: ProviderSpec(
            provider=ModelProvider.GOOGLE,
            allowed=PROVIDER_ENDPOINTS[ModelProvider.GOOGLE],
            path_queries=MappingProxyType({
                # Only server-sent events: Google's other answer (one JSON array) is not what the recorder parses.
                "/v1internal:streamGenerateContent": MappingProxyType(
                    {"alt": QueryParameter(re.compile("sse"), required=True)}),
                "/v1internal/cascadeNuxes": MappingProxyType({"page_size": QueryParameter(re.compile("[0-9]{1,9}"))}),
            }),  # fmt: skip
        ),
    }
)


LOCAL_ANSWERS: Mapping[ModelProvider, frozenset[tuple[str, str]]] = PROVIDER_LOCAL_ENDPOINTS
"""Calls the model proxy answers itself with ``{}`` after the token checks, never forwarded (Antigravity's
``recordTrajectoryAnalytics``, which carries the prompts, and its onboarding ``setUserSettings``)."""


def _read_credential_file(path: Path) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise CredentialError(f"cannot open {path.name}: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CredentialError(f"{path.name} is not a regular file")
        if info.st_mode & (stat.S_IROTH | stat.S_IWOTH | stat.S_IWGRP):
            raise CredentialError(f"{path.name} must not be world-readable or group/world-writable")
        data = os.read(fd, MAX_CREDENTIAL_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_CREDENTIAL_FILE_BYTES:
        raise CredentialError(f"{path.name} is larger than {MAX_CREDENTIAL_FILE_BYTES} bytes")
    return data


def parse_credential(provider: ModelProvider, text: str, *, name: str = "credential file") -> UpstreamCredential:
    keys = CREDENTIAL_KEYS[provider]
    found: list[tuple[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or key not in keys:
            raise CredentialError(f"{name}: unexpected line (allowed keys: {', '.join(sorted(keys))})")
        value = value.strip().strip("'\"")
        found.append((key, value))
    if len(found) != 1:
        raise CredentialError(f"{name} must contain exactly one of {', '.join(sorted(keys))}")
    key, value = found[0]
    if not 8 <= len(value) <= 4096 or not value.isascii() or not value.isprintable() or " " in value:
        raise CredentialError(f"{name}: {key} must be 8-4096 printable ASCII characters without spaces")
    return UpstreamCredential(provider=provider, kind=keys[key], value=value)


def load_upstream_credentials(credentials_dir: Path) -> dict[ModelProvider, UpstreamCredential]:
    """Load ``<provider>.env`` for every provider that has one. Raises ``CredentialError`` on an unsafe file."""
    credentials: dict[ModelProvider, UpstreamCredential] = {}
    for provider in SIGN_IN_ONLY:
        if os.path.lexists(credentials_dir / f"{provider.value}.env"):
            raise CredentialError(f"{provider.value}.env is not used: {provider.value} uses the control plane's own "
                                  "sign-in only (no API-key mode); remove the file")  # fmt: skip
    for provider in CREDENTIAL_KEYS:
        path = credentials_dir / f"{provider.value}.env"
        try:
            data = _read_credential_file(path)
        except FileNotFoundError:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise CredentialError(f"{path.name} is not UTF-8") from None
        credentials[provider] = parse_credential(provider, text, name=path.name)
    return credentials
