"""Everything the sandbox-facing handlers share, built once per process (``server.py``).

The proxy holds no operator authority: ``access`` is its read-only view of ``access.db`` and ``rpc`` its
narrow channel to the operator (``operator_link.py``); there is no store it can write and no launcher.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Coroutine
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import aiohttp
from shared_data.common import ModelProvider
from shared_data.operator_api import SecurityEventKind

from ..config import ControlPlaneConfig
from ..connections import ConnectionRegistry
from ..observability.activity import ActivityLogger
from ..rpc.client import RpcClient
from ..security.rate_limit import SlidingWindowRateLimiter
from ..security.redaction import Redactor
from ..security.secret_scanner import SecretPolicy, build_secret_policy, credential_rule
from ..store import AccessUnavailable, AsyncAccess, SandboxPolicy, TokenCheck, TokenStatus
from .binding import Arrival, NetworkBinding
from .credentials import LiveCredentials
from .limits import RequestBudget
from .operator_link import ProxyEvents, ProxyRecorder, ProxyStopper
from .userinfo import UserinfoCa

logger = logging.getLogger(__name__)


RETIRED_VALUES_KEPT = 16  # replaced credential values still trip the wire (they never entered a sandbox either)


class PolicyCache:
    """Compiled secret policies per sandbox definition snapshot (policy, not authorization, is cached).

    The credential tripwire holds every upstream credential the control plane holds (``LiveCredentials``:
    the API keys, the Claude sign-in, the ChatGPT login's current tokens) and the last replaced ones (a
    ChatGPT rotation, a new sign-in). Every use first lets the credentials reload changed sign-in files, and a
    change rebuilds every policy before the next request is scanned.
    """

    def __init__(self, credentials: LiveCredentials) -> None:
        self._credentials = credentials
        self._generation = -1
        self._seen: tuple[tuple[ModelProvider, str], ...] = ()
        self._retired: list[tuple[ModelProvider, str]] = []
        self._current()

    def _current(self) -> None:
        self._credentials.poll()
        generation = self._credentials.generation
        if generation == self._generation:
            return
        self._generation = generation
        current = self._credentials.secret_values()
        for value in self._seen:
            if value not in current and value not in self._retired:
                self._retired.append(value)
        del self._retired[:-RETIRED_VALUES_KEPT]
        self._seen = current
        self._credential_rules = tuple(credential_rule(p, v) for p, v in (*current, *self._retired))
        self._global = build_secret_policy(credentials=self._credential_rules)
        self._cache: dict[tuple[str, str | None], SecretPolicy] = {}

    @property
    def global_redactor(self) -> Redactor:
        self._current()
        return self._global.redactor

    def for_sandbox(self, record: SandboxPolicy | None) -> SecretPolicy:
        self._current()
        if record is None or record.definition is None:
            return self._global
        key = (record.name, record.definition_sha256)
        policy = self._cache.get(key)
        if policy is None:
            policy = build_secret_policy(
                credentials=self._credential_rules, project=record.definition.secret_rules
            )
            self._cache = {k: v for k, v in self._cache.items() if k[0] != record.name}
            self._cache[key] = policy
        return policy


SUSPENDED_RETRY_AFTER_SECONDS = 2
"""A frozen sandbox's token is answered 503 with ``Retry-After`` (and, to the model proxy's clients,
``x-should-retry: true``), never 401: a harness that sees a 401 decides its credential is bad. Captured on the Mac
against a local fake endpoint (2026-12-04): Claude Code 2.1.325 with its OAuth token (as the runner sets it) gives up
after one retry of a 401 ("Failed to authenticate"), but retries 503 for minutes with growing back-off, following
``Retry-After``; Codex 0.169.0 retries 503 about 30 times, ``Retry-After`` apart, and a 401 only six times within
about 6 s. The relevant window is short: after the launcher confirmed the thaw and before the suspension is lifted
(while frozen, nothing in the sandbox runs), so 2 s keeps the harnesses close behind the Resume."""

_REJECTION_TEXT = {
    TokenStatus.UNKNOWN: "unknown session token",
    TokenStatus.REVOKED: "revoked session token (or a token of an ended session)",
    TokenStatus.SUSPENDED: "token of a frozen sandbox (suspended until the operator resumes it)",
    TokenStatus.ACCESS_CUT_OFF: "token of a cut-off sandbox",
}


@dataclass
class SandboxFacingContext:
    config: ControlPlaneConfig
    access: AsyncAccess
    rpc: RpcClient
    events: ProxyEvents
    registry: ConnectionRegistry
    stopper: ProxyStopper
    binding: NetworkBinding
    activity: ActivityLogger
    credentials: LiveCredentials
    upstream: aiohttp.ClientSession
    policies: PolicyCache
    session_limiter: SlidingWindowRateLimiter
    auth_failure_limiter: SlidingWindowRateLimiter
    connect_limiter: SlidingWindowRateLimiter
    budget: RequestBudget
    recorder: ProxyRecorder
    userinfo: UserinfoCa  # Antigravity's token check (userinfo.py)
    background: set[asyncio.Task[Any]] = field(default_factory=set)
    notices_sent: dict[ModelProvider, datetime] = field(default_factory=dict)  # credential notices, rate-limited
    suspended_audited: dict[str, int | None] = field(default_factory=dict)  # session -> the freeze its refusal audited

    async def check_token(self, token_hash: str) -> TokenCheck:
        """The token's state in ``access.db``; a sandbox blocked here (a freeze in flight) counts as suspended.

        Raises ``AccessUnavailable`` when ``access.db`` cannot be read (the caller refuses the request).
        """
        check = await self.access.run(lambda a: a.check_token(token_hash))
        if check.valid and check.binding is not None and check.binding.sandbox in self.stopper.blocked:
            return TokenCheck(TokenStatus.SUSPENDED, token_hash, check.binding)
        return check

    async def sandbox(self, name: str) -> SandboxPolicy | None:
        return await self.access.run(lambda a: a.get_sandbox(name))

    def spawn(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
        """Run *coro* in the background, kept alive and awaited at shutdown."""
        task = asyncio.create_task(coro)
        self.background.add(task)
        task.add_done_callback(self.background.discard)
        return task

    async def credential_rejected(
        self,
        *,
        check: TokenCheck | None,
        arrival: Arrival,
        channel: str,
        detail: str | None = None,
    ) -> None:
        """Audit a refused credential and raise a security event when a sandbox can be named."""
        sandbox = check.binding.sandbox if check is not None and check.binding is not None else arrival.sandbox
        session_id = check.binding.session_id if check is not None and check.binding is not None else None
        reason = detail or (_REJECTION_TEXT[check.status] if check is not None else "missing or malformed token")
        await self.activity.record_security_audit(
            event=channel, outcome="credential_rejected", client=arrival.peer, sandbox=sandbox,
            session_id=session_id, metadata={"reason": reason},
        )  # fmt: skip
        if sandbox is not None:
            await self.events.emit(
                sandbox=sandbox,
                session_id=session_id,
                kind=SecurityEventKind.CREDENTIAL_REJECTED,
                summary=f"{channel}: {reason} from {arrival.peer}",
            )

    async def access_suspended(self, *, check: TokenCheck, arrival: Arrival, channel: str) -> None:
        """Audit a request on a frozen sandbox's (suspended) token: the first one per session and freeze (the sandbox's
        newest cutoff) only, so retries never flood the audit log. Not a security event and not an authentication
        failure: the token is valid again after Resume, and the harness is told to retry. The caller has already
        charged the request to the session's rate limit."""
        assert check.binding is not None
        session_id, sandbox = check.binding.session_id, check.binding.sandbox
        try:
            freeze = await self.access.run(lambda a: a.latest_cutoff(sandbox))
        except AccessUnavailable:
            freeze = None
        if session_id in self.suspended_audited and self.suspended_audited[session_id] == freeze:
            return
        self.suspended_audited[session_id] = freeze
        await self.activity.record_security_audit(
            event=channel, outcome="access_suspended", client=arrival.peer, sandbox=check.binding.sandbox,
            session_id=check.binding.session_id, metadata={"reason": _REJECTION_TEXT[TokenStatus.SUSPENDED]},
        )  # fmt: skip

    def auth_failures_exceeded(self, arrival: Arrival) -> bool:
        """True while this peer has used up its failed-authentication budget (checked before any lookup)."""
        return self.auth_failure_limiter.exceeded(arrival.peer)

    async def note_auth_failure(self, arrival: Arrival) -> None:
        await self.auth_failure_limiter.allow(arrival.peer)
