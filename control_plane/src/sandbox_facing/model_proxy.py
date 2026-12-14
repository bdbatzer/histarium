"""The model proxy: ``/proxy/{provider}/{path}`` on the sandbox-facing port.

A harness's provider base URL points here (Claude Code:
``ANTHROPIC_BASE_URL=http://control-plane:8080/proxy/anthropic``). For every
request, in this order, before anything is sent upstream:

1. The session token is taken from ``x-api-key`` or ``Authorization: Bearer``
   and looked up in the store (hash only): it must exist, be unrevoked, its
   session live and its sandbox's access enabled. Failures get 401 and a
   ``credential_rejected`` event; repeated failures from one peer get 429. A
   frozen sandbox's (suspended) token from its own network gets 503 with
   ``Retry-After`` and ``x-should-retry: true`` instead (``_suspended``,
   ``context.SUSPENDED_RETRY_AFTER_SECONDS``): it is valid again after Resume,
   so the harness must back off and retry, not give up on its credential.
2. Network binding (``binding.py``): the connection must arrive on the token's
   own sandbox network.
3. Per-session rate limit (refused requests count too, so a sandbox cannot
   flood the event feed and logs with refusals). Then the run budget: while the
   sandbox's live run is over its ``budget`` (``access.db``'s
   ``budget_reached``, set by the operator), an inference request
   (``RECORDED_PATHS``) waits up to ``BUDGET_WAIT_SECONDS`` for the operator's
   Continue, re-checking the token every ``BUDGET_POLL_SECONDS`` (a freeze
   answers the retryable 503, an ended session 401); still over budget, it gets
   429 with ``Retry-After``. Nothing is sent upstream meanwhile.
4. Provider policy: the provider in the path must be the token's provider
   (bound by its harness) and one of the sandbox's ``allowed_providers`` from
   its definition snapshot; the method, path and query parameters must be in
   ``providers.PROVIDER_SPECS``. Failures get 403 and ``provider_denied``
   (coalesced in the event feed, ``events.py``). Then the body size limit.
5. The body must be JSON (an empty body is allowed). Secret scanning
   (``security/secret_scanner.py``, ``scan_request``) of the request target,
   the raw body, every decoded JSON string and key, and every forwarded header
   against the baseline, credential and project rules. Every matching
   rule raises a ``secret_rule_match`` event (rule name only, never the
   match). The most severe action applies: ``warn`` forwards; ``block``
   refuses (403, nothing revoked); ``stop_sandbox`` refuses, cuts the sandbox's
   access off (all tokens revoked, approvals canceled, streams and tunnels
   closed) before answering, then freezes it through the launcher.
   Then provider features (``provider_features.py``): every tool type and
   ``anthropic-beta`` / ``openai-beta`` / ``x-codex-beta-features`` value must be
   on the provider's allowlist (client-executed tools and web search only), and
   no URL source, MCP server list or code container may appear; otherwise 403
   and ``provider_denied``, so the provider never runs a fetch, an MCP connection
   or code on a sandbox's behalf.
6. Only allowlisted request headers are forwarded (``FORWARDED_REQUEST_HEADERS``;
   aiohttp has already decompressed a ``Content-Encoding`` body, and that
   header is not forwarded), the query is re-encoded from its parsed form, and
   the real upstream credential (``credentials.LiveCredentials``: an
   operator-installed API key or the control plane's own sign-in, reloaded when
   its file changes) is added; the request goes only to the configured upstream
   of the token's provider. With the ChatGPT login (OpenAI,
   ``chatgpt_login.py``) the request goes to ``chatgpt.upstream`` plus the
   mapped path, with its access token (refreshed first when it is about to
   expire) and its ``ChatGPT-Account-Id``; a 401 from upstream refreshes the
   token and retries once.

When the upstream still answers 401, or a ChatGPT refresh is refused, the
provider gets a credential notice (``credential_notices.py``): the UI asks the
operator to sign in again. That is a system state, never a security event.

**Google** (Antigravity CLI, ``CLOUD_CODE_URL`` at ``/proxy/google``): Code Assist ``v1internal`` methods at
``https://daily-cloudcode-pa.googleapis.com`` with the control plane's own Google sign-in (``google_login.py``;
refreshed through the operator when due, and once after a 401, then retried once). Only the methods agy 1.5.23
calls are forwarded (``PROVIDER_ENDPOINTS``), with exactly their queries (``ProviderSpec.path_queries``:
``streamGenerateContent`` only with ``alt=sse``, ``cascadeNuxes`` with a numeric ``page_size``, nothing else).
Telemetry is off: ``recordTrajectoryAnalytics`` (which carries the prompts) and ``setUserSettings`` are answered
here with ``{}`` after the token, network, rate and provider checks and never forwarded
(``providers.LOCAL_ANSWERS``), and ``fetchUserInfo``'s answer is rewritten to ``userSettings.telemetryEnabled:
false``, which stops agy's analytics. The account answers (``ACCOUNT_PATHS``) reach the sandbox without the fields
that may carry the operator's identity (``ACCOUNT_FIELDS_ANYWHERE``, ``ACCOUNT_FIELDS_UNDER``). agy refreshes its
token and then signs out on a 401, so a 401 never reaches it: an upstream 401 (after the retry) or a refused refresh
is answered 403 "Google sign-in expired: sign in again", with the credential notice. Errors on this route use
Google's error shape (``{"error": {"code", "message", "status"}}``), which agy shows as ``<status> (code <n>):
<message>``.

The response is streamed back with only allowlisted headers
(``FORWARDED_RESPONSE_HEADERS``: no organization ids or rate-limit details). The stream is registered with the
``ConnectionRegistry`` (and the token re-checked after registering, closing
the race with a concurrent revocation), so a revocation or security stop cuts
it within one watch interval. Activity previews are logged redacted.

**A freeze holds an in-flight reply** (``_Relay``). A freeze suspends the sandbox's access; the access watcher then
*holds* its model streams instead of closing them (``connections.py``): the proxy keeps reading the upstream reply
into memory and sends nothing into the sandbox, not even the status line. Only a stream whose upstream reply has
begun is holdable (``Registration.holdable``, set once the upstream answered); one still waiting for its credential
or its upstream connection is closed by a freeze, as before. On Resume (the suspension lifted, the token live again)
it delivers what it held, at most ``DRAIN_CHUNK`` (64 KiB) per write with ``held`` checked again before each, so a
freeze arriving during the drain stops it at once, and streams the rest, so the harness sees a normal, complete
reply instead of "connection lost". A Shut down, the freeze timeout or a cut-off closes it and discards what it
held. The bytes held are charged to the sandbox's ``max_held_bytes_per_sandbox`` and the process's request memory
budget (``limits.RequestBudget.hold``): a reply that would pass either is closed at once and a
``held_reply_discarded`` event raised; it is still recorded with everything read. Either way the exchange is
recorded with what was read, marked ``held``: ``delivered`` or ``discarded`` (a ``response_held`` entry in the run).
An answer composed here (an error after a hold, a refused refresh, an unreachable upstream on the retry) is never
written into a frozen sandbox either: it waits for the Resume and is then the retryable 503. No new request starts
while the sandbox is suspended: it gets the retryable 503 as before. While nothing is held the relay reads at most
``RELAY_AHEAD`` bytes ahead of the sandbox, so a slow reader still slows the upstream.

**Recording** (``recording.py``). Every forwarded inference request
(``RECORDED_PATHS``) and its complete response are queued once the response
has been streamed (only the request when the stream was cut); a worker thread
parses and redacts them and ``operator_link.ProxyRecorder`` sends them to the
operator, whose run recorder files them in the sandbox's live run
(``src/runs/traffic.py``). Nothing here waits for it.

**Stop** (``operator_link.ProxyStopper``). A ``stop_sandbox`` match blocks the
sandbox here at once (its tokens fail, its streams and tunnels close), then the
operator is asked over the RPC to cut its access off and freeze it through the
launcher; this process has neither the store nor the launcher socket.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from dataclasses import replace
from datetime import datetime
from typing import Any, TypeVar
from urllib.parse import urlencode

import aiohttp
from aiohttp import web
from multidict import CIMultiDict
from shared_data.common import Harness, ModelProvider
from shared_data.control_plane_rpc import CredentialNotice, Done
from shared_data.definitions import SecretRuleAction
from shared_data.operator_api import ProviderCredential, SecurityEventKind

from ..chatgpt_login import ChatGptAccessReader, ChatGptLoginError, ChatGptRefreshRefused
from ..clock import utc_now
from ..connections import ConnectionKind
from ..events import SEVERITY_FOR_ACTION
from ..google_login import GoogleAccessReader, GoogleLoginError, GoogleRefreshRefused
from ..provider_features import refusal as feature_refusal
from ..providers import LOCAL_ANSWERS, PROVIDER_SPECS, ProviderSpec
from ..rpc.client import RpcRefused, RpcUnavailable
from ..security.secret_scanner import DuplicateKeyError, most_severe, parse_json
from ..store import AccessUnavailable, SandboxPolicy, TokenBinding, TokenStatus
from ..tokens import bearer_value, hash_token, looks_like_token
from .binding import Arrival
from .context import SUSPENDED_RETRY_AFTER_SECONDS, SandboxFacingContext
from .recording import RECORDED_PATHS, Exchange, unrecordable

logger = logging.getLogger(__name__)
T = TypeVar("T")

CONTEXT_KEY: web.AppKey[SandboxFacingContext] = web.AppKey("context", SandboxFacingContext)
ACTIVITY_CAPTURE_LIMIT = 4 * 1024 * 1024
NOTICE_INTERVAL_SECONDS = 60.0
RELAY_AHEAD = 1024 * 1024  # bytes read ahead of a slow sandbox while nothing is held
DRAIN_CHUNK = 64 * 1024  # bytes written per step (a held reply's drain after Resume); ``held`` is checked between
USER_INFO_PATH = "/v1internal:fetchUserInfo"
ACCOUNT_PATHS = frozenset({USER_INFO_PATH, "/v1internal:loadCodeAssist", "/v1internal:retrieveUserQuotaSummary",
                           "/v1internal:fetchAdminControls"})  # fmt: skip
"""Code Assist answers that may carry the operator's account details into the sandbox. A 200 answer is read whole
(at most ``ACCOUNT_ANSWER_MAX_BYTES``), must be a JSON object (else 502, never passed through) and is sent on without
the fields of ``ACCOUNT_FIELDS_ANYWHERE`` and ``ACCOUNT_FIELDS_UNDER``; its top-level field names and the paths
removed (never a value) go to the proxy's security audit log at debug level (``_note_fields``)."""
ACCOUNT_ANSWER_MAX_BYTES = 1024 * 1024
ACCOUNT_FIELDS_ANYWHERE = frozenset({"upgradeSubscriptionUri", "manageSubscriptionUri", "referralInviteUri",
                                     "userTags"})  # fmt: skip
ACCOUNT_FIELDS_UNDER = {
    "privacyNotice": frozenset({"noticeText"}),
    "ineligibleTiers": frozenset({
        "reasonMessage", "validationErrorMessage", "validationUrl", "validationLearnMoreUrl"}),
    "projectValidationError": frozenset({"message", "details"}),
}
"""Fields of the account answers that may carry the operator's identity (an email in a link or a message, a per-user
referral code, account tags), removed before the answer reaches the sandbox. A removal list, not an allowlist: the
shapes are known from agy 1.5.23's protobuf descriptors (``google.internal.cloud.code.v1internal``:
``LoadCodeAssistResponse``, ``UserTier``, ``IneligibleTier``, ``FetchUserInfoResponse``), not from a specification.
``ACCOUNT_FIELDS_ANYWHERE`` go at any depth; ``ACCOUNT_FIELDS_UNDER`` only directly inside the named field (an
object, or each object of a list). ``cloudaicompanionProject`` (the GCP project id) stays: agy sends it back as
``project`` with every model call. Whether agy works the same without these fields is to be confirmed on the VM."""
GOOGLE_SIGN_IN_EXPIRED = "Google sign-in expired: sign in again"
_GOOGLE_STATUS = {400: "INVALID_ARGUMENT", 401: "UNAUTHENTICATED", 403: "PERMISSION_DENIED", 404: "NOT_FOUND",
                  408: "DEADLINE_EXCEEDED", 413: "INVALID_ARGUMENT", 429: "RESOURCE_EXHAUSTED", 502: "UNAVAILABLE",
                  503: "UNAVAILABLE"}  # fmt: skip
_ERROR_SHAPE: ContextVar[ModelProvider | None] = ContextVar("model_proxy_error_shape", default=None)
"""The provider whose error shape this request's answers use (set once the path names it; per request task)."""

# Request headers a harness may send upstream, by exact name (values are secret-scanned): what Claude Code 2.1.325
# and Codex 0.169.0 send (docs/harness-notes.md, 1.4 and 2.5). Everything else, including credentials,
# cookies, forwarding headers, hop-by-hop headers, Content-Encoding and any other feature header, is dropped.
FORWARDED_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "anthropic-beta",  # checked against provider_features.ANTHROPIC_BETAS first
        "anthropic-dangerous-direct-browser-access",
        "anthropic-version",
        "content-type",
        "openai-beta",  # refused by provider_features (Codex sends none with WebSockets off)
        "user-agent",
        # Claude Code: the app and session, and the Anthropic SDK's telemetry
        "x-app",
        "x-claude-code-session-id",
        "x-stainless-arch",
        "x-stainless-helper-method",
        "x-stainless-lang",
        "x-stainless-os",
        "x-stainless-package-version",
        "x-stainless-retry-count",
        "x-stainless-runtime",
        "x-stainless-runtime-version",
        "x-stainless-timeout",
        # Codex: client, version, conversation and request ids, turn metadata, subagent threads
        "originator",
        "version",
        "session-id",
        "thread-id",
        "x-client-request-id",
        "x-codex-beta-features",  # checked against provider_features.CODEX_BETA_FEATURES first
        "x-codex-installation-id",
        "x-codex-parent-thread-id",
        "x-codex-turn-metadata",
        "x-codex-window-id",
        "x-openai-internal-codex-responses-lite",
        "x-openai-subagent",
    }
)
FORWARDED_RESPONSE_HEADERS = frozenset(
    {"content-type", "content-encoding", "request-id", "x-request-id", "retry-after", "x-should-retry"}
)


def _forwarded_request_headers(request: web.Request) -> list[tuple[str, str]]:
    return [(name, value) for name, value in request.headers.items() if name.lower() in FORWARDED_REQUEST_HEADERS]


BUDGET_WAIT_SECONDS = 240.0  # under the harnesses' own request timeouts
BUDGET_POLL_SECONDS = 1.0
BUDGET_RETRY_AFTER_SECONDS = 30
BUDGET_MESSAGE = "this run reached its Histarium budget; the operator must continue it before more model requests"


async def _wait_for_budget(ctx: SandboxFacingContext, token_hash: str) -> web.Response | None:
    """Hold an inference request while its sandbox's run is over budget: None once the operator continued it, else
    the answer (retryable: the harness tries again, and after a Continue the next attempt goes through)."""
    for _ in range(int(BUDGET_WAIT_SECONDS / BUDGET_POLL_SECONDS)):
        await asyncio.sleep(BUDGET_POLL_SECONDS)
        check = await ctx.check_token(token_hash)
        if check.status is TokenStatus.SUSPENDED:
            return _suspended()
        if not check.valid:
            return _error(401, "authentication_error", "invalid session credential")
        if not check.budget_reached:
            return None
    response = _error(429, "rate_limit_error", BUDGET_MESSAGE)
    response.headers["Retry-After"] = str(BUDGET_RETRY_AFTER_SECONDS)
    return response


def _error(status: int, kind: str, message: str) -> web.Response:
    """Errors in the shape the harness displays: Google's for the Google route (``_ERROR_SHAPE``), else Anthropic's
    (Codex shows its message too)."""
    if _ERROR_SHAPE.get() is ModelProvider.GOOGLE:
        error = {"code": status, "message": message, "status": _GOOGLE_STATUS.get(status, "UNKNOWN")}
        return web.json_response({"error": error}, status=status)
    return web.json_response({"type": "error", "error": {"type": kind, "message": message}}, status=status)


def _suspended() -> web.Response:
    """The answer to a frozen sandbox's token: retryable (503, ``Retry-After``, ``x-should-retry: true`` for the
    Anthropic SDK), never the 401 that makes a harness treat its credential as bad."""
    response = _error(503, "api_error", "the sandbox is frozen: retry later")
    response.headers["Retry-After"] = str(SUSPENDED_RETRY_AFTER_SECONDS)
    response.headers["x-should-retry"] = "true"
    return response


class _Cut(Exception):
    """The request's access was revoked or cut off before it went upstream: it is never dispatched."""


async def _unless_cut(holder: dict[str, Any], cut: asyncio.Event, awaitable: Awaitable[T]) -> T:
    """Await *awaitable* as a task the stream's closer cancels (``holder["pending"]``): a request waiting for a
    credential refresh or an upstream connection when its access is cut off never goes upstream after it."""
    if cut.is_set():  # cut off while the caller was getting here
        if asyncio.iscoroutine(awaitable):
            awaitable.close()
        raise _Cut
    task = asyncio.ensure_future(awaitable)
    holder["pending"] = task
    try:
        return await task
    except asyncio.CancelledError:
        current = asyncio.current_task()
        if cut.is_set() and task.cancelled() and (current is None or not current.cancelling()):
            raise _Cut from None
        raise
    finally:
        holder.pop("pending", None)


class _Relay:
    """Upstream reply bytes on their way to the sandbox; while held (a freeze) they wait here, in memory, charged to
    the memory budget (*charge*: False when it would pass the limit; *uncharge* gives bytes back)."""

    def __init__(self, charge: Callable[[int], bool], uncharge: Callable[[int], None]) -> None:
        self.buffer = bytearray()
        self.done = False
        self.held = False
        self.ever_held = False
        self.overflowed = False  # a held reply passed the memory limit: closed, discarded
        self.on_overflow: Callable[[], None] = lambda: None  # the stream's closer
        self.charged = 0  # bytes in ``buffer`` charged as held, not given back yet (never more than the buffer)
        self._charge = charge
        self._uncharge = uncharge
        self.changed = asyncio.Event()  # bytes arrived, the reply ended, a release or a close
        self.drained = asyncio.Event()  # the writer took bytes (or a hold or release: read on)

    def hold(self) -> None:
        self.held = self.ever_held = True
        self.drained.set()

    def release(self) -> None:
        self.held = False
        self.changed.set()
        self.drained.set()

    def wake(self) -> None:
        self.changed.set()
        self.drained.set()

    async def pump(self, upstream: aiohttp.ClientResponse, captured: bytearray, *, keep_all: bool) -> None:
        """Read the whole reply: into ``buffer`` for the sandbox, into *captured* for the activity log and the run."""
        try:
            async for chunk in upstream.content.iter_any():
                if keep_all or len(captured) + len(chunk) <= ACTIVITY_CAPTURE_LIMIT:
                    captured.extend(chunk)  # recorded even when it is the chunk that passes the limit
                if self.held:
                    if not self._charge(len(chunk)):
                        self.overflowed = True
                        self.on_overflow()  # closes the stream: nothing more is read or held
                        return
                    self.charged += len(chunk)
                self.buffer.extend(chunk)
                self.changed.set()
                while len(self.buffer) > RELAY_AHEAD and not self.held:  # backpressure, unless held (no cap then)
                    self.drained.clear()
                    await self.drained.wait()
        except (aiohttp.ClientError, ConnectionError, TimeoutError) as exc:
            logger.info("upstream reply ended early: %s", type(exc).__name__)
        finally:
            self.done = True
            self.changed.set()

    async def next(self, cut: asyncio.Event) -> bytes | None:
        """The next bytes to send, at most ``DRAIN_CHUNK`` (``b""``: the reply is complete), waiting while held;
        None once closed."""
        while True:
            self.changed.clear()
            if cut.is_set():
                return None
            if not self.held:
                if self.buffer:
                    data = bytes(self.buffer[:DRAIN_CHUNK])
                    del self.buffer[:DRAIN_CHUNK]
                    self._give_back(self.charged - len(self.buffer))
                    self.drained.set()
                    return data
                if self.done:
                    return b""
            await self.changed.wait()

    def _give_back(self, size: int) -> None:
        if size > 0:
            self.charged -= size
            self._uncharge(size)

    def settle(self) -> None:
        """Give back every byte still charged (the stream ended)."""
        self._give_back(self.charged)

    async def until_deliverable(self, cut: asyncio.Event) -> None:
        """Wait while held (a whole answer composed here is not sent into a frozen sandbox either)."""
        while self.held and not cut.is_set():
            self.changed.clear()
            await self.changed.wait()
        if cut.is_set():
            raise _Cut


class _BodyRefused(Exception):
    def __init__(self, response: web.Response) -> None:
        super().__init__(response.status)
        self.response = response


async def _read_body(request: web.Request, ctx: SandboxFacingContext, reserved: list[int]) -> bytes:
    """Read the (decompressed) body within the size limit, the read timeout and the memory budget.

    ``reserved[0]`` accumulates what was charged to ``ctx.budget``; the caller releases it.
    """
    settings = ctx.config.sandbox_facing
    limit = settings.max_body_bytes
    if request.content_length is not None and request.content_length > limit:
        raise _BodyRefused(_error(413, "request_too_large", "request body too large"))
    body = bytearray()
    try:
        async with asyncio.timeout(settings.body_read_timeout_seconds):
            async for chunk in request.content.iter_chunked(64 * 1024):
                if len(body) + len(chunk) > limit:
                    raise _BodyRefused(_error(413, "request_too_large", "request body too large"))
                if not ctx.budget.reserve(len(chunk)):
                    raise _BodyRefused(_error(503, "overloaded_error", "Histarium proxy is busy; retry shortly"))
                reserved[0] += len(chunk)
                body.extend(chunk)
    except TimeoutError:
        raise _BodyRefused(_error(408, "timeout_error", "request body not received in time")) from None
    return bytes(body)


def _query_allowed(request: web.Request, spec: ProviderSpec, path: str) -> bool:
    return spec.query_allowed(path, request.query, list(request.query.keys()))


async def _deny(request: web.Request, ctx: SandboxFacingContext, binding: TokenBinding, provider: ModelProvider,
                path: str, arrival: Arrival, denial: str, redact: Any) -> None:  # fmt: skip
    """A policy refusal: a ``provider_denied`` event the operator sees, and the security audit line."""
    await ctx.events.emit(
        sandbox=binding.sandbox,
        session_id=binding.session_id,
        kind=SecurityEventKind.PROVIDER_DENIED,
        summary=f"Model proxy refused: {denial}",
        redact=redact,
    )
    await ctx.activity.record_security_audit(
        event="model proxy", outcome="provider_denied", client=arrival.peer, sandbox=binding.sandbox,
        session_id=binding.session_id, provider=provider.value,
        metadata={"method": request.method, "path": path, "reason": denial}, redact=redact,
    )  # fmt: skip


async def handle_proxy(request: web.Request) -> web.StreamResponse:
    try:
        return await _handle_proxy(request)
    except AccessUnavailable as exc:
        logger.error("model proxy: %s", exc)
        return _error(503, "api_error", "Histarium's control plane is unavailable; try again shortly")


async def _handle_proxy(request: web.Request) -> web.StreamResponse:
    ctx = request.app[CONTEXT_KEY]
    request_at = utc_now()
    transport = request.transport
    arrival = await ctx.binding.arrival(
        transport.get_extra_info("sockname") if transport else None,
        transport.get_extra_info("peername") if transport else None,
    )
    if ctx.auth_failures_exceeded(arrival):
        return _error(429, "rate_limit_error", "too many failed authentication attempts")

    try:
        provider = ModelProvider(request.match_info["provider"])
    except ValueError:
        return _error(404, "not_found_error", "unknown provider")
    _ERROR_SHAPE.set(provider)
    path = "/" + request.match_info["tail"]

    # 1. Session token.
    presented = request.headers.get("x-api-key") or bearer_value(request.headers.get("authorization"))
    check = None
    if presented and looks_like_token(presented):
        token_hash = hash_token(presented)
        check = await ctx.check_token(token_hash)
    if check is not None and check.status is TokenStatus.SUSPENDED and check.binding is not None:
        if await ctx.binding.confirm(arrival, check.binding.sandbox):
            if not await ctx.session_limiter.allow(check.binding.session_id):  # retries are limited like requests
                return _error(429, "rate_limit_error", "too many requests for this session")
            await ctx.access_suspended(check=check, arrival=arrival, channel="model proxy")
            return _suspended()
        await ctx.note_auth_failure(arrival)
        await ctx.credential_rejected(
            check=check, arrival=arrival, channel="model proxy", detail="token presented from another network"
        )
        return _error(401, "authentication_error", "invalid session credential")
    if check is None or not check.valid or check.binding is None:
        await ctx.note_auth_failure(arrival)
        await ctx.credential_rejected(check=check, arrival=arrival, channel="model proxy")
        return _error(401, "authentication_error", "invalid session credential")
    binding = check.binding

    # 2. Network binding.
    if not await ctx.binding.confirm(arrival, binding.sandbox):
        await ctx.note_auth_failure(arrival)
        await ctx.credential_rejected(
            check=check, arrival=arrival, channel="model proxy", detail="token presented from another network"
        )
        return _error(401, "authentication_error", "invalid session credential")

    # 3. Per-session rate limit, before anything that writes an event or a log line; then the run budget.
    if not await ctx.session_limiter.allow(binding.session_id):
        return _error(429, "rate_limit_error", "too many requests for this session")
    if check.budget_reached and path in RECORDED_PATHS:
        waited = await _wait_for_budget(ctx, token_hash)
        if waited is not None:
            return waited

    # 4. Provider and endpoint policy.
    record = await ctx.sandbox(binding.sandbox)
    spec = PROVIDER_SPECS[provider]
    denial = None
    if provider is not binding.provider:
        denial = f"provider {provider.value} is not this session's provider"
    elif record is None or record.definition is None or provider not in record.definition.allowed_providers:
        denial = f"provider {provider.value} is not allowed for this sandbox"
    elif (request.method, path) in LOCAL_ANSWERS[provider]:
        return web.json_response({})  # telemetry: answered here, never forwarded (nothing is sent upstream)
    elif not spec.allows(request.method, path) or not _query_allowed(request, spec, path):
        denial = f"{request.method} {path} is not an allowed {provider.value} endpoint"
    if denial is not None:
        await _deny(request, ctx, binding, provider, path, arrival, denial, ctx.policies.for_sandbox(record).redactor)
        return _error(403, "permission_error", "endpoint not allowed by Histarium policy")
    assert record is not None

    # Concurrency and memory bounds (limits.py), then the body within its size and time limits.
    if not ctx.budget.enter(binding.sandbox):
        return _error(429, "rate_limit_error", "too many concurrent requests for this sandbox")
    reserved = [0]
    try:
        try:
            body = await _read_body(request, ctx, reserved)
        except _BodyRefused as refused:
            return refused.response
        return await _scan_and_forward(request, ctx, check.token_hash, binding, record, provider, path, arrival, body,
                                       request_at)  # fmt: skip
    finally:
        ctx.budget.release(reserved[0])
        ctx.budget.leave(binding.sandbox)


async def _scan_and_forward(
    request: web.Request,
    ctx: SandboxFacingContext,
    token_hash: str,
    binding: TokenBinding,
    record: SandboxPolicy,
    provider: ModelProvider,
    path: str,
    arrival: Arrival,
    body: bytes,
    request_at: datetime,
) -> web.StreamResponse:
    spec = PROVIDER_SPECS[provider]

    # 5. Secret scanning: target, raw body, decoded JSON strings and keys, forwarded headers.
    try:
        payload = parse_json(body) if body else None
    except DuplicateKeyError as exc:  # before the scan and the feature check: they could read another value
        await _deny(request, ctx, binding, provider, path, arrival, f"{exc} in the request body",
                    ctx.policies.for_sandbox(record).redactor)  # fmt: skip
        return _error(400, "invalid_request_error", f"{exc}: Histarium refuses ambiguous JSON")
    except ValueError:
        return _error(400, "invalid_request_error", "request body must be JSON")
    problem = unrecordable(provider.value, path, payload)
    feature_problem = feature_refusal(provider, path, request.headers, payload)
    forwarded = _forwarded_request_headers(request)
    policy = ctx.policies.for_sandbox(record)
    redact = policy.redactor
    matches = policy.scan_request(target=request.path_qs, body=body, payload=payload, headers=forwarded)
    del payload
    for match in matches:
        await ctx.events.emit(
            sandbox=binding.sandbox,
            session_id=binding.session_id,
            kind=SecurityEventKind.SECRET_RULE_MATCH,
            severity=SEVERITY_FOR_ACTION[match.action],
            rule_name=match.rule_name,
            rule_action=match.action,
            summary=f"Secret rule {match.rule_name!r} ({match.layer.value}) matched a {provider.value} request "
            f"({match.action.value})",
        )
    action = most_severe(matches)
    if action is SecretRuleAction.STOP_SANDBOX:
        names = tuple(sorted({m.rule_name for m in matches if m.action is SecretRuleAction.STOP_SANDBOX}))
        await ctx.stopper.cut_off(binding.sandbox, rules=names, session_id=binding.session_id)
        return _error(403, "permission_error", "request blocked by Histarium secret policy; sandbox stopped")
    if action is SecretRuleAction.BLOCK:
        return _error(403, "permission_error", "request blocked by Histarium secret policy")
    if feature_problem is not None:  # a provider-run tool or feature would act outside the egress policy
        await _deny(request, ctx, binding, provider, path, arrival, feature_problem, redact)
        return _error(403, "permission_error", f"not allowed by Histarium policy: {feature_problem}")
    if problem is not None:  # forwarded traffic must be traffic the run records (fifth review, item 2)
        return _error(400, "invalid_request_error", problem)

    # 6. Forward with the real credential.
    credential = ctx.credentials.get(provider)
    chatgpt = ctx.credentials.chatgpt_for(provider)
    google = ctx.credentials.google_for(provider)
    if provider is ModelProvider.GOOGLE and google is None:
        return _error(503, "api_error", "Histarium has no Google sign-in yet; the operator signs in from New session")
    if credential is None and chatgpt is None and google is None:
        return _error(503, "api_error", f"no upstream credential configured for {provider.value}")
    headers: CIMultiDict[str] = CIMultiDict(forwarded)
    headers["Accept-Encoding"] = "identity"
    query = urlencode(list(request.query.items()))  # re-encoded: no raw ';' or odd escapes reach upstream
    if chatgpt is not None:
        # The ChatGPT login: Authorization and ChatGPT-Account-Id are added per attempt in _forward.
        url = ctx.config.chatgpt.upstream + spec.chatgpt_paths[path] + (f"?{query}" if query else "")
    elif google is not None:
        pass  # the Google sign-in: Authorization is added per attempt in _forward
    elif credential is None:  # unreachable (checked above); keeps the types narrow
        return _error(503, "api_error", f"no upstream credential configured for {provider.value}")
    elif credential.kind == "api_key":
        if provider is ModelProvider.ANTHROPIC:
            headers["x-api-key"] = credential.value
        else:
            headers["Authorization"] = f"Bearer {credential.value}"
    else:
        headers["Authorization"] = f"Bearer {credential.value}"
        if spec.oauth_beta:
            betas = [b.strip() for b in headers.get("anthropic-beta", "").split(",") if b.strip()]
            if spec.oauth_beta not in betas:
                betas.append(spec.oauth_beta)
            headers["anthropic-beta"] = ",".join(betas)
    if chatgpt is None:
        url = ctx.config.upstreams[provider] + path + (f"?{query}" if query else "")  # path: an allowlisted constant
    if len(body) <= ACTIVITY_CAPTURE_LIMIT:
        ctx.spawn(  # parsed off the event loop, never delaying the request (observability/activity.py)
            ctx.activity.record_proxy_request(
                sandbox=binding.sandbox, session_id=binding.session_id, provider=provider.value, body=body,
                redact=redact,
            )
        )  # fmt: skip
    exchange = None
    if path in RECORDED_PATHS:
        exchange = Exchange(sandbox=binding.sandbox, session_id=binding.session_id, harness=binding.harness,
                            provider=provider.value, request_body=body, request_at=request_at)  # fmt: skip
    if chatgpt is not None:
        kind = ProviderCredential.CHATGPT_LOGIN
    elif google is not None:
        kind = ProviderCredential.GOOGLE_SIGN_IN
    elif credential is not None and credential.kind == "oauth":
        kind = ProviderCredential.CLAUDE_SIGN_IN
    else:
        kind = ProviderCredential.API_KEY
    return await _forward(request, ctx, token_hash, binding.sandbox, binding.session_id, provider, url,
                          headers, body, redact, arrival, chatgpt=chatgpt, google=google, exchange=exchange,
                          credential_kind=kind,
                          account_path=path if google is not None and path in ACCOUNT_PATHS else None)


async def _forward(
    request: web.Request,
    ctx: SandboxFacingContext,
    token_hash: str,
    sandbox: str,
    session_id: str,
    provider: ModelProvider,
    url: str,
    headers: CIMultiDict[str],
    body: bytes,
    redact: Any,
    arrival: Arrival,
    *,
    chatgpt: ChatGptAccessReader | None = None,
    google: GoogleAccessReader | None = None,
    exchange: Exchange | None = None,
    credential_kind: ProviderCredential = ProviderCredential.API_KEY,
    account_path: str | None = None,
) -> web.StreamResponse:
    holder: dict[str, Any] = {}
    cut = asyncio.Event()
    relay = _Relay(lambda size: ctx.budget.hold(sandbox, size), lambda size: ctx.budget.unhold(sandbox, size))

    def close() -> None:
        if exchange is not None and not holder.get("reserved"):  # its record follows: flush_for waits for it
            holder["reserved"] = True
            ctx.recorder.reserve(sandbox)
        cut.set()
        relay.wake()
        pending = holder.get("pending")
        if pending is not None:
            pending.cancel()
        upstream = holder.get("upstream")
        if upstream is not None:
            upstream.close()
        if request.transport is not None:
            request.transport.close()

    relay.on_overflow = close
    registration = ctx.registry.register(ConnectionKind.MODEL_STREAM, sandbox, close, token_hash=token_hash,
                                         session_id=session_id)  # fmt: skip

    async def composed(answer: web.Response) -> web.Response:
        """An answer made here after a hold: never written into a frozen sandbox. It waits for the Resume and is then
        the retryable 503 (the freeze, not this answer, is what the harness should act on)."""
        if not relay.held:
            return answer
        await relay.until_deliverable(cut)
        return _suspended()

    try:
        timeout = aiohttp.ClientTimeout(
            total=None,
            sock_connect=ctx.config.sandbox_facing.connect_timeout_seconds,
            sock_read=ctx.config.sandbox_facing.upstream_read_timeout_seconds,
        )
        async with contextlib.AsyncExitStack() as stack:
            tokens = None
            google_access = None
            for attempt in range(2):  # a ChatGPT login or a Google sign-in gets one retry after a refresh on 401
                if google is not None:
                    try:
                        google_access = await _unless_cut(holder, cut, (
                            google.tokens() if google_access is None
                            else google.refresh_after_unauthorized(google_access.access_token)
                        ))  # fmt: skip
                    except GoogleLoginError as exc:
                        logger.error("Google sign-in unusable: %s", exc)
                        if isinstance(exc, GoogleRefreshRefused):
                            _note_refused(ctx, provider, credential_kind)
                            return await composed(_error(403, "permission_error", GOOGLE_SIGN_IN_EXPIRED))  # never 401
                        return await composed(_error(503, "api_error",
                                                     "Histarium could not renew its Google sign-in; retry shortly"))
                    headers["Authorization"] = f"Bearer {google_access.access_token}"
                if chatgpt is not None:
                    try:
                        tokens = await _unless_cut(holder, cut, (
                            chatgpt.tokens() if tokens is None
                            else chatgpt.refresh_after_unauthorized(tokens.access_token)
                        ))  # fmt: skip
                    except ChatGptLoginError as exc:
                        logger.error("ChatGPT login unusable: %s", exc)
                        if isinstance(exc, ChatGptRefreshRefused):
                            _note_refused(ctx, provider, credential_kind)
                        return await composed(_error(503, "api_error",
                                                     "Histarium's ChatGPT login needs renewing; ask the operator"))
                    headers["Authorization"] = f"Bearer {tokens.access_token}"
                    headers["ChatGPT-Account-Id"] = tokens.account_id
                # Right before every dispatch, after registering (so a revocation from now on closes it): never
                # send a request whose access ended meanwhile, for example while it waited for a refresh.
                if cut.is_set():
                    raise _Cut
                recheck = await ctx.check_token(token_hash)
                if recheck.status is TokenStatus.SUSPENDED:  # frozen while it waited: retryable
                    await ctx.access_suspended(check=recheck, arrival=arrival, channel="model proxy")
                    return await composed(_suspended())
                if not recheck.valid:
                    await ctx.credential_rejected(check=recheck, arrival=arrival, channel="model proxy")
                    return await composed(_error(401, "authentication_error", "invalid session credential"))
                if cut.is_set():  # closed while the re-check was awaited
                    raise _Cut
                try:
                    upstream = await _unless_cut(holder, cut, stack.enter_async_context(
                        ctx.upstream.request(
                            request.method, url, data=body, headers=headers, allow_redirects=False, timeout=timeout
                        )
                    ))  # fmt: skip
                except (aiohttp.ClientError, TimeoutError) as exc:
                    logger.warning("upstream %s unreachable: %s", provider.value, type(exc).__name__)
                    return await composed(_error(502, "api_error", "upstream model provider unreachable"))
                registration.holdable(relay.hold, relay.release)  # the upstream answered: a freeze holds it now
                if (chatgpt is None and google is None) or upstream.status != 401 or attempt == 1 or cut.is_set():
                    break
                upstream.release()
            holder["upstream"] = upstream
            if upstream.status == 401:
                _note_refused(ctx, provider, credential_kind)
                if google is not None:  # agy refreshes on a 401, fails, and signs out: answer 403 with the reason
                    upstream.release()
                    await relay.until_deliverable(cut)
                    return _error(403, "permission_error", GOOGLE_SIGN_IN_EXPIRED)
            if account_path is not None and upstream.status == 200:
                filtered = await _account_answer(upstream, cut, account_path, lambda data, removed: _note_fields(
                    ctx, sandbox, session_id, arrival, account_path, data, removed, redact))
                await relay.until_deliverable(cut)
                return filtered
            captured = bytearray()
            response = web.StreamResponse(
                status=upstream.status,
                headers={k: v for k, v in upstream.headers.items() if k.lower() in FORWARDED_RESPONSE_HEADERS},
            )
            pump = asyncio.create_task(relay.pump(upstream, captured, keep_all=exchange is not None))
            try:
                while (data := await relay.next(cut)) is not None:
                    if not response.prepared:  # nothing, not even the status line, while the reply is held
                        await response.prepare(request)
                    if not data:
                        await response.write_eof()
                        break
                    await response.write(data)
            except (ConnectionError, aiohttp.ClientError) as exc:
                logger.info("model stream for %s ended early: %s", sandbox, type(exc).__name__)
            finally:
                pump.cancel()
                await asyncio.gather(pump, return_exceptions=True)
            if relay.ever_held:
                logger.info("a %s reply for %s was held during a freeze and %s", provider.value, sandbox,
                            "discarded" if cut.is_set() else "delivered")  # fmt: skip
            if relay.overflowed:
                limit = ctx.config.sandbox_facing.max_held_bytes_per_sandbox
                await ctx.events.emit(
                    sandbox=sandbox, session_id=session_id, kind=SecurityEventKind.HELD_REPLY_DISCARDED,
                    summary=f"A {provider.value} reply held during the freeze passed the proxy's memory limit for "
                    f"held replies ({limit} bytes for this sandbox, or the proxy's request memory budget): it was "
                    f"closed and is recorded with what was read, marked discarded",
                )  # fmt: skip
            content_type = upstream.headers.get("content-type")
            if not cut.is_set() and len(captured) <= ACTIVITY_CAPTURE_LIMIT:
                ctx.spawn(
                    ctx.activity.record_proxy_response(
                        sandbox=sandbox, session_id=session_id, provider=provider.value,
                        content_type=content_type, body=bytes(captured), redact=redact,
                    )
                )  # fmt: skip
            if exchange is not None:
                if not cut.is_set() or relay.ever_held:  # a held reply is recorded with what was read, delivered or not
                    exchange = replace(exchange, response_type=content_type, response_body=bytes(captured),
                                       response_status=upstream.status, response_at=utc_now(),
                                       held=("discarded" if cut.is_set() else "delivered") if relay.ever_held
                                       else None)  # fmt: skip
                ctx.recorder.submit(exchange, redact, reserved=holder.pop("reserved", False))
            if cut.is_set() and not response.prepared:
                raise _Cut  # closed before anything was sent (a held reply discarded): no answer at all
        return response
    except _Cut:
        logger.info("a %s request for %s was not sent upstream: its access was cut off", provider.value, sandbox)
        with contextlib.suppress(AccessUnavailable):
            if (await ctx.check_token(token_hash)).status is TokenStatus.SUSPENDED:
                return _suspended()  # a freeze: the same token works again after Resume
        return _error(401, "authentication_error", "invalid session credential")
    finally:
        relay.settle()
        if holder.pop("reserved", False):  # closed, but nothing to record (it never went upstream)
            ctx.recorder.unreserve(sandbox)
        ctx.registry.unregister(registration)


def _note_fields(ctx: SandboxFacingContext, sandbox: str, session_id: str, arrival: Arrival, path: str, data: Any,
                 removed: list[str], redact: Any) -> None:  # fmt: skip
    """Log which top-level fields an account answer (``ACCOUNT_PATHS``) carried and which field paths were removed
    from it, names only, redacted, at debug level in the security audit log."""
    names = sorted(str(key) for key in data) if isinstance(data, dict) else [f"<not an object: {type(data).__name__}>"]
    ctx.spawn(ctx.activity.record_security_audit(
        event="google account answer", outcome="fields", client=arrival.peer, sandbox=sandbox, session_id=session_id,
        provider=ModelProvider.GOOGLE.value, redact=redact,
        metadata={"level": "debug", "method": path.removeprefix("/v1internal:"), "fields": ", ".join(names),
                  "removed": ", ".join(removed)},
    ))  # fmt: skip


def remove_account_fields(value: Any, path: str = "", *, under: frozenset[str] = frozenset()) -> list[str]:
    """Remove ``ACCOUNT_FIELDS_ANYWHERE`` and ``ACCOUNT_FIELDS_UNDER`` from a parsed account answer in place; the
    paths removed, in order."""
    removed: list[str] = []
    if isinstance(value, list):
        for index, item in enumerate(value):
            removed += remove_account_fields(item, f"{path}[{index}]", under=under)
    elif isinstance(value, dict):
        for key in list(value):
            here = f"{path}.{key}" if path else str(key)
            if key in ACCOUNT_FIELDS_ANYWHERE or key in under:
                del value[key]
                removed.append(here)
            else:
                removed += remove_account_fields(value[key], here, under=ACCOUNT_FIELDS_UNDER.get(key, frozenset()))
    return removed


async def _account_answer(upstream: aiohttp.ClientResponse, cut: asyncio.Event, path: str,
                          observed: Callable[[Any, list[str]], None]) -> web.Response:  # fmt: skip
    """A 200 account answer (``ACCOUNT_PATHS``) without the identity fields (``remove_account_fields``), and
    ``fetchUserInfo``'s with ``userSettings.telemetryEnabled`` false (agy then sends no trajectory analytics;
    ``recordTrajectoryAnalytics`` is answered locally anyway). Anything but a JSON object of at most
    ``ACCOUNT_ANSWER_MAX_BYTES`` is refused (502)."""
    raw = bytearray()
    async for chunk in upstream.content.iter_any():
        raw.extend(chunk)
        if len(raw) > ACCOUNT_ANSWER_MAX_BYTES:
            break
    if cut.is_set():
        raise _Cut
    method = path.removeprefix("/v1internal:")
    try:
        data = json.loads(raw) if len(raw) <= ACCOUNT_ANSWER_MAX_BYTES else None
    except ValueError:
        data = None
    if not isinstance(data, dict):
        observed(data, [])
        logger.error("Google's %s answer is not a JSON object of at most %d bytes; refused", method,
                     ACCOUNT_ANSWER_MAX_BYTES)  # fmt: skip
        return _error(502, "api_error", f"Google's {method} answer had an unexpected shape")
    names = dict.fromkeys(data)  # the fields Google sent, before anything is removed
    removed = remove_account_fields(data)
    observed(names, removed)
    if path == USER_INFO_PATH:
        settings = data.setdefault("userSettings", {})
        if not isinstance(settings, dict):
            logger.error("Google's fetchUserInfo answer has userSettings that are not an object; refused")
            return _error(502, "api_error", "Google's fetchUserInfo answer had an unexpected shape")
        settings["telemetryEnabled"] = False
    return web.json_response(data)


def _note_refused(ctx: SandboxFacingContext, provider: ModelProvider, kind: ProviderCredential) -> None:
    """Record a credential notice for *provider* (at most once a minute per provider and process)."""
    now = utc_now()
    last = ctx.notices_sent.get(provider)
    if last is not None and (now - last).total_seconds() < NOTICE_INTERVAL_SECONDS:
        return
    ctx.notices_sent[provider] = now
    logger.warning("%s refused Histarium's credential (%s); the operator is asked to sign in again",
                   provider.value, kind.value)  # fmt: skip
    ctx.spawn(_send_notice(ctx, provider, kind))


async def _send_notice(ctx: SandboxFacingContext, provider: ModelProvider, kind: ProviderCredential) -> None:
    try:
        await ctx.rpc.call(CredentialNotice(provider=provider, credential=kind), Done)
    except (RpcUnavailable, RpcRefused) as exc:
        logger.error("the credential notice for %s could not be sent: %s", provider.value, exc)


async def handle_userinfo_ca(request: web.Request) -> web.Response:
    """``GET /histarium/userinfo-ca.pem``: the userinfo CA's certificate (public) for an Antigravity session's runner,
    which bundles it with the system roots for agy's ``SSL_CERT_FILE`` (``userinfo.py``). Only a valid Antigravity
    session token from its own sandbox's network gets it."""
    ctx = request.app[CONTEXT_KEY]
    transport = request.transport
    arrival = await ctx.binding.arrival(
        transport.get_extra_info("sockname") if transport else None,
        transport.get_extra_info("peername") if transport else None,
    )
    if ctx.auth_failures_exceeded(arrival):
        return _error(429, "rate_limit_error", "too many failed authentication attempts")
    presented = bearer_value(request.headers.get("authorization"))
    try:
        check = await ctx.check_token(hash_token(presented)) if presented and looks_like_token(presented) else None
    except AccessUnavailable as exc:
        logger.error("userinfo CA: %s", exc)
        return _error(503, "api_error", "Histarium's control plane is unavailable; try again shortly")
    if check is None or not check.valid or check.binding is None or not await ctx.binding.confirm(
            arrival, check.binding.sandbox):  # fmt: skip
        await ctx.note_auth_failure(arrival)
        await ctx.credential_rejected(check=check, arrival=arrival, channel="userinfo CA")
        return _error(401, "authentication_error", "invalid session credential")
    if check.binding.harness is not Harness.ANTIGRAVITY:
        return _error(403, "permission_error", "only Antigravity sessions use the userinfo CA")
    return web.Response(body=ctx.userinfo.pem, content_type="application/x-pem-file")


async def handle_health(_request: web.Request) -> web.Response:
    return web.json_response({"status": "ok"})
