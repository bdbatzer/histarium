"""Provider status: can a new session of this provider's harness work right now?

Asked by the UI when the operator picks a harness under Terminals › New session (``GET
/api/providers/{provider}/status``). Per provider:

1. Which credential the control plane holds: an operator-installed API key
   (``/etc/histarium/credentials/<provider>.env``) or its own sign-in (``<shared_dir>/credentials/``). None:
   ``needs_sign_in``.
2. Renewal when due: the ChatGPT login is refreshed as the proxy would (``ChatGptLogin.tokens()``, under its
   lock; a refused refresh is ``needs_sign_in``, an unreachable token endpoint ``unreachable``). The Claude
   sign-in cannot be renewed: past its expiry it is ``needs_sign_in``.
3. One small authenticated request that spends no model tokens:

   - Anthropic (API key or Claude sign-in): ``POST <upstream>/v1/messages/count_tokens`` (token counting is
     free; it is also one of the two endpoints Claude Code uses through the proxy, so it accepts the
     inference-only sign-in);
   - OpenAI with an API key: ``GET <upstream>/v1/models``;
   - OpenAI with the ChatGPT login: ``GET <chatgpt.status_url>`` (``/backend-api/wham/usage``, where Codex
     reads its rate limits), with the access token and ``ChatGPT-Account-Id``; a 401 refreshes once and
     retries, like the proxy;
   - Google (the control plane's Google sign-in, refreshed when due under its lock): ``POST
     <upstream>/v1internal:loadCodeAssist`` with ``{"metadata": {"ideType": "ANTIGRAVITY"}}``, Antigravity
     CLI's first call at start; a 401 refreshes once and retries.

   401 or 403: ``needs_sign_in`` (for an API key: "the API key was refused", no sign-in flow). 5xx and
   network failures (DNS, connect, TLS, timeout): ``unreachable`` with the reason. Anything else means the
   credential was accepted: ``ok``.

Google has no API-key mode: a ``google.env`` is reported as unusable. Results are cached
for ``CACHE_SECONDS`` per provider and concurrent asks share one
check, so repeated clicks do not hammer the providers; a sign-in invalidates the cache. A refused credential
records a credential notice and a working one clears it (``credential_notices.py``). Nothing here is a
security event, and no credential value leaves this module except in the request to its own provider.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

import aiohttp
from shared_data.common import ModelProvider
from shared_data.operator_api import ProviderCredential, ProviderState, ProviderStatus, SignInKind

from ..anthropic_login import AnthropicLoginError, read_anthropic_login
from ..chatgpt_login import ChatGptLogin, ChatGptLoginError, ChatGptRefreshRefused, ChatGptTokens
from ..clock import utc_now
from ..config import ControlPlaneConfig
from ..credential_notices import clear_notice, record_notice
from ..google_login import GoogleLogin, GoogleLoginError, GoogleRefreshRefused, GoogleTokens
from ..netdiag import describe_network_error
from ..providers import PROVIDER_SPECS, CredentialError, load_upstream_credentials
from ..store import AsyncStore

logger = logging.getLogger(__name__)

CACHE_SECONDS = 30.0
REQUEST_TIMEOUT = 15.0
ANTHROPIC_VERSION = "2023-06-01"
COUNT_TOKENS_MODEL = "claude-opus-5-5"
SIGN_IN_FLOW = {ModelProvider.ANTHROPIC: SignInKind.PASTE_CODE, ModelProvider.OPENAI: SignInKind.DEVICE_CODE,
                ModelProvider.GOOGLE: SignInKind.PASTE_CODE}
LOAD_CODE_ASSIST = {"metadata": {"ideType": "ANTIGRAVITY"}}


class _Answer:
    """What one test request found (status or network failure)."""

    def __init__(self, url: str, status: int | None = None, failure: str | None = None) -> None:
        self.url, self.status, self.failure = url, status, failure


class ProviderStatusService:
    def __init__(self, config: ControlPlaneConfig, store: AsyncStore, http: Callable[[], aiohttp.ClientSession]):
        self._config = config
        self._store = store
        self._http = http
        self._cache: dict[ModelProvider, tuple[float, ProviderStatus]] = {}
        self._locks: dict[ModelProvider, asyncio.Lock] = {}
        self.checks: dict[ModelProvider, Callable[[], Awaitable[ProviderStatus]]] = {
            ModelProvider.ANTHROPIC: self._anthropic,
            ModelProvider.OPENAI: self._openai,
            ModelProvider.GOOGLE: self._google,
        }

    def invalidate(self, provider: ModelProvider) -> None:
        self._cache.pop(provider, None)

    async def status(self, provider: ModelProvider) -> ProviderStatus:
        check = self.checks[provider]  # KeyError: no check for this provider (the route answers 404)
        lock = self._locks.setdefault(provider, asyncio.Lock())
        async with lock:
            loop = asyncio.get_running_loop()
            cached = self._cache.get(provider)
            if cached is not None and loop.time() - cached[0] < CACHE_SECONDS:
                return cached[1]
            result = await check()
            self._cache[provider] = (loop.time(), result)
        await self._update_notice(result)
        return result

    async def _update_notice(self, result: ProviderStatus) -> None:
        provider, credential = result.provider, result.credential
        if result.state is ProviderState.OK:
            await self._store.run(lambda s: clear_notice(s, provider))
        elif result.state is ProviderState.NEEDS_SIGN_IN and credential is not ProviderCredential.NONE:
            await self._store.run(lambda s: record_notice(s, provider, credential))

    # -- the checks ----------------------------------------------------------------------------

    def _api_key(self, provider: ModelProvider) -> tuple[str | None, ProviderStatus | None]:
        try:
            credential = load_upstream_credentials(self._config.credentials_dir).get(provider)
        except CredentialError as exc:
            return None, _status(provider, ProviderState.NEEDS_SIGN_IN, ProviderCredential.API_KEY, str(exc))
        return (credential.value if credential is not None else None), None

    async def _anthropic(self) -> ProviderStatus:
        provider = ModelProvider.ANTHROPIC
        key, problem = self._api_key(provider)
        if problem is not None:
            return problem
        headers = {"anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json"}
        if key is not None:
            kind = ProviderCredential.API_KEY
            headers["x-api-key"] = key
        else:
            kind = ProviderCredential.CLAUDE_SIGN_IN
            try:
                login = read_anthropic_login(self._config.anthropic_login_path)
            except FileNotFoundError:
                return _status(provider, ProviderState.NEEDS_SIGN_IN, ProviderCredential.NONE, "not signed in")
            except AnthropicLoginError as exc:
                return _status(provider, ProviderState.NEEDS_SIGN_IN, kind, str(exc))
            if login.expired(utc_now()):
                return _status(provider, ProviderState.NEEDS_SIGN_IN, kind, "the Claude sign-in expired")
            headers["authorization"] = f"Bearer {login.access_token}"
            headers["anthropic-beta"] = PROVIDER_SPECS[provider].oauth_beta or ""
        url = self._config.upstreams[provider] + "/v1/messages/count_tokens"
        body = {"model": COUNT_TOKENS_MODEL, "messages": [{"role": "user", "content": "status check"}]}
        answer = await self._request("POST", url, headers=headers, json=body)
        return _judge(provider, kind, answer)

    async def _openai(self) -> ProviderStatus:
        provider = ModelProvider.OPENAI
        key, problem = self._api_key(provider)
        if problem is not None:
            return problem
        if key is not None:
            url = self._config.upstreams[provider] + "/v1/models"
            answer = await self._request("GET", url, headers={"authorization": f"Bearer {key}"})
            return _judge(provider, ProviderCredential.API_KEY, answer)
        kind = ProviderCredential.CHATGPT_LOGIN
        try:
            login = ChatGptLogin.load(self._config.chatgpt_login_path, self._config.chatgpt, http=self._http(),
                                      publish_to=self._config.chatgpt_access_path)  # fmt: skip
        except ChatGptLoginError as exc:
            return _status(provider, ProviderState.NEEDS_SIGN_IN, kind, str(exc))
        if login is None:
            return _status(provider, ProviderState.NEEDS_SIGN_IN, ProviderCredential.NONE, "not signed in")
        tokens: ChatGptTokens | None = None
        answer = _Answer(self._config.chatgpt.status_url)
        for _attempt in range(2):  # a 401 refreshes once and retries, like the proxy
            try:
                tokens = await (
                    login.tokens() if tokens is None else login.refresh_after_unauthorized(tokens.access_token)
                )
            except ChatGptRefreshRefused as exc:
                return _status(provider, ProviderState.NEEDS_SIGN_IN, kind, str(exc))
            except ChatGptLoginError as exc:
                return _status(provider, ProviderState.UNREACHABLE, kind, str(exc))
            headers = {"authorization": f"Bearer {tokens.access_token}", "chatgpt-account-id": tokens.account_id,
                       "user-agent": "codex-cli"}  # fmt: skip
            answer = await self._request("GET", self._config.chatgpt.status_url, headers=headers)
            if answer.status != 401:
                break
        return _judge(provider, kind, answer)

    async def _google(self) -> ProviderStatus:
        provider = ModelProvider.GOOGLE
        try:
            load_upstream_credentials(self._config.credentials_dir)
        except CredentialError as exc:  # a google.env (there is no API-key mode), or another unsafe key file
            return _status(provider, ProviderState.UNREACHABLE, ProviderCredential.NONE, str(exc))
        kind = ProviderCredential.GOOGLE_SIGN_IN
        try:
            login = GoogleLogin.load(self._config.google_login_path, self._config.google_login, http=self._http(),
                                     publish_to=self._config.google_access_path)  # fmt: skip
        except GoogleLoginError as exc:
            return _status(provider, ProviderState.NEEDS_SIGN_IN, kind, str(exc))
        if login is None:
            return _status(provider, ProviderState.NEEDS_SIGN_IN, ProviderCredential.NONE, "not signed in")
        tokens: GoogleTokens | None = None
        url = self._config.upstreams[provider] + "/v1internal:loadCodeAssist"
        answer = _Answer(url)
        for _attempt in range(2):  # a 401 refreshes once and retries, like the proxy
            try:
                tokens = await (
                    login.tokens() if tokens is None else login.refresh_after_unauthorized(tokens.access_token)
                )
            except GoogleRefreshRefused as exc:
                return _status(provider, ProviderState.NEEDS_SIGN_IN, kind, str(exc))
            except GoogleLoginError as exc:
                return _status(provider, ProviderState.UNREACHABLE, kind, str(exc))
            headers = {"authorization": f"Bearer {tokens.access_token}", "content-type": "application/json"}
            answer = await self._request("POST", url, headers=headers, json=LOAD_CODE_ASSIST)
            if answer.status != 401:
                break
        return _judge(provider, kind, answer)

    async def _request(self, method: str, url: str, **kwargs: object) -> _Answer:
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT):
                async with self._http().request(method, url, allow_redirects=False, **kwargs) as response:  # type: ignore[arg-type]
                    await response.content.read(64 * 1024)
                    return _Answer(url, status=response.status)
        except (aiohttp.ClientError, TimeoutError) as exc:
            return _Answer(url, failure=describe_network_error(exc, url))


def _status(provider: ModelProvider, state: ProviderState, credential: ProviderCredential,
            reason: str | None = None) -> ProviderStatus:  # fmt: skip
    sign_in = None if credential is ProviderCredential.API_KEY else SIGN_IN_FLOW.get(provider)
    return ProviderStatus(provider=provider, state=state, credential=credential, sign_in=sign_in,
                          reason=reason[:512] if reason else None, checked_at=utc_now())  # fmt: skip


def _judge(provider: ModelProvider, kind: ProviderCredential, answer: _Answer) -> ProviderStatus:
    host = urlsplit(answer.url).hostname or answer.url
    if answer.failure is not None:
        logger.warning("provider status: %s unreachable: %s", provider.value, answer.failure)
        return _status(provider, ProviderState.UNREACHABLE, kind, answer.failure)
    assert answer.status is not None
    if answer.status in (401, 403):
        reason = "the API key was refused" if kind is ProviderCredential.API_KEY else "the sign-in was refused"
        return _status(provider, ProviderState.NEEDS_SIGN_IN, kind, f"{reason} (HTTP {answer.status} from {host})")
    if answer.status >= 500:
        return _status(provider, ProviderState.UNREACHABLE, kind, f"{host} answered HTTP {answer.status}")
    return _status(provider, ProviderState.OK, kind)

