"""Provider sign-in flows, run inside the control plane (operator process), never through a sandbox.

``start`` (behind a passkey step-up, ``operator_app/provider_routes.py``) begins a flow for a provider whose
credential is the control plane's own sign-in (or missing): OpenAI runs the ChatGPT device-code flow
(``chatgpt_device.py``; a background task polls until the operator has entered the code), Anthropic the
Claude OAuth flow (``anthropic_oauth.py``; ``submit_code`` takes the code the operator pastes back), Google the
PKCE paste-code flow of Antigravity CLI (``google_oauth.py``; the code, or the redirect page's address, pasted
back). A provider with an operator-installed API key has no flow (``api_key_configured``).

On success the credential is written atomically (only this process writes there): ``anthropic-oauth.json``
0640 to ``<shared_dir>/credentials/`` (the proxy container mounts it read-only); the ChatGPT login 0600 to
``<state_dir>/credentials/openai-chatgpt.json`` under its ``flock``, with only its access token, account id and
expiry published 0640 to ``<shared_dir>/credentials/openai-chatgpt-access.json``; the Google sign-in the same way
(``google-oauth.json`` 0600, ``google-access.json`` 0640 with the access token and expiry); the sandbox-facing process
reloads it on its next request, which also puts it into the credential tripwire
(``sandbox_facing/credentials.py``). Then the status cache is cleared, the provider's credential notice is
cleared and the audit log records ``provider_sign_in``. No credential is ever returned to the browser,
logged or sent to a sandbox.

Flows live in memory (a restart forgets them), at most one per provider (a new one replaces the old one),
bound to the operator session that started them, and expire after 15 minutes.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

import aiohttp
from shared_data.common import ModelProvider, new_opaque_id
from shared_data.operator_api import (
    ProviderCredential,
    SignInKind,
    SignInProgress,
    SignInStart,
    SignInState,
)

from ..anthropic_login import write_anthropic_login
from ..chatgpt_login import ChatGptTokens, write_login_file
from ..clock import utc_now
from ..config import ControlPlaneConfig
from ..credential_notices import clear_notice
from ..google_login import GoogleTokens
from ..google_login import write_login_file as write_google_login
from ..login_files import lock_file
from ..operator_app.audit import OperatorAudit
from ..store import AsyncStore
from . import google_oauth
from .anthropic_oauth import Authorization, exchange_code, start_authorization
from .chatgpt_device import DEVICE_CODE_LIFETIME, DeviceCode, request_device_code, wait_for_tokens
from .common import SignInProblem
from .status import ProviderStatusService

logger = logging.getLogger(__name__)
FLOW_LIFETIME = DEVICE_CODE_LIFETIME
PROVIDER_LABEL = {ModelProvider.ANTHROPIC: "Anthropic", ModelProvider.OPENAI: "OpenAI", ModelProvider.GOOGLE: "Google"}


class SignInError(Exception):
    """A refused request (mapped to an HTTP answer by the routes)."""

    def __init__(self, status: int, code: str, detail: str | None = None) -> None:
        super().__init__(code)
        self.status, self.code, self.detail = status, code, detail


@dataclass
class _Flow:
    flow_id: str
    provider: ModelProvider
    owner: str  # the operator session's token hash
    device: str  # the signed-in passkey, for the audit log
    kind: SignInKind
    expires_at: datetime
    state: SignInState = SignInState.PENDING
    error: str | None = None
    authorization: Authorization | google_oauth.Authorization | None = field(default=None, repr=False)
    task: asyncio.Task[None] | None = None

    def progress(self) -> SignInProgress:
        if self.state is SignInState.PENDING and utc_now() >= self.expires_at:
            self.state = SignInState.EXPIRED
        return SignInProgress(flow_id=self.flow_id, provider=self.provider, state=self.state, error=self.error)


class SignInService:
    def __init__(
        self,
        config: ControlPlaneConfig,
        store: AsyncStore,
        audit: OperatorAudit,
        status: ProviderStatusService,
        http: Callable[[], aiohttp.ClientSession],
    ) -> None:
        self._config = config
        self._store = store
        self._audit = audit
        self._status = status
        self._http = http
        self._flows: dict[ModelProvider, _Flow] = {}

    async def start(self, provider: ModelProvider, *, owner: str, device: str) -> SignInStart:
        if provider not in PROVIDER_LABEL:
            raise SignInError(404, "no_sign_in", "this provider has no sign-in")
        current = await self._status.status(provider)
        if current.credential is ProviderCredential.API_KEY:
            detail = f"{PROVIDER_LABEL[provider]} uses an API key installed on the server; replace it there"
            raise SignInError(409, "api_key_configured", detail)
        self._drop(provider)
        expires_at = utc_now() + FLOW_LIFETIME
        flow = _Flow(new_opaque_id(), provider, owner, device, SignInKind.PASTE_CODE, expires_at)
        user_code = None
        if provider is ModelProvider.OPENAI:
            try:
                code = await request_device_code(self._http(), self._config.chatgpt)
            except SignInProblem as exc:
                raise SignInError(502, "sign_in_unavailable", str(exc)) from None
            flow.kind, url, user_code = SignInKind.DEVICE_CODE, code.verification_url, code.user_code
            flow.task = asyncio.create_task(self._complete_device(flow, code))
        elif provider is ModelProvider.GOOGLE:
            flow.authorization = google_oauth.start_authorization(self._config.google_login)
            url = flow.authorization.url
        else:
            flow.authorization = start_authorization(self._config.anthropic_login)
            url = flow.authorization.url
        self._flows[provider] = flow
        self._audit.record("provider_sign_in_started", provider=provider.value, flow=flow.flow_id,
                           kind=flow.kind.value, device=device)  # fmt: skip
        return SignInStart(flow_id=flow.flow_id, provider=provider, kind=flow.kind, url=url, user_code=user_code,
                           expires_at=expires_at)  # fmt: skip

    def progress(self, provider: ModelProvider, flow_id: str, *, owner: str) -> SignInProgress:
        return self._flow(provider, flow_id, owner).progress()

    async def submit_code(self, provider: ModelProvider, flow_id: str, code: str, *, owner: str) -> SignInProgress:
        flow = self._flow(provider, flow_id, owner)
        if flow.kind is not SignInKind.PASTE_CODE or flow.authorization is None:
            raise SignInError(409, "no_code_expected")
        if flow.progress().state is not SignInState.PENDING:
            return flow.progress()
        try:
            if isinstance(flow.authorization, google_oauth.Authorization):
                tokens = await google_oauth.exchange_code(self._http(), self._config.google_login, flow.authorization,
                                                          code)  # fmt: skip
                await asyncio.to_thread(self._write_google, tokens)
            else:
                login = await exchange_code(self._http(), self._config.anthropic_login, flow.authorization, code)
                await asyncio.to_thread(write_anthropic_login, self._config.anthropic_login_path, login)
        except SignInProblem as exc:
            self._finish(flow, SignInState.FAILED, str(exc))
            return flow.progress()
        await self._succeeded(flow)
        return flow.progress()

    async def aclose(self) -> None:
        for provider in list(self._flows):
            self._drop(provider)

    # -- internals ---------------------------------------------------------------------------------

    def _flow(self, provider: ModelProvider, flow_id: str, owner: str) -> _Flow:
        flow = self._flows.get(provider)
        if flow is None or flow.flow_id != flow_id or flow.owner != owner:
            raise SignInError(404, "unknown_sign_in")
        return flow

    def _drop(self, provider: ModelProvider) -> None:
        flow = self._flows.pop(provider, None)
        if flow is not None and flow.task is not None:
            flow.task.cancel()

    async def _complete_device(self, flow: _Flow, code: DeviceCode) -> None:
        try:
            tokens = await wait_for_tokens(self._http(), self._config.chatgpt, code, lifetime=FLOW_LIFETIME)
            await asyncio.to_thread(self._write_chatgpt, tokens)
        except TimeoutError:
            self._finish(flow, SignInState.EXPIRED, "the one-time code expired; start again")
            return
        except SignInProblem as exc:
            self._finish(flow, SignInState.FAILED, str(exc))
            return
        await self._succeeded(flow)

    def _write_chatgpt(self, tokens: ChatGptTokens) -> None:
        path = self._config.chatgpt_login_path
        fd = lock_file(path)  # the same lock as the refreshes (all in the operator container)
        try:
            write_login_file(path, tokens, access_path=self._config.chatgpt_access_path)
        finally:
            os.close(fd)

    def _write_google(self, tokens: GoogleTokens) -> None:
        path = self._config.google_login_path
        fd = lock_file(path)  # the same lock as the refreshes (all in the operator container)
        try:
            write_google_login(path, tokens, access_path=self._config.google_access_path)
        finally:
            os.close(fd)

    async def _succeeded(self, flow: _Flow) -> None:
        provider = flow.provider
        self._status.invalidate(provider)
        await self._store.run(lambda s: clear_notice(s, provider))
        self._finish(flow, SignInState.SUCCEEDED, None)
        logger.info("%s sign-in completed", PROVIDER_LABEL[provider])

    def _finish(self, flow: _Flow, state: SignInState, error: str | None) -> None:
        flow.state, flow.error = state, error[:512] if error else None
        self._audit.record("provider_sign_in", provider=flow.provider.value, flow=flow.flow_id,
                           outcome=state.value, error=flow.error, device=flow.device)  # fmt: skip
