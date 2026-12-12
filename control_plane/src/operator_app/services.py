"""Everything the operator routes use, built once per process around the ``SessionSupervisor``."""

from __future__ import annotations

from dataclasses import dataclass, field

import aiohttp

from ..attachments import AttachmentStore
from ..config import ControlPlaneConfig
from ..notifications import Notifier, VapidKey
from ..signin.service import SignInService
from ..signin.status import ProviderStatusService
from ..supervisor import SessionSupervisor
from .audit import OperatorAudit
from .auth import OperatorAuth

MAX_LIVE_STREAMS = 16


@dataclass
class OperatorServices:
    config: ControlPlaneConfig
    supervisor: SessionSupervisor
    auth: OperatorAuth
    attachments: AttachmentStore
    audit: OperatorAudit
    providers: ProviderStatusService
    sign_in: SignInService
    http: ProviderHttp
    notifier: Notifier | None = None  # with [web_push] configured
    live_streams: set[object] = field(default_factory=set)

    async def aclose(self) -> None:
        if self.notifier is not None:
            await self.notifier.aclose()
        await self.sign_in.aclose()
        await self.http.aclose()


class ProviderHttp:
    """The operator process's HTTP client for provider status checks and sign-ins (made on first use)."""

    def __init__(self) -> None:
        self._session: aiohttp.ClientSession | None = None

    def __call__(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60))
        return self._session

    async def aclose(self) -> None:
        if self._session is not None:
            await self._session.close()


def build_services(config: ControlPlaneConfig, supervisor: SessionSupervisor) -> OperatorServices:
    audit = OperatorAudit(config.activity_dir / "operator-audit.jsonl")
    http = ProviderHttp()
    providers = ProviderStatusService(config, supervisor.store, http)
    notifier = None
    if config.web_push is not None:
        key = VapidKey.load_or_create(config.web_push_key, config.web_push.contact)
        notifier = Notifier(supervisor.store, key, http)
    return OperatorServices(
        config=config,
        supervisor=supervisor,
        auth=OperatorAuth(config.operator, supervisor.store, audit),
        attachments=AttachmentStore(config.attachments_root),
        audit=audit,
        providers=providers,
        sign_in=SignInService(config, supervisor.store, audit, providers, http),
        http=http,
        notifier=notifier,
    )
