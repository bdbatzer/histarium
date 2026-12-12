"""The operator process: FastAPI app on the operator port (8090), published only to the host's loopback.

It owns the ``SessionSupervisor`` (started in the lifespan) and everything
built around it (``services.py``): passkey authentication (``auth.py``), the
JSON API (``routes.py``, ``auth_routes.py``), the live SSE stream
(``live.py``), the terminal WebSocket (``terminal_ws.py``), notifications
(``notification_routes.py``, the notifier in ``src/notifications/``) and the UI shell (``static/``, the
service worker at ``/sw.js``). ``guard.py`` wraps the whole app: Host, Origin and CSRF checks,
CSP and the other security headers.

Nothing here is reachable from a sandbox: this process runs in the operator
container, which is on no sandbox network, and the listener is bound only to
that container's own network address, checked at startup (``listener.py``).
The lifespan also serves the proxy's narrow RPC (``src/rpc/``) on a Unix
socket. No route accepts a sandbox credential or a forwarded-identity header;
the only credential is the operator session cookie, minted after a passkey
ceremony.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, Response
from starlette.staticfiles import StaticFiles

from ..config import ControlPlaneConfig
from ..rpc.server import RpcServer
from ..rpc.service import OperatorRpc
from ..supervisor import SessionSupervisor
from . import auth_routes, live, notification_routes, provider_routes, routes, runs_routes, terminal_ws
from .api_support import install_error_handlers
from .guard import OperatorGuard
from .listener import ListenerPolicy
from .services import build_services

STATIC_DIR = Path(__file__).with_name("static")


def create_operator_app(
    config: ControlPlaneConfig, *, supervisor: SessionSupervisor | None = None, bound_address: str | None = None
) -> OperatorGuard:
    """The ASGI app (guard around FastAPI). With *supervisor* given (tests), services are built at once.

    *bound_address* is the listener's address (``__main__``); requests on any other local address are refused.
    """

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if supervisor is not None:
            yield
            return
        sup = await SessionSupervisor.create(config)
        app.state.supervisor = sup
        app.state.services = build_services(config, sup)
        await sup.start()
        if app.state.services.notifier is not None:
            app.state.services.notifier.start()
        operator_rpc = OperatorRpc(config, sup, app.state.services.http)
        rpc = RpcServer(config.rpc_socket, client_uid=config.uids.proxy, handler=operator_rpc.handle,
                        records=operator_rpc, on_malformed=operator_rpc.malformed)  # fmt: skip
        await rpc.start()
        try:
            yield
        finally:
            await rpc.close()
            await app.state.services.aclose()
            await sup.aclose()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.config = config
    if supervisor is not None:
        app.state.supervisor = supervisor
        app.state.services = build_services(config, supervisor)
    install_error_handlers(app)

    @app.get("/health", include_in_schema=False)
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", include_in_schema=False)
    async def index() -> Response:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")

    @app.get("/sw.js", include_in_schema=False)
    async def service_worker() -> Response:
        # At the root so its scope is the whole app (a worker under /static/ could only control /static/).
        return FileResponse(STATIC_DIR / "sw.js", media_type="text/javascript; charset=utf-8",
                            headers={"cache-control": "no-cache"})  # fmt: skip

    app.include_router(auth_routes.router)
    app.include_router(routes.router)
    app.include_router(notification_routes.router)
    app.include_router(live.router)
    app.include_router(runs_routes.router)
    app.include_router(provider_routes.router)
    app.include_router(terminal_ws.router)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    policy = ListenerPolicy(bound_address=bound_address)
    return OperatorGuard(app, config.operator, policy=policy)
