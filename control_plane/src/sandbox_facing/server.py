"""The sandbox-facing process: one TCP port (8080) serving the model proxy and the forward proxy.

``SniffingProtocol`` looks at the first bytes of each connection: a request
line starting with ``CONNECT `` goes to the forward proxy (asyncio streams);
anything else is buffered until its request head is complete (at most
``HTTP_HEAD_LIMIT`` bytes within ``request_head_timeout_seconds``, otherwise
the connection is closed) and then handed, with the bytes already read, to
aiohttp's low-level HTTP server, which serves ``GET /health`` and
``/proxy/{provider}/...``. Every HTTP response closes its connection
(``force_close``), so each connection carries one request and every request
head passes the size and time bound (no slow keep-alive heads). Both paths
see the real socket, so the network binding (``binding.py``) works for both.
Connections over ``max_connections`` (or ``max_connections_per_peer`` from
one address) are closed at once (``limits.py``).

``SandboxFacingServer`` owns the process's pieces: the read-only view of
``access.db``, the RPC client to the operator (``operator_link.py``: events,
stops, cutoff acknowledgements, recording, holds, credential notices, ChatGPT
and Google refreshes), the connection registry and its ``AccessWatcher``, the upstream
HTTP client, the upstream credentials (read-only) and the listener. This
process runs in its own container under its own uid (roadmap step 4c): it holds
no writable store, no launcher socket and no runner secret, so code execution
here does not reach operator authority. There is no operator route on this port.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web
from shared_data.common import ModelProvider
from shared_data.control_plane_rpc import RefreshChatGpt, RefreshDone, RefreshGoogle

from ..clock import utc_now
from ..config import ControlPlaneConfig
from ..connections import AccessWatcher, ConnectionRegistry
from ..netinfo import own_addresses
from ..observability.activity import ActivityLogger
from ..providers import UpstreamCredential, load_upstream_credentials
from ..rpc.client import RpcClient, RpcRefused, RpcUnavailable
from ..security.addresses import IPAddress
from ..security.rate_limit import SlidingWindowRateLimiter
from ..store import AccessUnavailable, AsyncAccess
from ..store.schema import SCHEMA_VERSION
from .binding import NetworkBinding
from .context import PolicyCache, SandboxFacingContext
from .credentials import LiveCredentials
from .forward_proxy import Connector, ForwardProxy, Resolver, direct_connector, system_resolver
from .limits import ConnectionLimiter, RequestBudget
from .model_proxy import CONTEXT_KEY, handle_health, handle_proxy, handle_userinfo_ca
from .operator_link import ProxyAccess, ProxyEvents, ProxyRecorder, ProxyStopper
from .relay import RunnerRelay
from .userinfo import UserinfoCa

logger = logging.getLogger(__name__)

SNIFF_BYTES = len(b"CONNECT ")
FORWARD_PROXY_HEAD_LIMIT = 8 * 1024
HTTP_HEAD_LIMIT = 64 * 1024
_HEAD_TOO_LARGE = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


async def _close_after_response(_request: web.Request, response: web.StreamResponse) -> None:
    response.force_close()


def build_app(ctx: SandboxFacingContext) -> web.Application:
    app = web.Application(client_max_size=ctx.config.sandbox_facing.max_body_bytes)
    app[CONTEXT_KEY] = ctx
    app.on_response_prepare.append(_close_after_response)
    app.router.add_get("/health", handle_health)
    app.router.add_get("/histarium/userinfo-ca.pem", handle_userinfo_ca)
    app.router.add_route("*", "/proxy/{provider}/{tail:.*}", handle_proxy)
    return app


class SniffingProtocol(asyncio.Protocol):
    """Routes one accepted connection to the forward proxy or the HTTP server, by its first bytes."""

    def __init__(
        self,
        http_factory: web.Server,
        forward_proxy: ForwardProxy,
        tasks: set[asyncio.Task[Any]],
        *,
        limiter: ConnectionLimiter,
        head_timeout: float,
    ) -> None:
        self._http_factory = http_factory
        self._forward_proxy = forward_proxy
        self._tasks = tasks
        self._limiter = limiter
        self._head_timeout = head_timeout
        self._buffer = b""
        self._transport: asyncio.Transport | None = None
        self._timer: asyncio.TimerHandle | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.Transport)
        self._transport = transport
        if not self._limiter.admit(transport):
            transport.abort()
            return
        self._timer = asyncio.get_running_loop().call_later(self._head_timeout, transport.abort)

    def data_received(self, data: bytes) -> None:
        transport = self._transport
        assert transport is not None
        if transport.is_closing():
            return
        self._buffer += data
        if len(self._buffer) < SNIFF_BYTES and b"\n" not in self._buffer:
            return
        connect = self._buffer.startswith(b"CONNECT ")
        if not connect and b"\r\n\r\n" not in self._buffer and b"\n\n" not in self._buffer:
            if len(self._buffer) > HTTP_HEAD_LIMIT:
                transport.write(_HEAD_TOO_LARGE)
                transport.close()
            return  # wait for the rest of the head; the timer still runs
        if self._timer is not None:
            self._timer.cancel()
        loop = asyncio.get_running_loop()
        if connect:
            reader = asyncio.StreamReader(limit=FORWARD_PROXY_HEAD_LIMIT, loop=loop)
            protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
            transport.set_protocol(protocol)
            protocol.connection_made(transport)
            reader.feed_data(self._buffer)
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            task = loop.create_task(self._forward_proxy.handle(reader, writer))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        else:
            handler = self._http_factory()
            transport.set_protocol(handler)
            handler.connection_made(transport)
            handler.data_received(self._buffer)
        self._buffer = b""

    def connection_lost(self, exc: Exception | None) -> None:
        if self._timer is not None:
            self._timer.cancel()


class SandboxFacingServer:
    def __init__(
        self,
        config: ControlPlaneConfig,
        *,
        credentials: Mapping[ModelProvider, UpstreamCredential] | None = None,
        resolver: Resolver = system_resolver,
        connector: Connector = direct_connector,
        own: tuple[IPAddress, ...] | None = None,
        binding: NetworkBinding | None = None,
        relay: RunnerRelay | None = None,
    ) -> None:
        self.config = config
        self._own = own
        self._credentials = credentials
        self._resolver = resolver
        self._connector = connector
        self._binding = binding
        self.relay = relay
        self.ctx: SandboxFacingContext | None = None
        self._runner: web.AppRunner | None = None
        self._server: asyncio.Server | None = None
        self._watcher_task: asyncio.Task[None] | None = None
        self._restart_gaps: asyncio.Task[None] | None = None
        self._tunnel_tasks: set[asyncio.Task[Any]] = set()

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        config = self.config
        access = AsyncAccess(config.access_db, schema_version=SCHEMA_VERSION)
        rpc = RpcClient(config.rpc_socket, server_uid=config.uids.operator)
        static = (
            self._credentials if self._credentials is not None else load_upstream_credentials(config.credentials_dir)
        )
        upstream = aiohttp.ClientSession(auto_decompress=False, timeout=aiohttp.ClientTimeout(total=None))

        async def refresh(used_sha256: str, force: bool) -> str:
            try:
                done = await rpc.call(RefreshChatGpt(used_sha256=used_sha256, force=force), RefreshDone,
                                      timeout=config.chatgpt.refresh_timeout_seconds + 5.0)  # fmt: skip
            except (RpcUnavailable, RpcRefused) as exc:
                logger.error("the operator could not be asked to refresh the ChatGPT login: %s", exc)
                return "unreachable"
            return done.outcome

        async def refresh_google(used_sha256: str, force: bool) -> str:
            try:
                done = await rpc.call(RefreshGoogle(used_sha256=used_sha256, force=force), RefreshDone,
                                      timeout=config.google_login.refresh_timeout_seconds + 5.0)  # fmt: skip
            except (RpcUnavailable, RpcRefused) as exc:
                logger.error("the operator could not be asked to refresh the Google sign-in: %s", exc)
                return "unreachable"
            return done.outcome

        try:
            credentials = LiveCredentials(config, static, http=upstream, owner_uid=config.uids.operator,
                                          refresh=refresh, refresh_google=refresh_google)  # fmt: skip
        except BaseException:
            await upstream.close()
            raise
        registry = ConnectionRegistry()
        stopper = ProxyStopper(rpc, registry, pending_file=config.proxy_state_dir / "pending-cutoffs.json",
                               access=access)  # fmt: skip
        stopper.resume_pending()
        events = ProxyEvents(rpc, outbox_file=config.proxy_state_dir / "pending-events.jsonl")
        events.resume_pending()
        recorder = ProxyRecorder(rpc)
        try:  # its key never leaves this container (userinfo.py)
            userinfo = UserinfoCa.load_or_create(config.proxy_state_dir / "userinfo-ca", owner_uid=os.geteuid())
        except BaseException:
            await upstream.close()
            raise
        settings = config.sandbox_facing
        binding = self._binding or NetworkBinding(
            access, enabled=config.network_binding, host_for=lambda n: urlsplit(config.runner_url(n)).hostname or ""
        )
        ctx = SandboxFacingContext(
            config=config,
            access=access,
            rpc=rpc,
            events=events,
            registry=registry,
            stopper=stopper,
            binding=binding,
            activity=ActivityLogger(config.proxy_activity_dir),
            credentials=credentials,
            upstream=upstream,
            policies=PolicyCache(credentials),
            session_limiter=SlidingWindowRateLimiter(limit=settings.requests_per_minute),
            auth_failure_limiter=SlidingWindowRateLimiter(limit=settings.auth_failures_per_minute),
            connect_limiter=SlidingWindowRateLimiter(limit=settings.connects_per_minute),
            budget=RequestBudget(
                per_sandbox=settings.max_concurrent_requests_per_sandbox,
                total_bytes=settings.request_memory_budget_bytes,
                held_per_sandbox=settings.max_held_bytes_per_sandbox,
            ),
            recorder=recorder,
            userinfo=userinfo,
        )
        self.ctx = ctx
        events.start()
        recorder.start()
        self._restart_gaps = asyncio.create_task(_report_restart(access, recorder))
        # A cut-off sandbox's recorded traffic is delivered before its cutoff is acknowledged (for at most a
        # moment: recording never holds the watcher, review 3), so its run is sealed after it is in.
        watcher = AccessWatcher(ProxyAccess(access, rpc, stopper), registry, interval=settings.watch_interval_seconds,
                                before_ack=recorder.flush_for)  # fmt: skip
        self._watcher_task = asyncio.create_task(watcher.run())
        # Unread request bodies are drained for at most 1 s after an early answer (aiohttp default: 10 s).
        self._runner = web.AppRunner(build_app(ctx), access_log=None, lingering_time=1.0, keepalive_timeout=5.0)
        await self._runner.setup()
        http_factory = self._runner.server
        assert http_factory is not None
        forward_proxy = ForwardProxy(
            ctx, resolver=self._resolver, connector=self._connector, own_addresses=self._own_addresses()
        )
        loop = asyncio.get_running_loop()
        limiter = ConnectionLimiter(max_total=settings.max_connections, max_per_peer=settings.max_connections_per_peer)
        head_timeout = settings.request_head_timeout_seconds
        self._server = await loop.create_server(
            lambda: SniffingProtocol(
                http_factory, forward_proxy, self._tunnel_tasks, limiter=limiter, head_timeout=head_timeout
            ),
            host=settings.host,
            port=settings.port,
            reuse_address=True,
        )
        logger.info("sandbox-facing server listening on %s:%s", settings.host, self.port)
        if self.relay is not None:
            await self.relay.start()

    def _own_addresses(self) -> tuple[IPAddress, ...]:
        """This container's addresses, which the forward proxy never connects to (review L5)."""
        return self._own if self._own is not None else own_addresses()

    async def stop(self) -> None:
        if self._restart_gaps is not None:
            self._restart_gaps.cancel()
            await asyncio.gather(self._restart_gaps, return_exceptions=True)
        if self.relay is not None:
            await self.relay.close()
        if self._server is not None:
            self._server.close()
        ctx = self.ctx
        if ctx is not None:
            ctx.registry.close_where(lambda _r: True)
        for task in list(self._tunnel_tasks):
            task.cancel()
        if self._tunnel_tasks:
            await asyncio.gather(*self._tunnel_tasks, return_exceptions=True)
        if self._runner is not None:
            await self._runner.cleanup()
        if self._watcher_task is not None:
            self._watcher_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._watcher_task
        if ctx is not None:
            if ctx.background:
                await asyncio.gather(*list(ctx.background), return_exceptions=True)
            await ctx.upstream.close()
            ctx.activity.close()
            await ctx.recorder.close(timeout=5.0)
            await ctx.stopper.aclose()
            await ctx.events.aclose()
            await ctx.access.close()


RESTART_RETRY_SECONDS = (0.5, 1.0, 2.0, 5.0, 10.0)  # then every 10 s until the access snapshot can be read


async def _report_restart(access: AsyncAccess, recorder: ProxyRecorder) -> None:
    """At start: work the previous proxy process had not delivered (a crash, a kill) is gone; say so in the feed
    and live run of every sandbox running or frozen (a frozen one's run is live too), since nothing else can
    (review 4). An unreadable access snapshot is retried, never a reason to say nothing (final review, note 3)."""
    attempt = 0
    while True:
        try:
            started = await access.run(lambda a: a.started_sandboxes())
            break
        except AccessUnavailable:
            delay = RESTART_RETRY_SECONDS[min(attempt, len(RESTART_RETRY_SECONDS) - 1)]
            if attempt == 0:
                logger.warning("the access snapshot is unavailable; the restart gap is reported when it is back")
            attempt += 1
            await asyncio.sleep(delay)
    for sandbox in started:
        await recorder.report_gap(sandbox, None, None, utc_now(),
                                  "the proxy (re)started: exchanges in flight before it may be missing")  # fmt: skip


async def serve(config: ControlPlaneConfig) -> None:
    relay = RunnerRelay(config.relay_socket, operator_uid=config.uids.operator,
                        runner_url_template=config.runner_url_template)  # fmt: skip
    server = SandboxFacingServer(config, relay=relay)
    await server.start()
    try:
        await asyncio.Event().wait()
    finally:
        await server.stop()
