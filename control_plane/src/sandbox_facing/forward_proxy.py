"""The forward proxy: HTTP ``CONNECT`` on the sandbox-facing port, for non-model egress.

Sandbox processes reach the outside only through here
(``HTTPS_PROXY=http://histarium:<session token>@control-plane:8080``). Per
``CONNECT host:443``:

1. Read the request head (8 KiB, 10 s).
2. Identify the sandbox by the network the connection arrived on
   (``binding.py``) and require a live session token of that same sandbox in
   ``Proxy-Authorization`` (Basic with the token as password, or Bearer);
   otherwise 407 and ``credential_rejected``. A frozen sandbox's (suspended)
   token from its own network gets 503 with ``Retry-After`` instead: it works
   again after Resume, and a 407 would make a client ask for other credentials. Then a per-session CONNECT rate
   limit (``connects_per_minute``; refused CONNECTs count) gives 429.
3. Destination policy: no IP literals (any spelling), port 443 only, a valid
   public hostname (``shared_data.common.normalize_hostname``) that is exactly
   one of the sandbox's ``extra_domains`` (from its definition snapshot; no
   implied subdomains). Anything else is denied (403, ``egress_denied``), or,
   if the operator enabled egress holds, held until approved (single use),
   denied, expired, canceled or abandoned: the operator holds, records and
   decides it (the ``hold`` RPC); closing this CONNECT closes that call, which
   cancels the request.
4. Resolve the host once and check every address (``security/addresses.py``):
   any private, loopback, link-local, metadata, CGNAT/tailnet, special or
   control-plane address refuses the whole answer. Then connect to an address
   that passed (by IP, never re-resolving: no DNS rebinding window).
5. Answer 200, then read the tunnel's first TLS record: it must be one
   complete ClientHello whose SNI is exactly the approved host
   (``security/tls.py``), or the tunnel is closed before a byte reaches the
   destination and the operator sees an ``egress_denied`` event (also for no
   SNI, Encrypted Client Hello, bytes that are not TLS, a malformed or
   fragmented hello, or no hello within the head timeout). On a shared CDN
   address this keeps the tunnel on the approved site. The server's first record
   is read before it is relayed: when it is a HelloRetryRequest, the client's
   second ClientHello (after at most one ChangeCipherSpec record) must name the
   approved host too, before anything more goes either way.
6. Send that ClientHello on and relay bytes both ways until either side closes
   or the tunnel idles out. The tunnel is registered with the
   ``ConnectionRegistry``, so revocation or a security stop aborts it within one
   watch interval.

**The one exception: Antigravity's token check** (``userinfo.py``). For a session whose harness is Antigravity
CLI, ``CONNECT www.googleapis.com:443`` is not tunnelled: after the same authentication, binding and rate checks
the proxy answers 200 and terminates the TLS itself with a leaf from its userinfo CA (which only agy trusts, and
which may sign only ``www.googleapis.com``), reads one request, answers ``GET /oauth2/v2/userinfo`` with a synthetic
profile and anything else with 403 and an ``egress_denied`` event, and closes. Nothing goes to Google. Every other
harness, and every other host, takes the path below.

The proxy cannot see inside the TLS tunnel (including the HTTP ``Host``, so a
server that routes by ``Host`` rather than SNI can still be fronted): every
allowed domain is a trusted data sink (``docs/security-overview.md`` section 4.2). Host-level firewalling
of the control plane's own egress is roadmap step 8; until then this
application-level policy is the only egress control for proxied traffic.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import socket
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from shared_data.common import Harness, normalize_hostname
from shared_data.control_plane_rpc import Hold
from shared_data.operator_api import EgressOperation, SecurityEventKind

from ..connections import ConnectionKind
from ..rpc.client import RpcRefused, RpcUnavailable
from ..security.addresses import IPAddress, forbidden_reason, looks_like_ip_literal, parse_ip
from ..security.tls import (
    RECORD_HEADER_BYTES,
    HelloRefused,
    change_cipher_spec,
    record_length,
    server_first,
    server_name,
    server_record_length,
)
from ..store import AccessUnavailable, TokenBinding, TokenStatus
from ..tokens import hash_token, looks_like_token, proxy_authorization_token
from .binding import Arrival
from .context import SUSPENDED_RETRY_AFTER_SECONDS, SandboxFacingContext
from .userinfo import SYNTHETIC_PROFILE, USERINFO_HOST, USERINFO_PATH

logger = logging.getLogger(__name__)

MAX_HEAD_BYTES = 8 * 1024
ALLOWED_PORTS = frozenset({443})
RELAY_CHUNK = 64 * 1024
USERINFO_HEAD_LIMIT = 8 * 1024
QUIET_REFUSALS: dict[Harness, dict[str, str]] = {
    # Hosts a harness calls periodically whatever it is doing, refused like any host outside extra_domains (listed
    # there, they are allowed like any other) but recorded in the security audit log only (the outcome named here),
    # never as a security event or in the run: one event per call would bury the real ones. Antigravity CLI 1.5.23:
    # - play.googleapis.com/log: telemetry, every few seconds, with no switch (docs/harness-notes.md, 3.5).
    # - aicode.googleapis.com and businessaicode.googleapis.com: Google's AI Code API (the hosts in agy's binary),
    #   which agy's Code Assist client uses for its config (fetchConfig: experiment flags), shadow comparisons of
    #   licences, quota and user settings, a second model route (PredictionService.GenerateContent) and remote-agent
    #   features. Not telemetry, but refusing it keeps agy on Code Assist, the route the model proxy mediates; agy
    #   falls back and retries about every 59 s (seen in the first real-account run).
    Harness.ANTIGRAVITY: {
        "play.googleapis.com": "telemetry_refused",
        "aicode.googleapis.com": "ai_code_refused",
        "businessaicode.googleapis.com": "ai_code_refused",
    },
}

Resolver = Callable[[str, int], Awaitable[list[str]]]
Connector = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


async def direct_connector(ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(ip, port)


class TunnelRefused(Exception):
    """Refused after the 200 (the tunnel is open): the connection is closed, no HTTP answer is possible."""


class ProxyRefusal(Exception):
    def __init__(self, status: int, reason: str, *, authenticate: bool = False, retry_after: int | None = None) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.authenticate = authenticate
        self.retry_after = retry_after


def _suspended() -> ProxyRefusal:
    """A frozen sandbox's token: retryable, never a 407 (``context.SUSPENDED_RETRY_AFTER_SECONDS``)."""
    return ProxyRefusal(503, "the sandbox is frozen", retry_after=SUSPENDED_RETRY_AFTER_SECONDS)


_REASONS = {
    200: "Connection Established",
    400: "Bad Request",
    403: "Forbidden",
    407: "Proxy Authentication Required",
    429: "Too Many Requests",
    502: "Bad Gateway",
    503: "Service Unavailable",
}


@dataclass(frozen=True)
class ConnectRequest:
    host: str
    port: int
    headers: dict[str, str]


def parse_connect_head(head: bytes) -> ConnectRequest:
    try:
        text = head.decode("latin-1")
    except UnicodeDecodeError:  # pragma: no cover - latin-1 decodes everything
        raise ProxyRefusal(400, "undecodable request") from None
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[0] != "CONNECT" or not parts[2].startswith("HTTP/1."):
        raise ProxyRefusal(400, "not a CONNECT request")
    target = parts[1]
    if target.startswith("["):
        raise ProxyRefusal(403, "IP literal destination")
    host, sep, port_text = target.rpartition(":")
    if not sep or not host or not port_text.isdigit() or len(port_text) > 5:
        raise ProxyRefusal(400, "CONNECT target must be host:port")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep:
            raise ProxyRefusal(400, "malformed header")
        headers[name.strip().lower()] = value.strip()
    return ConnectRequest(host=host, port=int(port_text), headers=headers)


class ForwardProxy:
    def __init__(
        self,
        ctx: SandboxFacingContext,
        *,
        resolver: Resolver = system_resolver,
        connector: Connector = direct_connector,
        own_addresses: tuple[IPAddress, ...] = (),
    ) -> None:
        self._ctx = ctx
        self._resolve = resolver
        self._connect = connector
        self._own = own_addresses

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._handle(reader, writer)
        except ProxyRefusal as refusal:
            await self._respond(writer, refusal.status, authenticate=refusal.authenticate,
                                retry_after=refusal.retry_after)  # fmt: skip
        except TunnelRefused:
            pass
        except AccessUnavailable as exc:
            logger.error("forward proxy: %s", exc)
            await self._respond(writer, 503)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        except Exception:
            logger.exception("forward proxy failure")
            await self._respond(writer, 502)
        finally:
            writer.transport.abort() if writer.transport.is_closing() else writer.close()

    @staticmethod
    async def _respond(writer: asyncio.StreamWriter, status: int, *, authenticate: bool = False,
                       retry_after: int | None = None) -> None:  # fmt: skip
        if writer.transport.is_closing():
            return
        lines = [f"HTTP/1.1 {status} {_REASONS.get(status, 'Error')}"]
        if status != 200:
            lines += ["Content-Length: 0", "Connection: close"]
        if authenticate:
            lines.append('Proxy-Authenticate: Basic realm="histarium"')
        if retry_after is not None:
            lines.append(f"Retry-After: {retry_after}")
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        with contextlib.suppress(ConnectionError):
            await writer.drain()

    async def _read_head(self, reader: asyncio.StreamReader) -> bytes:
        try:
            async with asyncio.timeout(self._ctx.config.sandbox_facing.request_head_timeout_seconds):
                return await reader.readuntil(b"\r\n\r\n")
        except (asyncio.LimitOverrunError, ValueError):
            raise ProxyRefusal(400, "request head too large") from None
        except TimeoutError:
            raise ProxyRefusal(400, "request head timeout") from None

    async def _deny(
        self, binding: TokenBinding, arrival: Arrival, request: ConnectRequest, reason: str
    ) -> ProxyRefusal:
        await self._report_denial(binding, arrival, f"{request.host[:253]}:{request.port}", reason)
        return ProxyRefusal(403, reason)

    async def _report_denial(self, binding: TokenBinding, arrival: Arrival, destination: str, reason: str) -> None:
        record = await self._ctx.sandbox(binding.sandbox)
        redact = self._ctx.policies.for_sandbox(record).redactor
        await self._ctx.events.emit(
            sandbox=binding.sandbox,
            session_id=binding.session_id,
            kind=SecurityEventKind.EGRESS_DENIED,
            summary=f"Forward proxy refused {destination}: {reason}",
            redact=redact,
        )
        await self._ctx.activity.record_security_audit(
            event="forward proxy", outcome="egress_denied", client=arrival.peer, sandbox=binding.sandbox,
            session_id=binding.session_id, metadata={"destination": destination, "reason": reason}, redact=redact,
        )  # fmt: skip

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ctx = self._ctx
        arrival = await ctx.binding.arrival(writer.get_extra_info("sockname"), writer.get_extra_info("peername"))
        if ctx.auth_failures_exceeded(arrival):
            raise ProxyRefusal(429, "too many failed authentication attempts")
        request = parse_connect_head(await self._read_head(reader))

        # Authentication and network binding.
        token = proxy_authorization_token(request.headers.get("proxy-authorization"))
        check = None
        if token and looks_like_token(token):
            token_hash = hash_token(token)
            check = await ctx.check_token(token_hash)
        if check is not None and check.status is TokenStatus.SUSPENDED and check.binding is not None:
            if await ctx.binding.confirm(arrival, check.binding.sandbox):
                if not await ctx.connect_limiter.allow(check.binding.session_id):  # retries are limited too
                    raise ProxyRefusal(429, "too many CONNECT requests for this session")
                await ctx.access_suspended(check=check, arrival=arrival, channel="forward proxy")
                raise _suspended()
            await ctx.note_auth_failure(arrival)
            await ctx.credential_rejected(
                check=check, arrival=arrival, channel="forward proxy", detail="token presented from another network"
            )
            raise ProxyRefusal(407, "proxy authentication required", authenticate=True)
        if check is None or not check.valid or check.binding is None:
            await ctx.note_auth_failure(arrival)
            await ctx.credential_rejected(check=check, arrival=arrival, channel="forward proxy")
            raise ProxyRefusal(407, "proxy authentication required", authenticate=True)
        binding = check.binding
        if not await ctx.binding.confirm(arrival, binding.sandbox):
            await ctx.note_auth_failure(arrival)
            await ctx.credential_rejected(
                check=check, arrival=arrival, channel="forward proxy", detail="token presented from another network"
            )
            raise ProxyRefusal(407, "proxy authentication required", authenticate=True)
        if not await ctx.connect_limiter.allow(binding.session_id):  # refused CONNECTs count too
            raise ProxyRefusal(429, "too many CONNECT requests for this session")

        # Destination policy.
        if looks_like_ip_literal(request.host):
            raise await self._deny(binding, arrival, request, "IP literal destinations are not allowed")
        if request.port not in ALLOWED_PORTS:
            raise await self._deny(binding, arrival, request, f"port {request.port} is not allowed (443 only)")
        try:
            host = normalize_hostname(request.host)
        except ValueError as exc:
            raise await self._deny(binding, arrival, request, str(exc)) from None
        live_count = ctx.registry.count(sandbox=binding.sandbox, kind=ConnectionKind.TUNNEL) + ctx.registry.count(
            sandbox=binding.sandbox, kind=ConnectionKind.HELD_REQUEST
        )
        if live_count >= ctx.config.sandbox_facing.max_tunnels_per_sandbox:  # the token check's tunnels count too
            raise ProxyRefusal(503, "too many open tunnels for this sandbox")
        if binding.harness is Harness.ANTIGRAVITY and host == USERINFO_HOST:  # port 443, checked above
            await self._userinfo(reader, writer, binding, check.token_hash, arrival)
            return
        record = await ctx.sandbox(binding.sandbox)
        allowed = record is not None and record.definition is not None and host in record.definition.extra_domains
        quiet = QUIET_REFUSALS.get(binding.harness, {}).get(host)
        if not allowed and quiet is not None:
            await ctx.activity.record_security_audit(
                event="forward proxy", outcome=quiet, client=arrival.peer, sandbox=binding.sandbox,
                session_id=binding.session_id, metadata={"destination": f"{host}:{request.port}"},
            )  # fmt: skip
            raise ProxyRefusal(403, "a known periodic call of the harness is refused")
        if not allowed:
            outcome, reason = await self._hold(reader, binding, check.token_hash, host, request.port)
            if outcome == "disabled":
                raise await self._deny(binding, arrival, request, "destination is not in the sandbox's extra_domains")
            if outcome == "refused":  # cut off meanwhile, too many pending approvals, or the operator unreachable
                raise await self._deny(binding, arrival, request, f"cannot hold for approval: {reason}")
            if outcome != "approved":
                raise await self._deny(binding, arrival, request, f"operator approval {outcome}")

        # Resolve once, check every address, connect to a checked address.
        try:
            async with asyncio.timeout(ctx.config.sandbox_facing.connect_timeout_seconds):
                answers = await self._resolve(host, request.port)
        except (OSError, TimeoutError):
            raise ProxyRefusal(502, "resolution failed") from None
        addresses = [ip for ip in (parse_ip(a) for a in answers) if ip is not None]
        if not addresses or len(addresses) != len(answers):
            raise ProxyRefusal(502, "resolution returned no usable address")
        for address in addresses:
            reason = forbidden_reason(address, own_addresses=self._own)
            if reason is not None:
                raise await self._deny(binding, arrival, request, f"{host} resolves to a forbidden address ({reason})")
        upstream = await self._open(addresses, request.port)
        await self._relay(reader, writer, upstream, binding, check.token_hash, host, request.port, arrival)

    async def _userinfo(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, binding: TokenBinding,
                        token_hash: str, arrival: Arrival) -> None:  # fmt: skip
        """Answer Antigravity's token check inside TLS from the userinfo CA (``userinfo.py``); never forward."""
        ctx = self._ctx
        destination = f"{USERINFO_HOST}:443"

        def close() -> None:
            writer.transport.abort()

        registration = ctx.registry.register(
            ConnectionKind.TUNNEL, binding.sandbox, close, token_hash=token_hash, session_id=binding.session_id
        )
        outcome = "userinfo_failed"
        try:
            recheck = await ctx.check_token(token_hash)
            if recheck.status is TokenStatus.SUSPENDED:
                raise _suspended()
            if not recheck.valid:
                raise ProxyRefusal(407, "proxy authentication required", authenticate=True)
            await self._respond(writer, 200)
            tls = _TlsServer(ctx.userinfo.server_context(), reader, writer)
            try:
                async with asyncio.timeout(ctx.config.sandbox_facing.request_head_timeout_seconds):
                    await tls.handshake()
                    method, target = _request_line(await tls.read_head(USERINFO_HEAD_LIMIT))
            except (ssl.SSLError, TimeoutError, asyncio.IncompleteReadError, ValueError) as exc:
                reason = f"Antigravity's token check failed before its request ({type(exc).__name__})"
                await self._report_denial(binding, arrival, destination, reason)
                raise TunnelRefused from None
            if (method, target) == ("GET", USERINFO_PATH):
                status, body, outcome = 200, SYNTHETIC_PROFILE, "userinfo_answered"
            else:
                shown = f"{method[:16]} {target[:200]}"
                await self._report_denial(binding, arrival, destination,
                                          f"only GET {USERINFO_PATH} is answered there (Antigravity's token check), "
                                          f"not {shown}")  # fmt: skip
                body = {"error": {"code": 403, "message": "not allowed by Histarium policy",
                                  "status": "PERMISSION_DENIED"}}
                status, outcome = 403, "userinfo_refused"
            payload = json.dumps(body).encode()
            head = (f"HTTP/1.1 {status} {_REASONS[status]}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n").encode()  # fmt: skip
            with contextlib.suppress(ConnectionError, ssl.SSLError):
                await tls.send(head + payload)
        finally:
            ctx.registry.unregister(registration)
            await ctx.activity.record_security_audit(
                event="forward proxy", outcome=outcome, client=arrival.peer, sandbox=binding.sandbox,
                session_id=binding.session_id, metadata={"destination": destination},
            )  # fmt: skip

    async def _client_hello(
        self, reader: asyncio.StreamReader, binding: TokenBinding, arrival: Arrival, host: str, destination: str,
        *, retry: bool = False,
    ) -> bytes:
        """The client's ClientHello record, if it names exactly *host*; else ``TunnelRefused``. After a
        HelloRetryRequest (*retry*) one ChangeCipherSpec record may come first; it is returned with the hello."""
        prefix = header = b""
        try:
            async with asyncio.timeout(self._ctx.config.sandbox_facing.request_head_timeout_seconds):
                header = await reader.readexactly(RECORD_HEADER_BYTES)
                if retry and header[0] == 0x14 and int.from_bytes(header[3:5], "big") == 1:
                    ccs = await reader.readexactly(1)
                    if not change_cipher_spec(header, ccs):
                        raise HelloRefused("the record before the second ClientHello is not a ChangeCipherSpec")
                    prefix = header + ccs
                    header = await reader.readexactly(RECORD_HEADER_BYTES)
                body = await reader.readexactly(record_length(header))
            name = server_name(body)
        except asyncio.IncompleteReadError as exc:
            if not exc.partial and not header:  # closed before sending anything: nothing to check, nothing sent on
                raise TunnelRefused from None
            reason = "the tunnel closed in the middle of the TLS ClientHello"
        except TimeoutError:
            reason = "no TLS ClientHello arrived in time"
        except HelloRefused as exc:
            reason = str(exc)
        else:
            if name == host:
                return prefix + header + body
            reason = f"the TLS ClientHello names {name[:253]!r}, not the approved host"
        if retry:
            reason = f"after a HelloRetryRequest: {reason}"
        await self._report_denial(binding, arrival, destination, reason)
        raise TunnelRefused

    async def _server_first(
        self, up_reader: asyncio.StreamReader, writer: asyncio.StreamWriter, binding: TokenBinding, arrival: Arrival,
        destination: str,
    ) -> bool:
        """Relay the server's first record to the client once it is read and checked; True if it is a
        HelloRetryRequest (the client's second hello must then be checked too). A server that closes without a
        word just ends the tunnel."""
        try:
            async with asyncio.timeout(self._ctx.config.sandbox_facing.connect_timeout_seconds):
                header = await up_reader.readexactly(RECORD_HEADER_BYTES)
                body = await up_reader.readexactly(server_record_length(header))
            retry = server_first(header, body)
        except asyncio.IncompleteReadError as exc:
            if not exc.partial:
                raise TunnelRefused from None
            reason = "the server closed in the middle of its first TLS record"
        except TimeoutError:
            reason = "the server sent no TLS answer in time"
        except HelloRefused as exc:
            reason = str(exc)
        else:
            writer.write(header + body)
            await writer.drain()
            return retry
        await self._report_denial(binding, arrival, destination, reason)
        raise TunnelRefused

    async def _hold(
        self, reader: asyncio.StreamReader, binding: TokenBinding, token_hash: str, host: str, port: int
    ) -> tuple[str, str | None]:
        """Ask the operator to hold this CONNECT: ``(outcome, reason)``; closing it (gone, cut off) cancels it."""
        ctx = self._ctx
        gone = asyncio.Event()
        registration = ctx.registry.register(
            ConnectionKind.HELD_REQUEST, binding.sandbox, gone.set, token_hash=token_hash, session_id=binding.session_id
        )

        async def watch_requester() -> None:
            # A CONNECT client sends nothing until it gets an answer; EOF or data means it gave up or misbehaves.
            with contextlib.suppress(ConnectionError):
                await reader.read(1)
            gone.set()

        watcher = asyncio.create_task(watch_requester())
        request = Hold(sandbox=binding.sandbox, session_id=binding.session_id,
                       operation=EgressOperation(kind="egress", host=host, port=port))  # fmt: skip
        try:
            done = await ctx.rpc.hold(request, gone)
        except (RpcUnavailable, RpcRefused) as exc:
            return "refused", str(exc)[:200]
        finally:
            ctx.registry.unregister(registration)
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher
        return done.outcome, done.reason

    async def _open(
        self, addresses: list[IPAddress], port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        for address in addresses:
            try:
                async with asyncio.timeout(self._ctx.config.sandbox_facing.connect_timeout_seconds):
                    return await self._connect(str(address), port)
            except (OSError, TimeoutError):
                continue
        raise ProxyRefusal(502, "destination unreachable")

    async def _relay(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        upstream: tuple[asyncio.StreamReader, asyncio.StreamWriter],
        binding: TokenBinding,
        token_hash: str,
        host: str,
        port: int,
        arrival: Arrival,
    ) -> None:
        ctx = self._ctx
        up_reader, up_writer = upstream
        destination = f"{host}:{port}"

        def close() -> None:
            writer.transport.abort()
            up_writer.transport.abort()

        registration = ctx.registry.register(
            ConnectionKind.TUNNEL, binding.sandbox, close, token_hash=token_hash, session_id=binding.session_id
        )
        sent = received = 0
        try:
            recheck = await ctx.check_token(token_hash)
            if recheck.status is TokenStatus.SUSPENDED:
                raise _suspended()
            if not recheck.valid:
                raise ProxyRefusal(407, "proxy authentication required", authenticate=True)
            await self._respond(writer, 200)
            hello = await self._client_hello(reader, binding, arrival, host, destination)
            up_writer.write(hello)
            await up_writer.drain()
            if await self._server_first(up_reader, writer, binding, arrival, destination):
                second = await self._client_hello(reader, binding, arrival, host, destination, retry=True)
                up_writer.write(second)
                await up_writer.drain()
            idle = ctx.config.sandbox_facing.tunnel_idle_timeout_seconds

            async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> int:
                total = 0
                while True:
                    data = await asyncio.wait_for(src.read(RELAY_CHUNK), idle)
                    if not data:
                        break
                    total += len(data)
                    dst.write(data)
                    await dst.drain()
                with contextlib.suppress(OSError):
                    if dst.can_write_eof():
                        dst.write_eof()
                return total

            outbound = asyncio.create_task(pipe(reader, up_writer))
            inbound = asyncio.create_task(pipe(up_reader, writer))
            done, pending = await asyncio.wait({outbound, inbound}, return_when=asyncio.FIRST_EXCEPTION)
            if not pending or any(t.exception() is not None for t in done if not t.cancelled()):
                for task in pending:
                    task.cancel()
            else:
                # One side finished cleanly (half close): let the other drain until it ends or idles out.
                await asyncio.wait(pending)
            for task in (outbound, inbound):
                if task.done() and not task.cancelled() and task.exception() is None:
                    if task is outbound:
                        sent = task.result()
                    else:
                        received = task.result()
        finally:
            ctx.registry.unregister(registration)
            up_writer.transport.abort()
            await ctx.activity.record_security_audit(
                event="forward proxy", outcome="tunnel_closed", client=arrival.peer, sandbox=binding.sandbox,
                session_id=binding.session_id,
                metadata={"destination": destination, "sent": sent, "received": received},
            )  # fmt: skip


def _request_line(head: bytes) -> tuple[str, str]:
    """The method and target of one HTTP/1.1 request head; ``ValueError`` when it is not one."""
    line = head.split(b"\r\n", 1)[0].decode("latin-1")
    parts = line.split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
        raise ValueError("not an HTTP/1.1 request")
    return parts[0], parts[1]


class _TlsServer:
    """The server side of TLS over an accepted stream (``ssl.MemoryBIO``): one request in, one answer out."""

    def __init__(self, context: ssl.SSLContext, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self._incoming = ssl.MemoryBIO()
        self._outgoing = ssl.MemoryBIO()
        self._tls = context.wrap_bio(self._incoming, self._outgoing, server_side=True)

    async def _flush(self) -> None:
        data = self._outgoing.read()
        if data:
            self._writer.write(data)
            await self._writer.drain()

    async def _fill(self) -> None:
        data = await self._reader.read(RELAY_CHUNK)
        if not data:
            raise asyncio.IncompleteReadError(b"", None)
        self._incoming.write(data)

    async def handshake(self) -> None:
        while True:
            try:
                self._tls.do_handshake()
            except ssl.SSLWantReadError:
                await self._flush()
                await self._fill()
                continue
            await self._flush()
            return

    async def read_head(self, limit: int) -> bytes:
        head = b""
        while b"\r\n\r\n" not in head:
            try:
                chunk = self._tls.read(RELAY_CHUNK)
            except ssl.SSLWantReadError:
                await self._flush()
                await self._fill()
                continue
            if not chunk:
                raise asyncio.IncompleteReadError(head, None)
            head += chunk
            if len(head) > limit:
                raise ValueError("request head too large")
        return head

    async def send(self, data: bytes) -> None:
        self._tls.write(data)
        await self._flush()
