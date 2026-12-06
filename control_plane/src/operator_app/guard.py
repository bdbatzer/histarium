"""Request guard for the operator port: Host check, CSRF and Origin checks, security headers (pure ASGI).

- **Host**: with ``check_host`` (default) every request except ``/health`` must
  carry ``Host`` equal to the configured origin's host[:port], which defeats DNS
  rebinding from a web page in the operator's browser.
- **CSRF** on every state-changing request (anything but GET, HEAD, OPTIONS):
  ``Origin`` must equal the configured origin exactly (a missing Origin is
  refused), the custom header ``X-Histarium-CSRF: 1`` must be present (a
  cross-origin page cannot send it without a CORS preflight, which this app
  never grants), and ``Sec-Fetch-Site``, when sent, must be ``same-origin``.
  The session cookie is also ``SameSite=Strict``.
- **WebSocket**: ``Origin`` must equal the configured origin (browsers always
  send it on a WebSocket handshake); refused before the handshake completes.
- **Headers** on every response: a strict CSP (``default-src 'self'``, no
  inline script, ``connect-src 'self'``, ``frame-ancestors 'none'``), nosniff,
  no referrer, ``X-Frame-Options: DENY``, COOP/CORP same-origin, a
  permissions policy that denies camera, microphone, geolocation, USB and payment
  and allows clipboard-read for the page itself only (the phone's Paste reads the
  clipboard on the operator's tap; the sandbox still can never write it, since the
  UI swallows OSC 52), ``Cache-Control: no-store`` unless the route set one, and
  HSTS when the origin is https.

- **Network** (``listener.ListenerPolicy``, before anything else): a request
  or WebSocket arriving on another local address than the bound listener is
  refused (403 ``wrong_listener``).
- **Fetch metadata** on ``/api/*`` reads too: ``Sec-Fetch-Site``, when sent,
  must be ``same-origin`` or ``none``, so a same-site page (another
  ``*.ts.net`` host) cannot make the API do work with the operator's cookie.

No header is ever taken as identity: ``X-Forwarded-*`` and ``Tailscale-User-*``
are ignored (uvicorn runs with ``proxy_headers=False``).
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from starlette.datastructures import Headers

from ..config import OperatorSettings
from .listener import ListenerPolicy

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

CSRF_HEADER = "x-histarium-csrf"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
EXEMPT_HOST_PATHS = frozenset({"/health"})

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"content-security-policy", CONTENT_SECURITY_POLICY.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), usb=(), payment=(), clipboard-read=(self)"),
)


class OperatorGuard:
    def __init__(self, app: ASGIApp, settings: OperatorSettings, *, policy: ListenerPolicy | None = None) -> None:
        self.app = app
        self.settings = settings
        self.policy = policy
        self.extra: list[tuple[bytes, bytes]] = list(SECURITY_HEADERS)
        if settings.origin.startswith("https://"):
            self.extra.append((b"strict-transport-security", b"max-age=31536000"))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        kind = scope["type"]
        if kind not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        problem = None
        if self.policy is not None:
            problem = await self.policy.problem(scope.get("server"), scope.get("client"))
        problem = problem or self._problem(kind, scope, headers)
        if problem is not None:
            if kind == "websocket":
                await receive()  # websocket.connect
                await send({"type": "websocket.close", "code": 1008, "reason": problem})
            else:
                await self._reject(send, problem)
            return
        if kind == "websocket":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                present = {name.lower() for name, _ in message.get("headers", [])}
                added = [(n, v) for n, v in self.extra if n not in present]
                if b"cache-control" not in present:
                    added.append((b"cache-control", b"no-store"))
                message["headers"] = list(message.get("headers", [])) + added
            await send(message)

        await self.app(scope, receive, send_with_headers)

    def _problem(self, kind: str, scope: Scope, headers: Headers) -> str | None:
        if self.settings.check_host and scope.get("path") not in EXEMPT_HOST_PATHS:
            if headers.get("host") != self.settings.origin_host:
                return "bad_host"
        if kind == "websocket":
            return None if headers.get("origin") == self.settings.origin else "bad_origin"
        site = headers.get("sec-fetch-site")
        if str(scope.get("path", "")).startswith("/api/") and site is not None and site not in ("same-origin", "none"):
            return "cross_site"
        if scope.get("method", "GET") in SAFE_METHODS:
            return None
        if headers.get("origin") != self.settings.origin:
            return "bad_origin"
        if headers.get(CSRF_HEADER) != "1":
            return "csrf_header_missing"
        if site is not None and site != "same-origin":
            return "cross_site"
        return None

    async def _reject(self, send: Send, problem: str) -> None:
        body = json.dumps({"error": problem}).encode()
        status = 421 if problem == "bad_host" else 403
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                        (b"cache-control", b"no-store"), *self.extra],
        })  # fmt: skip
        await send({"type": "http.response.body", "body": body})
