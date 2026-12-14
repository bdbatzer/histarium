"""The notifier: turns what the operator already stores into Web Push notices for the subscribed browsers.

It polls the store the way the live stream does (``operator_app/live.py``), from the newest events at start-up:

- a hook event ``waiting_for_permission`` (any harness), or a new pending exit-point approval -> ``approval_needed``;
- a hook event ``turn_finished`` / ``turn_failed`` of a session's main agent -> ``turn_finished`` / ``turn_failed``;
- a security event ``access_cut_off`` (a freeze, whatever triggered it) -> ``security_stop``;
- a security event ``budget_reached`` (a run waits for the operator to continue it) -> ``budget_reached``.

A notice carries only its kind, the sandbox and the session (``PushNotice``); the service worker shows a fixed text
for the kind. The same kind for the same session is sent at most once per ``REPEAT_SECONDS``, and at most
``MAX_PER_MINUTE`` notices go out a minute in all; beyond that they are dropped (the UI still shows everything).

Notifications are a convenience: a notice that cannot be sent is logged and dropped, never retried, and nothing
waits on one. They never approve or continue anything.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from collections.abc import Awaitable, Callable

import aiohttp
from shared_data.operator_api import NotificationKind, PushNotice, SecurityEventKind
from shared_data.sessions import HookEventKind

from ..clock import utc_now
from ..store import AsyncStore, PushSubscriptionRecord
from .webpush import Delivery, Target, Urgency, VapidKey, send

logger = logging.getLogger(__name__)

POLL_INTERVAL = 1.0
REPEAT_SECONDS = 30.0
MAX_PER_MINUTE = 30
MAX_SUBSCRIPTIONS_PER_DEVICE = 8
TTL_SECONDS = {  # how long a push service keeps a notice for a browser that is offline
    NotificationKind.APPROVAL_NEEDED: 3600,
    NotificationKind.TURN_FINISHED: 3600,
    NotificationKind.TURN_FAILED: 3600,
    NotificationKind.SECURITY_STOP: 24 * 3600,
    NotificationKind.BUDGET_REACHED: 24 * 3600,
    NotificationKind.TEST: 300,
}
URGENT = frozenset({NotificationKind.APPROVAL_NEEDED, NotificationKind.SECURITY_STOP, NotificationKind.BUDGET_REACHED,
                    NotificationKind.TEST})
_EVENT_KINDS = {
    SecurityEventKind.ACCESS_CUT_OFF: NotificationKind.SECURITY_STOP,
    SecurityEventKind.BUDGET_REACHED: NotificationKind.BUDGET_REACHED,
}
_HOOK_KINDS = {
    HookEventKind.WAITING_FOR_PERMISSION: NotificationKind.APPROVAL_NEEDED,
    HookEventKind.TURN_FINISHED: NotificationKind.TURN_FINISHED,
    HookEventKind.TURN_FAILED: NotificationKind.TURN_FAILED,
}


Sender = Callable[..., Awaitable[Delivery]]  # webpush.send


class Notifier:
    def __init__(self, store: AsyncStore, key: VapidKey, http: Callable[[], aiohttp.ClientSession], *,
                 clock: Callable[[], float] = time.monotonic, sender: Sender = send) -> None:  # fmt: skip
        self._store = store
        self._send = sender
        self._key = key
        self._http = http
        self._clock = clock
        self._last: dict[tuple[NotificationKind, str | None, str | None], float] = {}
        self._sent: deque[float] = deque()
        self._cursor: tuple[int, int] | None = None
        self._approvals: set[str] = set()
        self._task: asyncio.Task[None] | None = None

    @property
    def public_key(self) -> str:
        return self._key.public_b64

    def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name="notifier")

    async def aclose(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def _run(self) -> None:
        while True:
            try:
                await self.poll()
            except Exception:
                logger.exception("the notifier could not read the store")
            await asyncio.sleep(POLL_INTERVAL)

    async def poll(self) -> None:
        """Send a notice for everything new since the last poll (the first poll only takes the starting point)."""
        store = self._store
        pending = await store.run(lambda s: s.list_approvals())
        if self._cursor is None:
            self._cursor = await store.run(lambda s: s.latest_seqs())
            self._approvals = {r.request_id for r in pending}
            return
        sec, hook = self._cursor
        notices: list[PushNotice] = []
        for seq, event in await store.run(lambda s: s.security_events_after(sec, limit=500)):
            sec = seq
            kind = _EVENT_KINDS.get(event.kind)
            if kind is not None:
                notices.append(PushNotice(kind=kind, sandbox=event.sandbox, at=utc_now()))
        for seq, recorded in await store.run(lambda s: s.hook_events_after(hook, limit=500)):
            hook = seq
            report = recorded.report
            kind = _HOOK_KINDS.get(report.kind)
            if kind is not None and report.parent_agent_id is None:
                notices.append(PushNotice(kind=kind, sandbox=recorded.sandbox, session_id=report.session_id,
                                          at=utc_now()))  # fmt: skip
        self._cursor = (sec, hook)
        for request in pending:
            if request.request_id not in self._approvals:
                notices.append(PushNotice(kind=NotificationKind.APPROVAL_NEEDED, sandbox=request.sandbox,
                                          session_id=request.session_id, at=utc_now()))  # fmt: skip
        self._approvals = {r.request_id for r in pending}
        for notice in notices:
            if self._admit(notice):
                await self.deliver(notice)

    def _admit(self, notice: PushNotice) -> bool:
        now = self._clock()
        key = (notice.kind, notice.sandbox, notice.session_id)
        last = self._last.get(key)
        if last is not None and now - last < REPEAT_SECONDS:
            return False
        while self._sent and now - self._sent[0] >= 60.0:
            self._sent.popleft()
        if len(self._sent) >= MAX_PER_MINUTE:
            logger.warning("more than %d notifications a minute; dropped one (%s)", MAX_PER_MINUTE, notice.kind.value)
            return False
        self._sent.append(now)
        self._last[key] = now
        if len(self._last) > 4096:
            self._last = {k: t for k, t in self._last.items() if now - t < REPEAT_SECONDS}
        return True

    async def deliver(self, notice: PushNotice, *, credential_id: str | None = None) -> int:
        """Send *notice* to every subscribed browser (or *credential_id*'s); return how many took it."""
        subscriptions = await self._store.run(lambda s: s.push_subscriptions())
        targets = [x for x in subscriptions if credential_id is None or x.credential_id == credential_id]
        results = await asyncio.gather(*(self._send_one(x, notice) for x in targets))
        return sum(1 for result in results if result is Delivery.SENT)

    async def _send_one(self, subscription: PushSubscriptionRecord, notice: PushNotice) -> Delivery:
        target = Target(endpoint=subscription.endpoint, p256dh=subscription.p256dh, auth=subscription.auth)
        urgency = Urgency.HIGH if notice.kind in URGENT else Urgency.NORMAL
        result = await self._send(self._http(), self._key, target, notice.model_dump_json().encode(),
                            ttl_seconds=TTL_SECONDS[notice.kind], urgency=urgency)  # fmt: skip
        if result is Delivery.GONE:
            endpoint = subscription.endpoint
            await self._store.run(lambda s: s.remove_push_subscription(endpoint))
            logger.info("a browser's push subscription ended; removed it")
        return result
