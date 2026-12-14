"""``GET /api/live``: one authenticated SSE stream multiplexing everything the UI shows live.

Frames (``shared_data.operator_api.LiveUpdate``):

- ``security_event``: every new security event (the proxy's arrive over the RPC);
- ``hook_event``: every sandbox-reported hook event with the session status the
  control plane derived from it;
- ``sandbox``: a ``SandboxSummary`` whenever a started sandbox's launcher state,
  access state, sessions or run usage change (and for each one on connect);
- ``approvals``: the complete pending list on connect and whenever it changes;
- ``credential_notices``: the providers whose credential was refused (``credential_notices.py``), on
  connect and whenever the list changes.
- ``system_alarms``: the active faults of the control plane itself (``SessionSupervisor.system_alarms``: an
  access snapshot not published, failed recording writes), on connect and whenever the list changes. Never
  security events.

Every frame carries ``id: <security seq>-<hook seq>``. A reconnecting browser
sends it back as ``Last-Event-ID`` (EventSource does this by itself) and the
stream replays every security and hook event after that cursor from the store
before going live; a first connection starts at the newest events (the UI
pages history through ``GET /api/events``) unless ``?after=S-H`` is given.

The stream polls the store (so events from the sandbox-facing process appear
too), re-checks the operator session every 15 s and ends when it is gone, and
sends a comment every 15 s as a keep-alive. Logging out or removing the
signed-in device ends the stream at once (``auth.StreamRegistry``). At most
``MAX_LIVE_STREAMS`` run at once.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import AsyncIterator

from fastapi import APIRouter, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel
from shared_data.operator_api import (
    LiveApprovals,
    LiveCredentialNotices,
    LiveHookEvent,
    LiveSandbox,
    LiveSecurityEvent,
    LiveSystemAlarms,
)

from ..credential_notices import list_notices
from ..supervisor import SupervisorError
from .api_support import ApiError, Operator, Services
from .auth import SESSION_COOKIE
from .services import MAX_LIVE_STREAMS, OperatorServices

router = APIRouter(prefix="/api")
CURSOR = re.compile(r"^(\d{1,15})-(\d{1,15})$")
POLL_INTERVAL = 0.5
BATCH = 200
REAUTH_INTERVAL = 15.0
KEEPALIVE_INTERVAL = 15.0


def parse_cursor(value: str | None) -> tuple[int, int] | None:
    if value is None:
        return None
    match = CURSOR.fullmatch(value.strip())
    if match is None:
        raise ApiError(400, "invalid_cursor", "expected <security seq>-<hook seq>")
    return int(match.group(1)), int(match.group(2))


def frame(kind: str, model: BaseModel, cursor: tuple[int, int]) -> str:
    return f"id: {cursor[0]}-{cursor[1]}\nevent: {kind}\ndata: {model.model_dump_json()}\n\n"


async def live_updates(
    services: OperatorServices,
    token: str | None,
    cursor: tuple[int, int],
    *,
    poll_interval: float = POLL_INTERVAL,
    ended: asyncio.Event | None = None,
) -> AsyncIterator[str]:
    ended = ended or asyncio.Event()
    store = services.supervisor.store
    sec, hook = cursor
    approvals_key: tuple[tuple[str, str], ...] | None = None
    notices_key: object = None
    alarms_key: object = None
    sandbox_keys: dict[str, tuple[object, ...]] = {}
    last_auth = last_beat = time.monotonic()
    yield "retry: 3000\n\n"
    while not ended.is_set():
        sent = False
        for seq, event in await store.run(lambda s: s.security_events_after(sec, limit=BATCH)):
            sec = seq
            sent = True
            yield frame("security_event", LiveSecurityEvent(type="security_event", seq=seq, event=event), (sec, hook))
        for seq, recorded in await store.run(lambda s: s.hook_events_after(hook, limit=BATCH)):
            hook = seq
            sent = True
            session_id = recorded.report.session_id
            session = await store.run(lambda s: s.get_session(session_id))
            view = session.view() if session else None
            update = LiveHookEvent(type="hook_event", seq=seq, event=recorded, session=view)
            yield frame("hook_event", update, (sec, hook))
        pending = await store.run(lambda s: s.list_approvals())
        key = tuple((r.request_id, r.state.value) for r in pending)
        if key != approvals_key:
            approvals_key = key
            sent = True
            yield frame("approvals", LiveApprovals(type="approvals", pending=tuple(pending[:1000])), (sec, hook))
        notices = await store.run(list_notices)
        if notices != notices_key:
            notices_key = notices
            sent = True
            yield frame("credential_notices", LiveCredentialNotices(type="credential_notices", notices=notices),
                        (sec, hook))  # fmt: skip
        alarms = services.supervisor.system_alarms()
        if alarms != alarms_key:
            alarms_key = alarms
            sent = True
            yield frame("system_alarms", LiveSystemAlarms(type="system_alarms", alarms=alarms), (sec, hook))
        for record in await store.run(lambda s: s.list_sandboxes()):
            name = record.name
            sessions = await store.run(lambda s: s.list_sessions(name))
            state_key = (record.state, record.access, record.suspension, record.started_at, record.outcome_request,
                         record.usage,
                         tuple((x.session_id, x.process_state, x.harness_status, x.ended_at, x.last_prompt)
                               for x in sessions))  # fmt: skip
            if sandbox_keys.get(name) == state_key:
                continue
            sandbox_keys[name] = state_key
            try:
                summary = await services.supervisor.get_sandbox(name)
            except SupervisorError:
                continue
            sent = True
            yield frame("sandbox", LiveSandbox(type="sandbox", sandbox=summary), (sec, hook))
        now = time.monotonic()
        if now - last_auth >= REAUTH_INTERVAL:
            last_auth = now
            if await services.auth.authenticate(token, touch=False) is None:
                return
        if sent:
            last_beat = now
            continue
        if now - last_beat >= KEEPALIVE_INTERVAL:
            last_beat = now
            yield ": keep-alive\n\n"
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(ended.wait(), poll_interval)


@router.get("/live")
async def live(request: Request, services: Services, op: Operator, after: str | None = None) -> Response:
    cursor = parse_cursor(request.headers.get("last-event-id")) or parse_cursor(after)
    if cursor is None:
        cursor = await services.supervisor.store.run(lambda s: s.latest_seqs())
    if len(services.live_streams) >= MAX_LIVE_STREAMS:
        raise ApiError(429, "too_many_streams")
    marker = object()
    token = request.cookies.get(SESSION_COOKIE)
    ended = asyncio.Event()

    async def stream() -> AsyncIterator[str]:
        services.live_streams.add(marker)
        handle = services.auth.streams.register(op, ended.set)  # logout or device removal ends it at once
        try:
            async for chunk in live_updates(services, token, cursor, ended=ended):
                yield chunk
        finally:
            services.auth.streams.unregister(handle)
            services.live_streams.discard(marker)

    return StreamingResponse(
        stream(), media_type="text/event-stream", headers={"cache-control": "no-store", "x-accel-buffering": "no"}
    )
