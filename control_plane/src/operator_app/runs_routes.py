"""Operator API for recorded runs (replay steps 1 to 3): read-only, except deleting a past run (step-up).

```
GET    /api/sandboxes/{name}/runs                              -> RunList (live first, then newest first)
GET    /api/sandboxes/{name}/runs/{run_id}                     -> RunSummary
GET    /api/sandboxes/{name}/runs/{run_id}/agents              -> AgentList
GET    /api/sandboxes/{name}/runs/{run_id}/entries             -> TimelinePage
           ?after=<seq> | before=<seq>, since=<iso time>, until=<iso time>, agent=<id>, kind=<k> (repeatable),
           limit=1..1000 (default 200)
GET    /api/sandboxes/{name}/runs/{run_id}/blobs/{sha256}      -> RunBlob (tool results, file contents)
GET    /api/sandboxes/{name}/runs/{run_id}/diff?old=&new=      -> VersionDiff (either hash may be empty)
GET    /api/sandboxes/{name}/runs/{run_id}/files?at=<iso time>  -> RunFileList (changed files at that time; no
           ``at``: everything recorded so far)
GET    /api/sandboxes/{name}/runs/{run_id}/files/history?path=&at= -> RunFileHistory (one file's versions)
GET    /api/sandboxes/{name}/runs/{run_id}/commits?at=          -> RunCommitList (commits observed by then)
GET    /api/sandboxes/{name}/runs/{run_id}/graph?at=            -> RunGraph (the agents started by then, with what
           each had done; the agent graph)
GET    /api/sandboxes/{name}/runs/{run_id}/live                -> SSE of LiveRunEntry frames (id: <seq>;
           Last-Event-ID or ?after= resumes); ends after the run is sealed and its last entry was sent
DELETE /api/sandboxes/{name}/runs/{run_id}*                    -> RunDeleted (409 run_live for the live run)
```
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response, StreamingResponse
from shared_data.common import OPAQUE_ID_PATTERN, is_slug
from shared_data.operator_api import validate_workspace_path
from shared_data.runs import TIMELINE_PAGE_MAX, EntryKind, LiveRunEntry, RunDeleted, RunStatus

from .api_support import ApiError, Operator, Services, model_response, require_step_up
from .auth import SESSION_COOKIE, StepUpAction
from .services import MAX_LIVE_STREAMS, OperatorServices

router = APIRouter(prefix="/api")
_OPAQUE_ID = re.compile(OPAQUE_ID_PATTERN)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
POLL_INTERVAL = 0.5
REAUTH_INTERVAL = 15.0
KEEPALIVE_INTERVAL = 15.0


async def _sandbox(services: Services, name: str) -> str:
    """A sandbox with a definition, or one the store knows (its past runs stay readable)."""
    if is_slug(name):
        if (services.config.definitions_root / name).is_dir():
            return name
        if await services.supervisor.store.run(lambda s: s.get_sandbox(name)) is not None:
            return name
    raise ApiError(404, "unknown_sandbox")


def _run_id(value: str) -> str:
    if not _OPAQUE_ID.fullmatch(value):
        raise ApiError(404, "unknown_run")
    return value


def _hash(value: str | None) -> str | None:
    if not value:
        return None
    if not _SHA256.fullmatch(value):
        raise ApiError(422, "invalid_hash")
    return value


def _time(value: str | None, name: str) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise ApiError(422, f"invalid_{name}") from None
    if parsed.tzinfo is None:
        raise ApiError(422, f"invalid_{name}", "times need a timezone")
    return parsed


@router.get("/sandboxes/{name}/runs")
async def list_runs(name: str, services: Services, _op: Operator) -> Response:
    return model_response(await services.supervisor.runs.list_runs(await _sandbox(services, name)))


@router.get("/sandboxes/{name}/runs/{run_id}")
async def get_run(name: str, run_id: str, services: Services, _op: Operator) -> Response:
    return model_response(await services.supervisor.runs.get_run(await _sandbox(services, name), _run_id(run_id)))


@router.get("/sandboxes/{name}/runs/{run_id}/agents")
async def agents(name: str, run_id: str, services: Services, _op: Operator) -> Response:
    return model_response(await services.supervisor.runs.agents(await _sandbox(services, name), _run_id(run_id)))


@router.get("/sandboxes/{name}/runs/{run_id}/entries")
async def entries(
    name: str,
    run_id: str,
    services: Services,
    _op: Operator,
    after: Annotated[int | None, Query(ge=0)] = None,
    before: Annotated[int | None, Query(ge=1)] = None,
    since: str | None = None,
    until: str | None = None,
    agent: str | None = None,
    kind: Annotated[list[EntryKind] | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=TIMELINE_PAGE_MAX)] = 200,
) -> Response:
    if after is not None and before is not None:
        raise ApiError(422, "after_and_before")
    if agent is not None and not _OPAQUE_ID.fullmatch(agent):
        raise ApiError(422, "invalid_agent")
    page = await services.supervisor.runs.timeline(
        await _sandbox(services, name), _run_id(run_id), after_seq=after, before_seq=before,
        since=_time(since, "since"), until=_time(until, "until"), agent_id=agent, kinds=tuple(kind or ()),
        limit=limit,
    )  # fmt: skip
    return model_response(page)


@router.get("/sandboxes/{name}/runs/{run_id}/blobs/{content_hash}")
async def blob(name: str, run_id: str, content_hash: str, services: Services, _op: Operator) -> Response:
    digest = _hash(content_hash)
    if digest is None:
        raise ApiError(422, "invalid_hash")
    sandbox = await _sandbox(services, name)
    return model_response(await services.supervisor.runs.blob(sandbox, _run_id(run_id), digest))


@router.get("/sandboxes/{name}/runs/{run_id}/diff")
async def diff(name: str, run_id: str, services: Services, _op: Operator, old: str | None = None,
               new: str | None = None) -> Response:  # fmt: skip
    sandbox = await _sandbox(services, name)
    return model_response(await services.supervisor.runs.diff(sandbox, _run_id(run_id), _hash(old), _hash(new)))


@router.get("/sandboxes/{name}/runs/{run_id}/files")
async def files(name: str, run_id: str, services: Services, _op: Operator, at: str | None = None) -> Response:
    sandbox = await _sandbox(services, name)
    return model_response(await services.supervisor.runs.files(sandbox, _run_id(run_id), at=_time(at, "at")))


@router.get("/sandboxes/{name}/runs/{run_id}/files/history")
async def file_history(name: str, run_id: str, path: str, services: Services, _op: Operator,
                       at: str | None = None) -> Response:  # fmt: skip
    sandbox = await _sandbox(services, name)
    try:
        checked = validate_workspace_path(path)
    except ValueError as exc:
        raise ApiError(422, "invalid_path", str(exc)) from None
    history = await services.supervisor.runs.file_history(sandbox, _run_id(run_id), checked, at=_time(at, "at"))
    return model_response(history)


@router.get("/sandboxes/{name}/runs/{run_id}/commits")
async def commits(name: str, run_id: str, services: Services, _op: Operator, at: str | None = None) -> Response:
    sandbox = await _sandbox(services, name)
    return model_response(await services.supervisor.runs.commits(sandbox, _run_id(run_id), at=_time(at, "at")))


@router.get("/sandboxes/{name}/runs/{run_id}/graph")
async def graph(name: str, run_id: str, services: Services, _op: Operator, at: str | None = None) -> Response:
    sandbox = await _sandbox(services, name)
    return model_response(await services.supervisor.runs.graph(sandbox, _run_id(run_id), at=_time(at, "at")))


@router.delete("/sandboxes/{name}/runs/{run_id}")
async def delete_run(name: str, run_id: str, request: Request, services: Services, op: Operator) -> Response:
    """Delete a past run's recording. It cannot be undone, so it needs a step-up bound to this run."""
    sandbox, run = await _sandbox(services, name), _run_id(run_id)
    summary = await services.supervisor.runs.get_run(sandbox, run)
    if summary.status is RunStatus.LIVE:
        raise ApiError(409, "run_live", "the live run cannot be deleted; shut the sandbox down first")
    started = summary.started_at.strftime("%Y-%m-%d %H:%M UTC")
    action = StepUpAction("delete_run", {"sandbox": sandbox, "run_id": run},
                          f"Delete the run of {sandbox} started {started}")  # fmt: skip
    await require_step_up(request, op, action)
    await services.supervisor.runs.delete(sandbox, run)
    services.audit.record("run_deleted", sandbox=sandbox, run=run, device=op.record.credential_id)
    return model_response(RunDeleted(sandbox=sandbox, run_id=run))


async def run_entries(
    services: OperatorServices,
    token: str | None,
    sandbox: str,
    run_id: str,
    cursor: int,
    *,
    poll_interval: float = POLL_INTERVAL,
    ended: asyncio.Event | None = None,
) -> AsyncIterator[str]:
    ended = ended or asyncio.Event()
    runs = services.supervisor.runs
    last_auth = last_beat = time.monotonic()
    yield "retry: 3000\n\n"
    while not ended.is_set():
        summary = await runs.get_run(sandbox, run_id)
        page = await runs.timeline(sandbox, run_id, after_seq=cursor, limit=TIMELINE_PAGE_MAX)
        for entry in page.entries:
            cursor = entry.seq
            frame = LiveRunEntry(type="entry", entry=entry).model_dump_json()
            yield f"id: {entry.seq}\nevent: entry\ndata: {frame}\n\n"
        if summary.seal_digest is not None and not page.has_more:
            yield "event: sealed\ndata: {}\n\n"
            return
        now = time.monotonic()
        if now - last_auth >= REAUTH_INTERVAL:
            last_auth = now
            if await services.auth.authenticate(token, touch=False) is None:
                return
        if page.entries:
            last_beat = now
            if page.has_more:
                continue
        elif now - last_beat >= KEEPALIVE_INTERVAL:
            last_beat = now
            yield ": keep-alive\n\n"
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(ended.wait(), poll_interval)


@router.get("/sandboxes/{name}/runs/{run_id}/live")
async def live(name: str, run_id: str, request: Request, services: Services, op: Operator,
               after: Annotated[int | None, Query(ge=0)] = None) -> Response:  # fmt: skip
    sandbox, run = await _sandbox(services, name), _run_id(run_id)
    await services.supervisor.runs.get_run(sandbox, run)  # 404 before the stream starts
    resume = request.headers.get("last-event-id", "").strip()
    cursor = int(resume) if resume.isdigit() and len(resume) <= 15 else (after or 0)
    if len(services.live_streams) >= MAX_LIVE_STREAMS:
        raise ApiError(429, "too_many_streams")
    marker = object()
    token = request.cookies.get(SESSION_COOKIE)
    ended = asyncio.Event()

    async def stream() -> AsyncIterator[str]:
        services.live_streams.add(marker)
        handle = services.auth.streams.register(op, ended.set)
        try:
            async for chunk in run_entries(services, token, sandbox, run, cursor, ended=ended):
                yield chunk
        finally:
            services.auth.streams.unregister(handle)
            services.live_streams.discard(marker)

    return StreamingResponse(
        stream(), media_type="text/event-stream", headers={"cache-control": "no-store", "x-accel-buffering": "no"}
    )
