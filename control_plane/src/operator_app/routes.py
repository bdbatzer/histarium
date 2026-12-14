"""Operator API routes (JSON). Every route needs a signed-in operator; see ``api_support`` for the plumbing.

Bodies are parsed strictly with the ``shared_data.operator_api`` models and
answers are those views. ``SupervisorError`` codes map to HTTP statuses in
``api_support.SUPERVISOR_STATUS``. A per-action step-up (``api_support.require_step_up``:
a passkey assertion bound to the action and its parameters, consumed in the
same request) is required for shutting down a frozen or cut-off sandbox (it
destroys the frozen container, the evidence), resuming a frozen sandbox (the
confirmation names what froze it and when), starting a sandbox after a security
stop, approval-hold changes, approving an approval request and continuing a run past its budget. Recorded runs
(their timelines, file changes and commits) are ``runs_routes.py``.
"""

from __future__ import annotations

import logging
import re
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response
from shared_data.common import OPAQUE_ID_PATTERN, is_slug
from shared_data.operator_api import (
    ATTACHMENT_MAX_BYTES,
    AccessState,
    ApprovalDecision,
    ApprovalHoldSettings,
    ApprovalHoldUpdate,
    ApprovalVerdict,
    EgressOperation,
    OpenSessionRequest,
    ProjectError,
    ProjectList,
    SecurityEventEntry,
    SecurityEventPage,
)

from .. import approvals
from ..security_stop import describe_suspension
from ..supervisor.supervisor import describe_usage
from .api_support import (
    ApiError,
    Operator,
    Services,
    model_response,
    read_model,
    require_step_up,
)
from .auth import StepUpAction

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api")
_OPAQUE_ID = re.compile(OPAQUE_ID_PATTERN)
UPLOAD_CHUNK = 64 * 1024


def _known(services: Services, name: str) -> str:
    """A sandbox name from the URL: a slug with a definition directory (404 otherwise)."""
    if not is_slug(name) or not (services.config.definitions_root / name).is_dir():
        raise ApiError(404, "unknown_sandbox")
    return name


async def _known_or_recorded(services: Services, name: str) -> str:
    """Like ``_known``, but also accepts a sandbox the store knows (a security stop must work regardless)."""
    if is_slug(name):
        if (services.config.definitions_root / name).is_dir():
            return name
        if await services.supervisor.store.run(lambda s: s.get_sandbox(name)) is not None:
            return name
    raise ApiError(404, "unknown_sandbox")


def _session_id(value: str) -> str:
    if not _OPAQUE_ID.fullmatch(value):
        raise ApiError(404, "unknown_session")
    return value


# -- projects and sandboxes ------------------------------------------------------


@router.get("/projects")
async def projects(services: Services, _op: Operator) -> Response:
    catalog = await services.supervisor.list_projects()
    sandboxes = await services.supervisor.list_sandboxes()
    errors = tuple(ProjectError(project=name[:255] or "?", error=text[:2048]) for name, text in catalog.errors.items())
    return model_response(ProjectList(sandboxes=tuple(sandboxes), errors=errors))


@router.get("/sandboxes")
async def sandboxes(services: Services, _op: Operator) -> Response:
    return model_response(await services.supervisor.list_sandboxes())


@router.get("/sandboxes/{name}")
async def sandbox(name: str, services: Services, _op: Operator) -> Response:
    return model_response(await services.supervisor.get_sandbox(_known(services, name)))


@router.post("/sandboxes/{name}/start")
async def start(name: str, request: Request, services: Services, op: Operator) -> Response:
    """Start. After a security stop (access cut off: a freeze that ended in a shut down) it needs a step-up and is
    audited as such; the supervisor enables access again only once the launcher confirmed the start."""
    name = _known(services, name)
    confirm = await services.supervisor.start_needs_confirmation(name)  # cut off, or a container reported frozen
    if confirm:
        action = StepUpAction("start_after_security_stop", {"sandbox": name},
                              f"Start {name} after a security stop (its earlier tokens stay revoked)")  # fmt: skip
        await require_step_up(request, op, action)
        services.audit.record("sandbox_start_after_security_stop", sandbox=name, device=op.record.credential_id)
    else:
        services.audit.record("sandbox_start", sandbox=name, device=op.record.credential_id)
    return model_response(await services.supervisor.start_sandbox(name, confirmed_cut_off=confirm))


@router.post("/sandboxes/{name}/stop")
async def stop(name: str, request: Request, services: Services, op: Operator) -> Response:
    """Shut down. A frozen (suspended) or cut-off sandbox's frozen container is the evidence, and shutting it down
    destroys it and revokes its tokens for good: step-up.

    The store checks the access state in the same transaction that revokes the tokens, so a stop that was not
    confirmed but finds the sandbox frozen by then is refused (409 ``access_suspended``).
    """
    name = await _known_or_recorded(services, name)
    record = await services.supervisor.store.run(lambda s: s.get_sandbox(name))
    frozen = record is not None and record.access is not AccessState.ENABLED
    if frozen:
        action = StepUpAction("shut_down_frozen", {"sandbox": name},
                              f"Shut down {name} and destroy its frozen container (it cannot be resumed "
                              "afterwards)")  # fmt: skip
        await require_step_up(request, op, action)
    services.audit.record("sandbox_stop", sandbox=name, frozen=frozen, device=op.record.credential_id)
    return model_response(await services.supervisor.stop_sandbox(name, confirmed_cut_off=frozen))


@router.post("/sandboxes/{name}/security-stop")
async def security_stop(name: str, services: Services, op: Operator) -> Response:
    """Emergency freeze: suspend access, then freeze. No step-up and no body: stopping is never made harder."""
    name = await _known_or_recorded(services, name)
    services.audit.record("security_stop", sandbox=name, device=op.record.credential_id)
    return model_response(await services.supervisor.security_stop(name))


@router.post("/sandboxes/{name}/resume")
async def resume(name: str, request: Request, services: Services, op: Operator) -> Response:
    """Resume a frozen sandbox: the only way to lift a suspension, and it needs a passkey step-up bound to this
    freeze. The confirmation says what froze the sandbox and when (Histarium's own words and the definition's rule
    names, never sandbox-chosen text) and that the same processes continue."""
    name = await _known_or_recorded(services, name)
    # Read before the step-up and bound into it: a confirmation made for this freeze cannot resume a later one.
    cutoff = await services.supervisor.store.run(lambda s: s.latest_cutoff(name))
    record = await services.supervisor.store.run(lambda s: s.get_sandbox(name))
    suspension = record.suspension if record is not None else None
    if suspension is None or cutoff is None:
        raise ApiError(409, "not_frozen", f"{name} is not frozen: there is nothing to resume")
    action = StepUpAction(
        "resume", {"sandbox": name, "frozen_at": suspension.frozen_at.isoformat(), "cutoff": str(cutoff)},
        f"Resume {name}, {describe_suspension(suspension)}. Resuming continues the same processes and sessions, "
        "with their tokens",
    )  # fmt: skip
    await require_step_up(request, op, action)
    services.audit.record("sandbox_resume", sandbox=name, frozen_at=suspension.frozen_at.isoformat(), cutoff=cutoff,
                          causes=[c.trigger.value for c in suspension.causes],
                          device=op.record.credential_id)  # fmt: skip
    return model_response(await services.supervisor.resume(name, expected_cutoff=cutoff,
                                                           frozen_at=suspension.frozen_at))  # fmt: skip


@router.post("/sandboxes/{name}/budget/continue")
async def continue_budget(name: str, request: Request, services: Services, op: Operator) -> Response:
    """Let a run that reached its budget continue: one more budget from what it has used. Needs a passkey step-up
    bound to this wait (the moment the budget was reached), which says what has been used."""
    name = _known(services, name)
    record = await services.supervisor.store.run(lambda s: s.get_sandbox(name))
    usage = record.usage if record is not None else None
    if usage is None or usage.reached_at is None:
        raise ApiError(409, "not_over_budget", f"{name} is not waiting on its budget")
    action = StepUpAction("continue_budget", {"sandbox": name, "reached_at": usage.reached_at.isoformat()},
                          f"Continue {name} past its budget: it has used {describe_usage(usage)}")  # fmt: skip
    await require_step_up(request, op, action)
    services.audit.record("budget_continue", sandbox=name, tokens=usage.tokens, tool_calls=usage.tool_calls,
                          device=op.record.credential_id)  # fmt: skip
    return model_response(await services.supervisor.continue_budget(name))


# -- harness sessions ---------------------------------------------------------------


@router.get("/sandboxes/{name}/sessions")
async def sessions(name: str, services: Services, _op: Operator) -> Response:
    return model_response(await services.supervisor.list_sessions(_known(services, name)))


@router.post("/sandboxes/{name}/sessions")
async def open_session(name: str, request: Request, services: Services, op: Operator) -> Response:
    name = _known(services, name)
    body = await read_model(request, OpenSessionRequest)
    view = await services.supervisor.open_session(
        name, body.harness, cols=body.cols, rows=body.rows, resume=body.resume
    )
    services.audit.record("session_open", sandbox=name, session=view.session_id, harness=body.harness.value,
                          device=op.record.credential_id)  # fmt: skip
    return model_response(view, status=201)


@router.post("/sandboxes/{name}/sessions/{session_id}/interrupt")
async def interrupt(name: str, session_id: str, services: Services, _op: Operator) -> Response:
    reply = await services.supervisor.interrupt_session(_known(services, name), _session_id(session_id))
    return model_response(reply)


@router.post("/sandboxes/{name}/sessions/{session_id}/stop")
async def stop_session(name: str, session_id: str, services: Services, op: Operator) -> Response:
    name, session_id = _known(services, name), _session_id(session_id)
    await services.supervisor.stop_session(name, session_id)
    services.audit.record("session_stop", sandbox=name, session=session_id, device=op.record.credential_id)
    views = [v for v in await services.supervisor.list_sessions(name) if v.session_id == session_id]
    if not views:
        raise ApiError(404, "unknown_session")
    return model_response(views[0])


# -- approvals, events, settings ------------------------------------------------------


@router.get("/approvals")
async def pending_approvals(services: Services, _op: Operator, sandbox: str | None = None) -> Response:
    if sandbox is not None and not is_slug(sandbox):
        raise ApiError(404, "unknown_sandbox")
    return model_response(await services.supervisor.pending_approvals(sandbox))


@router.post("/approvals/{request_id}/decision")
async def decide(request_id: str, request: Request, services: Services, op: Operator) -> Response:
    decision = await read_model(request, ApprovalDecision)
    if decision.request_id != request_id:
        raise ApiError(422, "request_id_mismatch")
    if decision.verdict is ApprovalVerdict.APPROVE:  # denying needs no confirmation
        pending = await services.supervisor.store.run(lambda s: s.get_approval(request_id))
        what = request_id
        if pending is not None and isinstance(pending.operation, EgressOperation):
            what = f"{pending.operation.host}:{pending.operation.port}"
        action = StepUpAction("approve", decision.model_dump(mode="json"), f"Approve {what} for {decision.sandbox}")
        await require_step_up(request, op, action)
    result = await services.supervisor.decide_approval(decision)
    services.audit.record("approval_decision", request=request_id, sandbox=decision.sandbox,
                          verdict=decision.verdict.value, outcome=result.outcome.value,
                          device=op.record.credential_id)  # fmt: skip
    return model_response(result)


@router.get("/events")
async def events(
    services: Services,
    _op: Operator,
    after: Annotated[int | None, Query(ge=0)] = None,
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    sandbox: str | None = None,
) -> Response:
    """Security events by ``seq``: ``after`` pages forward, ``before`` backward, neither = the newest page."""
    if after is not None and before is not None:
        raise ApiError(422, "after_and_before")
    if sandbox is not None and not is_slug(sandbox):
        raise ApiError(404, "unknown_sandbox")
    store = services.supervisor.store
    if after is not None:
        start = after
        rows = await store.run(lambda s: s.security_events_after(start, limit=limit + 1, sandbox=sandbox))
        has_more = len(rows) > limit
        rows = rows[:limit]
    else:
        end = before if before is not None else 2**53
        rows = await store.run(lambda s: s.security_events_before(end, limit=limit + 1, sandbox=sandbox))
        has_more = len(rows) > limit
        rows = rows[-limit:]
    page = SecurityEventPage(events=tuple(SecurityEventEntry(seq=seq, event=e) for seq, e in rows), has_more=has_more)
    return model_response(page)


async def _holds(services: Services) -> ApprovalHoldSettings:
    store = services.supervisor.store
    return ApprovalHoldSettings(
        egress=await approvals.is_hold_enabled(store, "egress"),
        oracle=await approvals.is_hold_enabled(store, "oracle"),
    )


@router.get("/settings/approval-holds")
async def get_holds(services: Services, _op: Operator) -> Response:
    return model_response(await _holds(services))


@router.put("/settings/approval-holds/{kind}")
async def set_hold(kind: str, request: Request, services: Services, op: Operator) -> Response:
    if kind not in approvals.HOLD_KINDS:
        raise ApiError(404, "unknown_hold_kind")
    body = await read_model(request, ApprovalHoldUpdate)
    verb = "Turn on" if body.enabled else "Turn off"
    action = StepUpAction("approval_hold", {"kind": kind, "enabled": body.enabled}, f"{verb} {kind} approval holds")
    await require_step_up(request, op, action)
    await services.supervisor.set_approval_hold(kind, body.enabled)
    services.audit.record("approval_hold", kind=kind, enabled=body.enabled, device=op.record.credential_id)
    return model_response(await _holds(services))


# -- attachments ----------------------------------------------------------------------------


@router.get("/sandboxes/{name}/attachments")
async def list_attachments(name: str, services: Services, _op: Operator) -> Response:
    return model_response(services.attachments.list(_known(services, name)))


@router.post("/sandboxes/{name}/attachments")
async def upload(name: str, filename: str, request: Request, services: Services, op: Operator) -> Response:
    """Raw body upload (``Content-Type: application/octet-stream``); ``?filename=`` is only a hint."""
    name = _known(services, name)
    ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if ctype != "application/octet-stream":
        raise ApiError(415, "unsupported_media_type", "send application/octet-stream")
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > ATTACHMENT_MAX_BYTES):
        raise ApiError(413, "too_large")

    async def body() -> AsyncIterator[bytes]:
        async for chunk in request.stream():
            for start in range(0, len(chunk), UPLOAD_CHUNK):
                yield chunk[start : start + UPLOAD_CHUNK]

    result = await services.attachments.save(name, filename[:1024], body())
    services.audit.record("attachment_upload", sandbox=name, filename=result.filename, size=result.size_bytes,
                          sha256=result.sha256, device=op.record.credential_id)  # fmt: skip
    return model_response(result, status=201)
