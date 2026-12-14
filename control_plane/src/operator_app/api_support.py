"""Shared plumbing for the operator routes: error mapping, bounded JSON bodies, JSON responses, auth dependencies."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Annotated, Any, TypeVar

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ValidationError

from ..attachments import AttachmentError
from ..runs.manager import RunError
from ..signin.service import SignInError
from ..supervisor import SupervisorError
from .auth import SESSION_COOKIE, STEP_UP_HEADER, AuthError, OperatorSession, StepUpAction, decode_step_up_header
from .services import OperatorServices

M = TypeVar("M", bound=BaseModel)
MAX_JSON_BODY = 16 * 1024
MAX_CREDENTIAL_BODY = 64 * 1024

# SupervisorError.code -> HTTP status (control_plane/AGENTS.md lists the codes).
SUPERVISOR_STATUS: dict[str, int] = {
    "invalid_definition": 422,
    "access_cut_off": 409,
    "access_suspended": 409,
    "not_frozen": 409,
    "frozen_again": 409,
    "frozen_container": 409,
    "resume_failed": 503,
    "not_running": 409,
    "shut_down_unconfirmed": 409,
    "outcome_unconfirmed": 409,
    "launcher_unavailable": 503,
    "launcher_refused": 502,
    "runner_unavailable": 503,
    "runner_auth_failed": 502,
    "runner_refused": 502,
    "harness_not_allowed": 403,
    "unknown_session": 404,
    "session_ended": 410,
    "not_over_budget": 409,
}
RUN_STATUS: dict[str, int] = {
    "unknown_run": 404,
    "unknown_blob": 404,
    "blob_too_large": 413,
    "run_unavailable": 404,
    "run_live": 409,
}
ATTACHMENT_STATUS: dict[str, int] = {
    "not_found": 404,
    "not_started": 409,
    "unavailable": 503,
    "too_many": 409,
    "too_large": 413,
}


class ApiError(Exception):
    def __init__(self, status: int, code: str, detail: str | None = None, *, extra: dict[str, Any] | None = None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.detail = detail
        self.extra = extra


def error_response(status: int, code: str, detail: str | None = None, extra: dict[str, Any] | None = None) -> Response:
    body: dict[str, Any] = {"error": code}
    if detail:
        body["detail"] = detail[:1024]
    body.update(extra or {})
    return JSONResponse(body, status_code=status)


def install_error_handlers(app: FastAPI) -> None:
    async def api_error(_request: Request, exc: Exception) -> Response:
        assert isinstance(exc, ApiError)
        return error_response(exc.status, exc.code, exc.detail, exc.extra)

    async def supervisor_error(_request: Request, exc: Exception) -> Response:
        assert isinstance(exc, SupervisorError)
        extra = None
        if exc.launcher is not None:  # the launcher's closed reason code and fixed one-line message
            extra = {"launcher": {"reason": exc.launcher.reason, "message": exc.launcher.message}}
        return error_response(SUPERVISOR_STATUS.get(exc.code, 500), exc.code, str(exc), extra)

    async def attachment_error(_request: Request, exc: Exception) -> Response:
        assert isinstance(exc, AttachmentError)
        return error_response(ATTACHMENT_STATUS.get(exc.code, 500), exc.code, str(exc))

    async def run_error(_request: Request, exc: Exception) -> Response:
        assert isinstance(exc, RunError)
        return error_response(RUN_STATUS.get(exc.code, 500), exc.code, str(exc))

    async def auth_error(_request: Request, exc: Exception) -> Response:
        assert isinstance(exc, AuthError)
        return error_response(exc.status, exc.code)  # the detail goes to the audit log only

    app.add_exception_handler(ApiError, api_error)
    app.add_exception_handler(SupervisorError, supervisor_error)
    app.add_exception_handler(AttachmentError, attachment_error)
    app.add_exception_handler(AuthError, auth_error)
    async def sign_in_error(_request: Request, exc: Exception) -> Response:
        assert isinstance(exc, SignInError)
        return error_response(exc.status, exc.code, exc.detail)

    app.add_exception_handler(RunError, run_error)
    app.add_exception_handler(SignInError, sign_in_error)


async def read_body(request: Request, *, max_bytes: int, content_type: str = "application/json") -> bytes:
    ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if ctype != content_type:
        raise ApiError(415, "unsupported_media_type", f"send {content_type}")
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > max_bytes):
        raise ApiError(413, "body_too_large")
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > max_bytes:
            raise ApiError(413, "body_too_large")
        chunks.append(chunk)
    return b"".join(chunks)


async def read_model(request: Request, model: type[M], *, max_bytes: int = MAX_JSON_BODY) -> M:
    raw = await read_body(request, max_bytes=max_bytes)
    try:
        return model.model_validate_json(raw or b"{}")
    except ValidationError:
        raise ApiError(422, "invalid_request") from None


async def read_object(request: Request, *, max_bytes: int = MAX_CREDENTIAL_BODY) -> dict[str, Any]:
    raw = await read_body(request, max_bytes=max_bytes)
    try:
        value = json.loads(raw)
    except ValueError:
        raise ApiError(422, "invalid_request") from None
    if not isinstance(value, dict):
        raise ApiError(422, "invalid_request")
    return value


def model_response(value: BaseModel | Sequence[BaseModel], *, status: int = 200) -> Response:
    if isinstance(value, BaseModel):
        body = value.model_dump_json()
    else:
        body = "[" + ",".join(item.model_dump_json() for item in value) + "]"
    return Response(content=body, status_code=status, media_type="application/json")


def raw_json_response(body: str, *, status: int = 200) -> Response:
    return Response(content=body, status_code=status, media_type="application/json")


def services(request: Request) -> OperatorServices:
    found: OperatorServices = request.app.state.services
    return found


Services = Annotated[OperatorServices, Depends(services)]


async def current_operator(request: Request) -> OperatorSession:
    session = await services(request).auth.authenticate(request.cookies.get(SESSION_COOKIE))
    if session is None:
        raise ApiError(401, "unauthenticated")
    request.state.operator = session
    return session


async def optional_operator(request: Request) -> OperatorSession | None:
    return await services(request).auth.authenticate(request.cookies.get(SESSION_COOKIE), touch=False)


Operator = Annotated[OperatorSession, Depends(current_operator)]
MaybeOperator = Annotated[OperatorSession | None, Depends(optional_operator)]


async def require_step_up(request: Request, session: OperatorSession, action: StepUpAction) -> None:
    """Per-action step-up (``auth.py``): verify the ``X-Histarium-Step-Up`` assertion made for exactly *action*,
    or answer 403 ``step_up_required`` with WebAuthn options whose challenge is bound to it."""
    auth = services(request).auth
    credential = decode_step_up_header(request.headers.get(STEP_UP_HEADER))
    if credential is None:
        options = await auth.step_up_options(session, action)
        raise ApiError(403, "step_up_required", "confirm this action with your passkey",
                       extra={"step_up": {"action": action.description, "options": options}})  # fmt: skip
    await auth.verify_step_up(session, action, credential)
