"""``/api/auth/*``: enrollment, login, logout and devices (see ``auth.py`` for the design).

Step-up has no endpoints of its own: each protected action answers 403
``step_up_required`` with options bound to it (``api_support.require_step_up``).

Options endpoints return the WebAuthn options JSON exactly as py_webauthn
builds it (``PublicKeyCredentialCreationOptionsJSON`` /
``PublicKeyCredentialRequestOptionsJSON``); verify endpoints take the
browser's ``PublicKeyCredential`` serialized as JSON (``toJSON()`` shape).
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response
from shared_data.operator_api import DeviceStart, EnrollmentStart

from .api_support import (
    ApiError,
    MaybeOperator,
    Operator,
    Services,
    model_response,
    raw_json_response,
    read_model,
    read_object,
    require_step_up,
)
from .auth import SESSION_COOKIE, OperatorSession, StepUpAction

router = APIRouter(prefix="/api/auth")


def _set_session_cookie(response: Response, token: str, max_age: int) -> None:
    response.set_cookie(
        SESSION_COOKIE, token, max_age=max_age, path="/", secure=True, httponly=True, samesite="strict"
    )


async def _signed_in(services: Services, token: str, previous: OperatorSession | None) -> Response:
    if previous is not None:
        await services.auth.logout(previous)
    session = await services.auth.authenticate(token, touch=False)
    response = model_response(await services.auth.status(session))
    _set_session_cookie(response, token, services.auth.cookie_max_age)
    return response


@router.get("/status")
async def status(services: Services, session: MaybeOperator) -> Response:
    return model_response(await services.auth.status(session))


@router.post("/enroll/options")
async def enroll_options(request: Request, services: Services) -> Response:
    body = await read_model(request, EnrollmentStart)
    return raw_json_response(await services.auth.enrollment_options(body))


@router.post("/enroll/verify")
async def enroll_verify(request: Request, services: Services, previous: MaybeOperator) -> Response:
    token = await services.auth.enrollment_verify(await read_object(request))
    return await _signed_in(services, token, previous)


@router.post("/login/options")
async def login_options(services: Services) -> Response:
    return raw_json_response(await services.auth.login_options())


@router.post("/login/verify")
async def login_verify(request: Request, services: Services, previous: MaybeOperator) -> Response:
    token = await services.auth.login_verify(await read_object(request))
    return await _signed_in(services, token, previous)


@router.post("/logout")
async def logout(services: Services, session: Operator) -> Response:
    await services.auth.logout(session)
    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


@router.get("/devices")
async def devices(services: Services, _session: Operator) -> Response:
    return model_response(await services.auth.devices())


@router.post("/devices/options")
async def device_options(request: Request, services: Services, session: Operator) -> Response:
    body = await read_model(request, DeviceStart)
    await require_step_up(request, session, StepUpAction("add_device", {"label": body.label},
                                                         f"Add a passkey named {body.label}"))  # fmt: skip
    return raw_json_response(await services.auth.device_options(session, body))


@router.post("/devices/verify")
async def device_verify(request: Request, services: Services, session: Operator) -> Response:
    # The registration challenge exists only after a step-up for adding this device (devices/options).
    device = await services.auth.device_verify(session, await read_object(request))
    return model_response(device, status=201)


@router.delete("/devices/{device_id}")
async def remove_device(device_id: str, request: Request, services: Services, session: Operator) -> Response:
    if len(device_id) > 1366:
        raise ApiError(404, "unknown_device")
    await require_step_up(request, session, StepUpAction("remove_device", {"device_id": device_id}, "Remove a passkey"))
    if not await services.auth.remove_device(session, device_id):
        raise ApiError(404, "unknown_device")
    return Response(status_code=204)
