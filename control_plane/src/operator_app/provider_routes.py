"""Provider status and sign-in routes (``signin/``): what Terminals › New session asks before starting a harness.

```
GET  /api/providers/{provider}/status                       -> ProviderStatus (cached 30 s)
POST /api/providers/{provider}/sign-in*                     -> SignInStart (step-up bound to the provider)
GET  /api/providers/{provider}/sign-in/{flow_id}            -> SignInProgress
POST /api/providers/{provider}/sign-in/{flow_id}/code {code} -> SignInProgress (Anthropic: the pasted code)
```

Every route needs a signed-in operator; the POSTs pass the guard's Origin and CSRF checks like every other
state-changing request. A flow belongs to the operator session that started it. Answers never carry a
credential. ``google`` (Antigravity CLI, not built yet) answers 404.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Request
from fastapi.responses import Response
from shared_data.common import OPAQUE_ID_PATTERN, ModelProvider
from shared_data.operator_api import SignInCode

from .api_support import ApiError, Operator, Services, model_response, read_model, require_step_up
from .auth import StepUpAction

router = APIRouter(prefix="/api/providers")
_OPAQUE_ID = re.compile(OPAQUE_ID_PATTERN)


def _provider(services: Services, value: str) -> ModelProvider:
    try:
        provider = ModelProvider(value)
    except ValueError:
        raise ApiError(404, "unknown_provider") from None
    if provider not in services.providers.checks:
        raise ApiError(404, "unknown_provider", "this provider is not supported yet")
    return provider


def _flow_id(value: str) -> str:
    if not _OPAQUE_ID.fullmatch(value):
        raise ApiError(404, "unknown_sign_in")
    return value


@router.get("/{provider}/status")
async def status(provider: str, services: Services, _op: Operator) -> Response:
    return model_response(await services.providers.status(_provider(services, provider)))


@router.post("/{provider}/sign-in")
async def start_sign_in(provider: str, request: Request, services: Services, op: Operator) -> Response:
    chosen = _provider(services, provider)
    label = {"anthropic": "Anthropic (Claude)", "openai": "OpenAI (ChatGPT)"}.get(chosen.value, chosen.value)
    await require_step_up(request, op, StepUpAction("provider_sign_in", {"provider": chosen.value},
                                                    f"Sign in to {label} for the control plane"))  # fmt: skip
    started = await services.sign_in.start(chosen, owner=op.token_hash, device=op.record.credential_id)
    return model_response(started, status=201)


@router.get("/{provider}/sign-in/{flow_id}")
async def sign_in_progress(provider: str, flow_id: str, services: Services, op: Operator) -> Response:
    chosen = _provider(services, provider)
    return model_response(services.sign_in.progress(chosen, _flow_id(flow_id), owner=op.token_hash))


@router.post("/{provider}/sign-in/{flow_id}/code")
async def sign_in_code(provider: str, flow_id: str, request: Request, services: Services, op: Operator) -> Response:
    chosen = _provider(services, provider)
    body = await read_model(request, SignInCode)
    progress = await services.sign_in.submit_code(chosen, _flow_id(flow_id), body.code, owner=op.token_hash)
    return model_response(progress)
