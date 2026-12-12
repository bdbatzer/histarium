"""Notification routes: whether Web Push is on, this browser's subscription, and a test notification.

A subscription is bound to the passkey of the session that made it, and removing that passkey removes it
(``Store.remove_credential``). Only endpoints on the known push services are accepted (``webpush.is_push_service``),
so the operator never sends requests to a host a browser names. Subscribing needs no step-up: a notice carries no
content and grants nothing.
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response
from shared_data.operator_api import NotificationKind, NotificationStatus, PushNotice, PushSubscription, PushUnsubscribe

from ..clock import utc_now
from ..notifications import MAX_SUBSCRIPTIONS_PER_DEVICE, Notifier, is_push_service
from ..store import PushSubscriptionRecord
from .api_support import ApiError, Operator, Services, model_response, read_model

router = APIRouter(prefix="/api/notifications")


def _notifier(services: Services) -> Notifier:
    if services.notifier is None:
        raise ApiError(409, "web_push_not_configured", "add [web_push] to the control-plane config")
    return services.notifier


@router.get("")
async def status(services: Services, _op: Operator) -> Response:
    notifier = services.notifier
    return model_response(NotificationStatus(web_push=notifier is not None,
                                             public_key=notifier.public_key if notifier else None))  # fmt: skip


@router.put("/subscription")
async def subscribe(request: Request, services: Services, op: Operator) -> Response:
    _notifier(services)
    body = await read_model(request, PushSubscription)
    if not is_push_service(body.endpoint):
        raise ApiError(422, "unknown_push_service")
    record = PushSubscriptionRecord(endpoint=body.endpoint, credential_id=op.record.credential_id,
                                    p256dh=body.keys.p256dh, auth=body.keys.auth, created_at=utc_now())  # fmt: skip
    limit = MAX_SUBSCRIPTIONS_PER_DEVICE
    if not await services.supervisor.store.run(lambda s: s.save_push_subscription(record, limit=limit)):
        raise ApiError(409, "too_many_subscriptions")
    services.audit.record("push_subscribed", device=op.record.credential_id)
    return Response(status_code=204)


@router.delete("/subscription")
async def unsubscribe(request: Request, services: Services, op: Operator) -> Response:
    body = await read_model(request, PushUnsubscribe)
    endpoint, credential_id = body.endpoint, op.record.credential_id
    if await services.supervisor.store.run(lambda s: s.remove_push_subscription(endpoint, credential_id=credential_id)):
        services.audit.record("push_unsubscribed", device=credential_id)
    return Response(status_code=204)


@router.post("/test")
async def test(services: Services, op: Operator) -> Response:
    """Send a test notice to this passkey's browsers; 502 if none took it."""
    notifier = _notifier(services)
    sent = await notifier.deliver(PushNotice(kind=NotificationKind.TEST, at=utc_now()),
                                  credential_id=op.record.credential_id)  # fmt: skip
    if sent == 0:
        raise ApiError(502, "push_not_delivered", "no subscribed browser took the notification")
    return Response(status_code=204)
