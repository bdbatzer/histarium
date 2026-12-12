"""Web Push notifications: the encryption against RFC 8291's example, VAPID, which hosts are ever contacted, the
subscription routes and their binding to a passkey, and what the notifier sends for what the store records."""

from __future__ import annotations

import asyncio
import json
import struct
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import OperatorEnv, make_config, make_operator_env
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fakes import FakeLauncher
from shared_data.operator_api import (
    ApprovalRequest,
    ApprovalState,
    EgressOperation,
    NotificationKind,
    PushNotice,
    SecurityEventKind,
    approval_operation_digest,
)
from shared_data.sessions import HookEventKind, HookEventReport
from soft_authenticator import SoftAuthenticator

from src.clock import utc_now
from src.config import ConfigError, WebPushSettings, parse_config
from src.notifications import Notifier, VapidKey, is_push_service
from src.notifications.notifier import REPEAT_SECONDS
from src.notifications.webpush import (
    RECORD_SIZE,
    Delivery,
    Target,
    Urgency,
    b64url,
    b64url_decode,
    derive_keys,
    encrypt,
)
from src.store import AsyncStore

ENDPOINT = "https://fcm.googleapis.com/fcm/send/device-1"


# -- RFC 8291, Appendix A ---------------------------------------------------------------------------

RFC_PLAINTEXT = "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24"
RFC_AS_PUBLIC = "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
RFC_AS_PRIVATE = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
RFC_UA_PUBLIC = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
RFC_UA_PRIVATE = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"
RFC_SALT = "DGv6ra1nlYgDCS1FRnbzlw"
RFC_AUTH = "BTBZMqHH6r4Tts7J_aSIgg"
RFC_ECDH = "kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs"
RFC_CEK = "oIhVW04MRdy2XN9CiKLxTg"
RFC_NONCE = "4h_95klXJ5E_qnoN"


def _private(raw: str) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(b64url_decode(raw), "big"), ec.SECP256R1())


def _decrypt(body: bytes, ua_private: ec.EllipticCurvePrivateKey, auth: bytes) -> bytes:
    """The browser's side, written from RFC 8188 and RFC 8291 for the test."""
    salt, (rs, idlen) = body[:16], struct.unpack("!IB", body[16:21])
    as_public = body[21:21 + idlen]
    assert rs == RECORD_SIZE and idlen == 65
    ua_public = ua_private.public_key().public_bytes(encoding=_X962, format=_UNCOMPRESSED)
    secret = ua_private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_public))
    keys = derive_keys(ecdh_secret=secret, auth_secret=auth, ua_public=ua_public, as_public=as_public, salt=salt)
    padded = AESGCM(keys.cek).decrypt(keys.nonce, body[21 + idlen:], None)
    assert padded.endswith(b"\x02")  # the delimiter of the last record
    return padded[:-1]


_X962, _UNCOMPRESSED = Encoding.X962, PublicFormat.UncompressedPoint


def test_the_key_derivation_matches_rfc_8291() -> None:
    as_private = _private(RFC_AS_PRIVATE)
    assert b64url(as_private.public_key().public_bytes(_X962, _UNCOMPRESSED)) == RFC_AS_PUBLIC
    ua_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b64url_decode(RFC_UA_PUBLIC))
    secret = as_private.exchange(ec.ECDH(), ua_key)
    assert b64url(secret) == RFC_ECDH
    keys = derive_keys(ecdh_secret=secret, auth_secret=b64url_decode(RFC_AUTH), ua_public=b64url_decode(RFC_UA_PUBLIC),
                       as_public=b64url_decode(RFC_AS_PUBLIC), salt=b64url_decode(RFC_SALT))  # fmt: skip
    assert b64url(keys.cek) == RFC_CEK
    assert b64url(keys.nonce) == RFC_NONCE


def test_a_message_has_the_rfc_layout_and_the_browser_can_read_it() -> None:
    plaintext = b64url_decode(RFC_PLAINTEXT)
    assert plaintext == b"When I grow up, I want to be a watermelon"
    body = encrypt(plaintext, ua_public=b64url_decode(RFC_UA_PUBLIC), auth_secret=b64url_decode(RFC_AUTH),
                   as_private=_private(RFC_AS_PRIVATE), salt=b64url_decode(RFC_SALT))  # fmt: skip
    assert body[:16] == b64url_decode(RFC_SALT)
    assert body[16:21] == struct.pack("!IB", 4096, 65)
    assert body[21:86] == b64url_decode(RFC_AS_PUBLIC)  # the RFC's 86-octet header
    assert len(body) == 86 + len(plaintext) + 1 + 16  # one record: delimiter and tag
    assert _decrypt(body, _private(RFC_UA_PRIVATE), b64url_decode(RFC_AUTH)) == plaintext


def test_every_message_has_a_fresh_key_and_salt() -> None:
    browser = ec.generate_private_key(ec.SECP256R1())
    ua_public, auth = browser.public_key().public_bytes(_X962, _UNCOMPRESSED), b"a" * 16
    first, second = (encrypt(b"same", ua_public=ua_public, auth_secret=auth) for _ in range(2))
    assert first[:86] != second[:86] and first[86:] != second[86:]
    assert _decrypt(first, browser, auth) == _decrypt(second, browser, auth) == b"same"
    with pytest.raises(ValueError, match="too large"):
        encrypt(b"x" * 3001, ua_public=ua_public, auth_secret=auth)


# -- VAPID and the push services ---------------------------------------------------------------------


def test_the_vapid_key_is_made_once_privately_and_signs_for_the_push_service(tmp_path: Path) -> None:
    path = tmp_path / "web-push-key.pem"
    key = VapidKey.load_or_create(path, "mailto:ops@example.com")
    assert path.stat().st_mode & 0o777 == 0o600
    assert VapidKey.load_or_create(path, "mailto:ops@example.com").public == key.public
    header = key.authorization(ENDPOINT, now=1_000_000.0)
    token, k = header.removeprefix("vapid t=").split(", k=")
    assert b64url_decode(k) == key.public and len(key.public_b64) == 87
    head, claims, signature = token.split(".")
    assert json.loads(b64url_decode(head)) == {"typ": "JWT", "alg": "ES256"}
    assert json.loads(b64url_decode(claims)) == {"aud": "https://fcm.googleapis.com", "exp": 1_000_000 + 12 * 3600,
                                                 "sub": "mailto:ops@example.com"}  # fmt: skip
    raw = b64url_decode(signature)
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key.public)
    public.verify(der, f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))
    with pytest.raises(InvalidSignature):
        public.verify(der, f"{head}.x{claims}".encode(), ec.ECDSA(hashes.SHA256()))


def test_a_file_that_is_not_a_p256_key_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "web-push-key.pem"
    path.write_text("not a key")
    with pytest.raises(ValueError):
        VapidKey.load_or_create(path, "mailto:ops@example.com")


def test_only_the_known_push_services_are_contacted() -> None:
    for url in [ENDPOINT, "https://updates.push.services.mozilla.com/wpush/v2/x", "https://web.push.apple.com/x",
                "https://api.push.apple.com/x", "https://wns2-par02p.notify.windows.com/w/?token=x"]:  # fmt: skip
        assert is_push_service(url), url
    for url in ["http://fcm.googleapis.com/x", "https://fcm.googleapis.com:8443/x", "https://user@fcm.googleapis.com/x",
                "https://fcm.googleapis.com.evil.example/x", "https://push.apple.com/x", "https://169.254.169.254/x",
                "https://localhost/x", "https://evilnotify.windows.com/x", "https://[::1]/x", "not a url"]:  # fmt: skip
        assert not is_push_service(url), url


def test_web_push_config(tmp_path: Path) -> None:
    base = {"sandbox_facing": {"max_held_bytes_per_sandbox": 1024}}
    assert parse_config(base).web_push is None
    config = parse_config({**base, "web_push": {"contact": "mailto:ops@example.com"}})
    assert config.web_push == WebPushSettings(contact="mailto:ops@example.com")
    assert parse_config({**base, "web_push": {"contact": "https://example.com/ops"}}).web_push is not None
    for bad in ["ops@example.com", "mailto:nobody", "http://example.com", "mailto:a b@example.com"]:
        with pytest.raises(ConfigError, match="web_push.contact"):
            parse_config({**base, "web_push": {"contact": bad}})
    with pytest.raises(ConfigError, match="unknown key"):
        parse_config({**base, "web_push": {"contact": "mailto:ops@example.com", "subject": "x"}})


# -- routes and the notifier ---------------------------------------------------------------------------


class FakeSender:
    def __init__(self) -> None:
        self.sent: list[tuple[str, PushNotice, int, Urgency]] = []
        self.answer = Delivery.SENT

    async def __call__(self, _http: Any, _key: VapidKey, target: Target, payload: bytes, *, ttl_seconds: int,
                       urgency: Urgency) -> Delivery:  # fmt: skip
        self.sent.append((target.endpoint, PushNotice.model_validate_json(payload), ttl_seconds, urgency))
        return self.answer


def _subscription(endpoint: str = ENDPOINT) -> dict[str, Any]:
    browser = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(_X962, _UNCOMPRESSED)
    return {"endpoint": endpoint, "keys": {"p256dh": b64url(browser), "auth": b64url(b"a" * 16)}}


@pytest.fixture
async def push_env(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher) -> AsyncIterator[OperatorEnv]:
    config = replace(make_config(tmp_path), web_push=WebPushSettings(contact="mailto:ops@example.com"))
    async with make_operator_env(tmp_path, store, launcher, config=config) as env:
        await env.enroll()
        yield env


def _notifier(env: OperatorEnv) -> tuple[Notifier, FakeSender]:
    notifier = env.app.app.state.services.notifier
    sender = FakeSender()
    notifier._send = sender  # noqa: SLF001
    return notifier, sender


async def test_without_web_push_the_routes_say_so(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    client = operator_env.client
    assert (await client.get("/api/notifications")).json() == {"web_push": False, "public_key": None}
    refused = await client.put("/api/notifications/subscription", json=_subscription())
    assert refused.status_code == 409 and refused.json()["error"] == "web_push_not_configured"


async def test_routes_need_a_session(push_env: OperatorEnv) -> None:
    push_env.sign_out()
    routes = [("GET", "/api/notifications"), ("PUT", "/api/notifications/subscription"),
              ("DELETE", "/api/notifications/subscription"), ("POST", "/api/notifications/test")]  # fmt: skip
    for method, url in routes:
        assert (await push_env.client.request(method, url)).status_code == 401, url


async def test_a_subscription_is_bound_to_its_passkey(push_env: OperatorEnv) -> None:
    client, store = push_env.client, push_env.store
    status = (await client.get("/api/notifications")).json()
    assert status["web_push"] is True and len(status["public_key"]) == 87
    assert (await client.put("/api/notifications/subscription", json=_subscription())).status_code == 204
    elsewhere = await client.put("/api/notifications/subscription",
                                 json=_subscription("https://push.example.com/x"))  # fmt: skip
    assert elsewhere.status_code == 422 and elsewhere.json()["error"] == "unknown_push_service"
    malformed = await client.put("/api/notifications/subscription", json={"endpoint": ENDPOINT, "keys": {}})
    assert malformed.status_code == 422
    [saved] = await store.run(lambda s: s.push_subscriptions())
    assert saved.endpoint == ENDPOINT and saved.credential_id == push_env.authenticator.id

    # Another passkey cannot remove it; removing the passkey that made it does.
    phone = SoftAuthenticator()
    await push_env.enroll(phone, label="Phone")
    await client.request("DELETE", "/api/notifications/subscription", json={"endpoint": ENDPOINT})
    assert len(await store.run(lambda s: s.push_subscriptions())) == 1
    removed = await store.run(lambda s: s.remove_credential(saved.credential_id))
    assert removed and await store.run(lambda s: s.push_subscriptions()) == []


async def test_a_device_has_a_bounded_number_of_subscriptions(push_env: OperatorEnv) -> None:
    for i in range(8):
        body = _subscription(f"{ENDPOINT}-{i}")
        assert (await push_env.client.put("/api/notifications/subscription", json=body)).status_code == 204
    again = await push_env.client.put("/api/notifications/subscription", json=_subscription(f"{ENDPOINT}-0"))
    assert again.status_code == 204  # the same browser again replaces its own
    full = await push_env.client.put("/api/notifications/subscription", json=_subscription(f"{ENDPOINT}-8"))
    assert full.status_code == 409 and full.json()["error"] == "too_many_subscriptions"


async def test_the_test_notice_goes_to_this_passkeys_browsers(push_env: OperatorEnv) -> None:
    _, sender = _notifier(push_env)
    none = await push_env.client.post("/api/notifications/test")
    assert none.status_code == 502 and none.json()["error"] == "push_not_delivered"
    await push_env.client.put("/api/notifications/subscription", json=_subscription())
    assert (await push_env.client.post("/api/notifications/test")).status_code == 204
    [(endpoint, notice, ttl, urgency)] = sender.sent
    assert endpoint == ENDPOINT and notice.kind is NotificationKind.TEST and notice.sandbox is None
    assert (ttl, urgency) == (300, Urgency.HIGH)


async def _hook(env: OperatorEnv, session_id: str, seq: int, kind: HookEventKind, **fields: Any) -> None:
    before = (await env.store.run(lambda s: s.latest_seqs()))[1]
    env.runner.push_event(HookEventReport(type="hook_event", session_id=session_id, seq=seq, kind=kind,
                                          reported_at=utc_now(), **fields))  # fmt: skip
    for _ in range(200):
        if (await env.store.run(lambda s: s.latest_seqs()))[1] > before:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the hook event was not recorded")


async def test_the_notifier_sends_a_kind_and_a_place_never_content(push_env: OperatorEnv) -> None:
    notifier, sender = _notifier(push_env)
    clock = [1000.0]
    notifier._clock = lambda: clock[0]  # noqa: SLF001
    await push_env.client.put("/api/notifications/subscription", json=_subscription())
    await push_env.start_alpha()
    session_id = (await push_env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})).json()[
        "session_id"
    ]
    await notifier.poll()  # the starting point: nothing before it is sent
    assert sender.sent == []

    await _hook(push_env, session_id, 0, HookEventKind.PROMPT_SUBMITTED, payload={"prompt": "rm -rf secrets"})
    await _hook(push_env, session_id, 1, HookEventKind.WAITING_FOR_PERMISSION, payload={"message": "Bash: rm"})
    await _hook(push_env, session_id, 2, HookEventKind.SUBAGENT_FINISHED, harness_agent_id="sub-1")
    await _hook(push_env, session_id, 3, HookEventKind.TURN_FINISHED, harness_agent_id="sub-1", parent_agent_id="main")
    await _hook(push_env, session_id, 4, HookEventKind.TURN_FINISHED)
    await notifier.poll()
    kinds = [(n.kind, n.sandbox, n.session_id) for _, n, _, _ in sender.sent]
    assert kinds == [(NotificationKind.APPROVAL_NEEDED, "alpha", session_id),
                     (NotificationKind.TURN_FINISHED, "alpha", session_id)]  # fmt: skip
    assert [(ttl, urgency) for _, _, ttl, urgency in sender.sent] == [(3600, Urgency.HIGH), (3600, Urgency.NORMAL)]
    for _, notice, _, _ in sender.sent:  # the payload has these fields and nothing else
        assert set(notice.model_dump(exclude_none=True)) <= {"kind", "sandbox", "session_id", "at"}

    # The same thing again within REPEAT_SECONDS is not sent again; after it, it is.
    await _hook(push_env, session_id, 5, HookEventKind.TURN_FINISHED)
    await notifier.poll()
    assert len(sender.sent) == 2
    clock[0] += REPEAT_SECONDS
    await _hook(push_env, session_id, 6, HookEventKind.TURN_FINISHED)
    await notifier.poll()
    assert len(sender.sent) == 3

    # An exit-point approval and a security stop.
    operation = EgressOperation(kind="egress", host="example.com", port=443)
    now = utc_now()
    request = ApprovalRequest(request_id="a" * 32, sandbox="alpha", session_id=session_id, operation=operation,
                              operation_digest=approval_operation_digest(operation), created_at=now,
                              expires_at=now + timedelta(minutes=5), state=ApprovalState.PENDING)  # fmt: skip
    await push_env.store.run(lambda s: s.create_approval(request))
    clock[0] += REPEAT_SECONDS
    await push_env.supervisor.events.emit(sandbox="alpha", kind=SecurityEventKind.CREDENTIAL_REJECTED, summary="no")
    await push_env.supervisor.events.emit(sandbox="alpha", kind=SecurityEventKind.ACCESS_CUT_OFF, summary="frozen")
    await notifier.poll()
    assert [(n.kind, n.session_id) for _, n, _, _ in sender.sent[3:]] == [
        (NotificationKind.SECURITY_STOP, None), (NotificationKind.APPROVAL_NEEDED, session_id)]  # fmt: skip
    await notifier.poll()  # a still-pending approval is not sent again
    assert len(sender.sent) == 5


async def test_a_subscription_the_push_service_ended_is_forgotten(push_env: OperatorEnv) -> None:
    notifier, sender = _notifier(push_env)
    await push_env.client.put("/api/notifications/subscription", json=_subscription())
    sender.answer = Delivery.GONE
    sent = await notifier.deliver(PushNotice(kind=NotificationKind.TEST, at=utc_now()))
    assert sent == 0 and await push_env.store.run(lambda s: s.push_subscriptions()) == []


async def test_notices_beyond_the_rate_are_dropped(push_env: OperatorEnv) -> None:
    notifier, _ = _notifier(push_env)
    notifier._clock = lambda: 5000.0  # noqa: SLF001
    admitted = [notifier._admit(PushNotice(kind=NotificationKind.SECURITY_STOP, sandbox=f"s{i}", at=utc_now()))  # noqa: SLF001
                for i in range(40)]  # fmt: skip
    assert admitted.count(True) == 30


async def test_the_service_worker_is_served_at_the_root(operator_env: OperatorEnv) -> None:
    response = await operator_env.client.get("/sw.js")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/javascript")
    assert response.headers["cache-control"] == "no-cache"  # a new build's worker is picked up at once
    assert "notificationclick" in response.text and "content-security-policy" in response.headers
