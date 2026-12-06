"""Operator authentication: passkeys (WebAuthn, py_webauthn), server-side sessions and per-action step-up.

Who can authenticate
    Only a browser holding a passkey enrolled here. Nothing else is accepted:
    no sandbox session token (``gst_``), no ``Authorization`` header, no
    ``Tailscale-User-*`` or ``X-Forwarded-*`` identity header, no client
    certificate. The only credential this process reads is its own session
    cookie, and sessions exist only after a verified passkey ceremony.

Enrollment
    The first device (and recovery after losing every device) uses a one-time
    code printed on the server by ``python -m src.operator_app.enroll``: 24
    base32 characters (120 bits), valid 10 minutes, single use, stored only as
    SHA-256; making a new code voids the previous one. The code is consumed in
    the same transaction that stores the passkey and opens the session. More
    devices are added from a signed-in browser with a step-up for that action.

Ceremonies
    Every options call stores the SHA-256 of a fresh 32-byte challenge with its
    purpose (enroll, login, step_up, add_device), what it is bound to (the
    enrollment code, the action for step-up, the operator session for
    add-device), its owner (the operator session, or none) and a 5-minute
    expiry. Verification takes the challenge out of the table (single use)
    before verifying, then checks type, challenge, origin, RP ID hash, user
    presence and user verification (required) and the signature, and stores
    the new sign count; a sign count that does not increase (when the
    authenticator keeps one) is refused. Registration asks for a discoverable
    credential with user verification and no attestation; login sends no
    ``allowCredentials`` (nothing about enrolled devices leaks before login).

Sessions
    A cookie ``__Host-histarium-session`` (``Secure``, ``HttpOnly``,
    ``SameSite=Strict``, ``Path=/``, no ``Domain``) holding ``gos_`` + 32 random
    bytes; the store holds only its SHA-256, with idle and absolute expiry. At
    most 32 sessions are kept. Removing a device ends its sessions; logout and
    device removal close that session's open streams at once (``streams``).

Step-up, per action (review finding M2)
    Shutting down a sandbox whose access is cut off (it destroys the frozen
    container), resume access, approval-hold changes, approving an approval
    request and adding or removing a device each need a passkey
    assertion made for *that* action. The first request answers 403
    ``step_up_required`` with WebAuthn request options whose challenge is bound
    to the session, the action name and its parameters (``step_up_binding``);
    the browser asserts and repeats the same request with the assertion in the
    ``X-Histarium-Step-Up`` header (base64url JSON), and the assertion is checked
    and consumed in that request. There is no time window: an earlier
    assertion, or a sign-in, never authorizes a later action, so a copied
    cookie alone can do none of these things.

Rate limits never let anonymous traffic lock out a signed-in operator (review H1)
    Enrollment (code guessing) has its own failure budget (30 per minute).
    Login options and verification are not rate-limited (an assertion cannot be
    guessed); failures are audited, at most ``FAILURE_AUDITS_PER_MINUTE`` lines
    per minute. Each operator session has its own budgets for step-up and
    add-device challenges (``SESSION_CHALLENGES_PER_MINUTE``) and failures
    (``SESSION_FAILURES_PER_MINUTE``). Outstanding challenges are capped per
    purpose and owner, so anonymous login challenges never evict a session's.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from shared_data.operator_api import DeviceStart, EnrollmentStart, OperatorDevice, OperatorStatus
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from ..clock import utc_now
from ..config import OperatorSettings
from ..security.rate_limit import SlidingWindowRateLimiter
from ..store import AsyncStore, OperatorCredential, OperatorSessionRecord, Store, StoreError
from .audit import OperatorAudit

logger = logging.getLogger(__name__)

SESSION_COOKIE = "__Host-histarium-session"
SESSION_PREFIX = "gos_"
STEP_UP_HEADER = "x-histarium-step-up"
STEP_UP_HEADER_MAX = 16 * 1024
CHALLENGE_TTL = timedelta(minutes=5)
ENROLLMENT_TTL = timedelta(minutes=10)
TOUCH_INTERVAL = timedelta(seconds=30)
CEREMONY_TIMEOUT_MS = 120_000
ENROLL_FAILURES_PER_MINUTE = 30
SESSION_CHALLENGES_PER_MINUTE = 20
SESSION_FAILURES_PER_MINUTE = 10
FAILURE_AUDITS_PER_MINUTE = 60
ANONYMOUS = ""
CHALLENGES_KEPT = {"enroll": 16, "login": 256, "step_up": 8, "add_device": 4}  # per purpose and owner
CODE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


class Purpose(StrEnum):
    ENROLL = "enroll"
    LOGIN = "login"
    STEP_UP = "step_up"
    ADD_DEVICE = "add_device"


class AuthError(Exception):
    """An authentication request failed. ``code`` and ``status`` go to the client; ``detail`` only to the audit log."""

    def __init__(self, code: str, status: int, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.status = status
        self.detail = detail


@dataclass(frozen=True)
class OperatorSession:
    token_hash: str
    record: OperatorSessionRecord


@dataclass(frozen=True)
class StepUpAction:
    """What a step-up assertion authorizes: one action with its exact parameters."""

    name: str
    params: dict[str, Any]
    description: str  # shown in the browser's confirmation dialog


def sha256_hex(value: str | bytes) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def step_up_binding(session: OperatorSession, action: StepUpAction) -> str:
    """The value a step-up challenge is bound to: this session, this action, these parameters."""
    material = {"session": session.token_hash, "action": action.name, "params": action.params}
    return sha256_hex(json.dumps(material, sort_keys=True, separators=(",", ":"), default=str))


def new_enrollment_code() -> str:
    """24 base32 characters (120 bits) in groups of four, e.g. ``ABCD-EFGH-...``."""
    chars = "".join(secrets.choice(CODE_ALPHABET) for _ in range(24))
    return "-".join(chars[i : i + 4] for i in range(0, 24, 4))


def normalize_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch not in "- ")


def create_enrollment_code(store: Store, *, now: datetime | None = None) -> tuple[str, datetime]:
    """Make a one-time enrollment code (voids any earlier one). Returns ``(code, expires_at)``."""
    at = now or utc_now()
    code = new_enrollment_code()
    expires_at = at + ENROLLMENT_TTL
    store.create_enrollment_code(sha256_hex(normalize_code(code)), at=at, expires_at=expires_at)
    return code, expires_at


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def decode_step_up_header(value: str | None) -> dict[str, Any] | None:
    """The browser's assertion from ``X-Histarium-Step-Up`` (base64url JSON); None if absent or malformed."""
    if not value or len(value) > STEP_UP_HEADER_MAX:
        return None
    try:
        parsed = json.loads(_b64url_decode(value.strip()))
    except (ValueError, binascii.Error):
        return None
    return parsed if isinstance(parsed, dict) else None


def _client_challenge(credential: dict[str, Any]) -> bytes:
    """The challenge the browser signed over, read from ``clientDataJSON`` (verified again by py_webauthn)."""
    try:
        response = credential["response"]
        client_data = json.loads(_b64url_decode(response["clientDataJSON"]))
        return _b64url_decode(client_data["challenge"])
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise AuthError("auth_failed", 400, f"malformed credential: {type(exc).__name__}") from None


class StreamRegistry:
    """Open operator streams (live SSE, terminal WebSockets) by session, closed when the session ends (L3)."""

    def __init__(self) -> None:
        self._items: dict[int, tuple[str, str, Callable[[], None]]] = {}
        self._next = 0

    def register(self, session: OperatorSession, close: Callable[[], None]) -> int:
        self._next += 1
        self._items[self._next] = (session.token_hash, session.record.credential_id, close)
        return self._next

    def unregister(self, handle: int) -> None:
        self._items.pop(handle, None)

    def _close(self, match: Callable[[str, str], bool]) -> int:
        closed = 0
        for handle, (token_hash, credential_id, close) in list(self._items.items()):
            if match(token_hash, credential_id):
                self._items.pop(handle, None)
                try:
                    close()
                    closed += 1
                except Exception:
                    logger.exception("closing an operator stream failed")
        return closed

    def close_session(self, token_hash: str) -> int:
        return self._close(lambda t, _c: t == token_hash)

    def close_device(self, credential_id: str) -> int:
        return self._close(lambda _t, c: c == credential_id)

    def __len__(self) -> int:
        return len(self._items)


class OperatorAuth:
    def __init__(self, settings: OperatorSettings, store: AsyncStore, audit: OperatorAudit) -> None:
        self.settings = settings
        self.store = store
        self.audit = audit
        self.streams = StreamRegistry()
        self._enroll_failures = SlidingWindowRateLimiter(limit=ENROLL_FAILURES_PER_MINUTE, window_seconds=60)
        self._session_challenges = SlidingWindowRateLimiter(limit=SESSION_CHALLENGES_PER_MINUTE, window_seconds=60)
        self._session_failures = SlidingWindowRateLimiter(limit=SESSION_FAILURES_PER_MINUTE, window_seconds=60)
        self._failure_audits = SlidingWindowRateLimiter(limit=FAILURE_AUDITS_PER_MINUTE, window_seconds=60)
        self.unaudited_failures = 0
        self._idle = timedelta(minutes=settings.session_idle_minutes)
        self._absolute = timedelta(hours=settings.session_absolute_hours)

    # -- sessions -------------------------------------------------------------

    async def authenticate(self, token: str | None, *, touch: bool = True) -> OperatorSession | None:
        """The session for a cookie value, or None. Expired sessions are deleted."""
        if not token or not token.startswith(SESSION_PREFIX) or len(token) > 128:
            return None
        token_hash = sha256_hex(token)
        record = await self.store.run(lambda s: s.get_operator_session(token_hash))
        if record is None:
            return None
        now = utc_now()
        if now >= record.expires_at or now - record.last_seen_at >= self._idle:
            try:
                await self.store.run(lambda s: s.delete_operator_session(token_hash))
            except Exception:  # still refused; the row is removed later
                logger.exception("could not delete an expired operator session")
            self.streams.close_session(token_hash)
            return None
        if touch and now - record.last_seen_at >= TOUCH_INTERVAL:
            try:  # best effort: a full or locked store must not lock the operator out (and out of the stop button)
                await self.store.run(lambda s: s.touch_operator_session(token_hash, at=now))
            except Exception:
                logger.exception("could not record operator session activity")
        return OperatorSession(token_hash, record)

    async def _open_session(self, credential_id: str) -> tuple[str, OperatorSessionRecord]:
        token = SESSION_PREFIX + secrets.token_urlsafe(32)
        now = utc_now()
        record = OperatorSessionRecord(
            session_hash=sha256_hex(token), credential_id=credential_id, created_at=now, last_seen_at=now,
            expires_at=now + self._absolute,
        )  # fmt: skip
        return token, record

    @property
    def cookie_max_age(self) -> int:
        return int(self._absolute.total_seconds())

    async def logout(self, session: OperatorSession) -> None:
        await self.store.run(lambda s: s.delete_operator_session(session.token_hash))
        self.streams.close_session(session.token_hash)
        self.audit.record("logout", device=session.record.credential_id)

    async def status(self, session: OperatorSession | None) -> OperatorStatus:
        devices = await self.store.run(lambda s: s.list_credentials())
        newest = max(devices, key=lambda c: c.created_at) if devices and session is not None else None
        return OperatorStatus(
            enrolled=bool(devices),
            authenticated=session is not None,
            session_expires_at=session.record.expires_at if session else None,
            newest_device=_device(newest) if newest is not None else None,
            rp_id=self.settings.rp_id,
        )

    # -- challenges and failures -----------------------------------------------

    def _audit_failure(self, action: str, error: AuthError, **fields: object) -> None:
        if self._failure_audits.exceeded("failures"):
            self.unaudited_failures += 1
            return
        self._failure_audits.allow_sync("failures")
        self.audit.record(f"{action}_failed", code=error.code, detail=error.detail[:300], **fields)

    async def _new_challenge(self, purpose: Purpose, bound_to: str, *, owner: str = ANONYMOUS) -> bytes:
        challenge = secrets.token_bytes(32)
        now = utc_now()
        keep = CHALLENGES_KEPT[purpose.value]
        await self.store.run(
            lambda s: s.create_challenge(sha256_hex(challenge), purpose=purpose.value, bound_to=bound_to, owner=owner,
                                         at=now, expires_at=now + CHALLENGE_TTL, keep=keep)  # fmt: skip
        )
        return challenge

    async def _session_challenge(self, session: OperatorSession, purpose: Purpose, bound_to: str) -> bytes:
        if not await self._session_challenges.allow(session.token_hash):
            raise AuthError("rate_limited", 429, "too many ceremonies started in this session")
        return await self._new_challenge(purpose, bound_to, owner=session.token_hash)

    async def _session_failed(self, session: OperatorSession, action: str, error: AuthError) -> AuthError:
        await self._session_failures.allow(session.token_hash)
        self._audit_failure(action, error, device=session.record.credential_id)
        return error

    def _check_session_failures(self, session: OperatorSession) -> None:
        if self._session_failures.exceeded(session.token_hash):
            raise AuthError("rate_limited", 429, "too many failed confirmations in this session")

    async def _take_challenge(self, credential: dict[str, Any], purpose: Purpose) -> tuple[bytes, str]:
        challenge = _client_challenge(credential)
        record = await self.store.run(
            lambda s: s.consume_challenge(sha256_hex(challenge), purpose=purpose.value, now=utc_now())
        )
        if record is None:
            raise AuthError("auth_failed", 400, "unknown, used or expired challenge")
        return challenge, record.bound_to

    def _registration_options(self, challenge: bytes, user_handle: bytes, existing: list[OperatorCredential]) -> str:
        options = generate_registration_options(
            rp_id=self.settings.rp_id,
            rp_name=self.settings.rp_name,
            user_name="operator",
            user_id=user_handle,
            user_display_name="Histarium operator",
            challenge=challenge,
            timeout=CEREMONY_TIMEOUT_MS,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=_b64url_decode(c.credential_id)) for c in existing],
        )
        return options_to_json(options)

    def _authentication_options(self, challenge: bytes) -> str:
        options = generate_authentication_options(
            rp_id=self.settings.rp_id, challenge=challenge, timeout=CEREMONY_TIMEOUT_MS,
            user_verification=UserVerificationRequirement.REQUIRED,
        )  # fmt: skip
        return options_to_json(options)

    def _verify_registration(self, credential: dict[str, Any], challenge: bytes, label: str) -> OperatorCredential:
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self.settings.rp_id,
                expected_origin=self.settings.origin,
                require_user_verification=True,
            )
        except Exception as exc:  # noqa: BLE001 - py_webauthn raises several types; all mean "refused"
            raise AuthError("auth_failed", 400, f"registration refused: {exc}") from None
        return OperatorCredential(
            credential_id=bytes_to_base64url(verified.credential_id), public_key=verified.credential_public_key,
            sign_count=verified.sign_count, label=label, created_at=utc_now(),
        )  # fmt: skip

    async def _verify_assertion(self, credential: dict[str, Any], challenge: bytes) -> OperatorCredential:
        raw_id = credential.get("rawId") or credential.get("id")
        if not isinstance(raw_id, str) or len(raw_id) > 1366:
            raise AuthError("auth_failed", 400, "credential id missing")
        stored = await self.store.run(lambda s: s.get_credential(raw_id))
        if stored is None:
            raise AuthError("auth_failed", 401, "unknown credential")
        try:
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self.settings.rp_id,
                expected_origin=self.settings.origin,
                credential_public_key=stored.public_key,
                credential_current_sign_count=stored.sign_count,
                require_user_verification=True,
            )
        except Exception as exc:  # noqa: BLE001
            raise AuthError("auth_failed", 401, f"assertion refused: {exc}") from None
        used = await self.store.run(
            lambda s: s.record_credential_use(stored.credential_id, sign_count=verified.new_sign_count, at=utc_now())
        )
        if not used:
            raise AuthError("auth_failed", 401, "sign count did not increase")
        return stored

    # -- enrollment (first device / recovery) ------------------------------------

    def _check_enroll_rate(self) -> None:
        if self._enroll_failures.exceeded("enroll"):
            raise AuthError("rate_limited", 429, "too many failed enrollment attempts")

    async def _enroll_failed(self, error: AuthError) -> AuthError:
        await self._enroll_failures.allow("enroll")
        self._audit_failure("enroll", error)
        return error

    async def enrollment_options(self, body: EnrollmentStart) -> str:
        self._check_enroll_rate()
        code_hash = sha256_hex(normalize_code(body.code))
        if not await self.store.run(lambda s: s.enrollment_code_valid(code_hash, now=utc_now())):
            raise await self._enroll_failed(AuthError("invalid_code", 403, "unknown, used or expired code"))
        bound = json.dumps({"code": code_hash, "label": body.label})
        challenge = await self._new_challenge(Purpose.ENROLL, bound)
        handle = await self.store.run(lambda s: s.operator_user_handle())
        existing = await self.store.run(lambda s: s.list_credentials())
        return self._registration_options(challenge, handle, existing)

    async def enrollment_verify(self, credential: dict[str, Any]) -> str:
        """Returns the new session's cookie value."""
        self._check_enroll_rate()
        try:
            challenge, bound = await self._take_challenge(credential, Purpose.ENROLL)
            binding = json.loads(bound)
            new = self._verify_registration(credential, challenge, binding["label"])
            token, session = await self._open_session(new.credential_id)
            try:
                ok = await self.store.run(lambda s: s.enroll_with_code(binding["code"], new, session, now=utc_now()))
            except StoreError:
                raise AuthError("already_enrolled", 409, "credential already enrolled") from None
            if not ok:
                raise AuthError("invalid_code", 403, "code was used or expired during the ceremony")
        except AuthError as exc:
            raise await self._enroll_failed(exc) from None
        self.audit.record("device_enrolled", device=new.credential_id, label=new.label, via="enrollment_code")
        logger.warning("operator passkey %r enrolled with an enrollment code", new.label)
        return token

    # -- login --------------------------------------------------------------------

    async def login_options(self) -> str:
        return self._authentication_options(await self._new_challenge(Purpose.LOGIN, ""))

    async def login_verify(self, credential: dict[str, Any]) -> str:
        try:
            challenge, _bound = await self._take_challenge(credential, Purpose.LOGIN)
            stored = await self._verify_assertion(credential, challenge)
        except AuthError as exc:
            self._audit_failure("login", exc)
            raise
        token, session = await self._open_session(stored.credential_id)
        await self.store.run(lambda s: s.create_operator_session(session))
        self.audit.record("login", device=stored.credential_id)
        return token

    # -- per-action step-up ------------------------------------------------------------

    async def step_up_options(self, session: OperatorSession, action: StepUpAction) -> dict[str, Any]:
        """WebAuthn request options whose challenge authorizes exactly *action* in *session*."""
        self._check_session_failures(session)
        challenge = await self._session_challenge(session, Purpose.STEP_UP, step_up_binding(session, action))
        options: dict[str, Any] = json.loads(self._authentication_options(challenge))
        return options

    async def verify_step_up(
        self, session: OperatorSession, action: StepUpAction, credential: dict[str, Any]
    ) -> OperatorCredential:
        """Check and consume an assertion made for *action*; raises ``AuthError`` (403 ``step_up_failed``)."""
        self._check_session_failures(session)
        try:
            challenge, bound = await self._take_challenge(credential, Purpose.STEP_UP)
            if bound != step_up_binding(session, action):
                raise AuthError("step_up_failed", 403, "the assertion was made for another action or session")
            stored = await self._verify_assertion(credential, challenge)
        except AuthError as exc:
            failed = AuthError("step_up_failed", 403, exc.detail) if exc.code == "auth_failed" else exc
            raise await self._session_failed(session, "step_up", failed) from None
        self.audit.record("step_up", step_up_action=action.name, device=stored.credential_id)
        return stored

    # -- more devices -----------------------------------------------------------------

    async def device_options(self, session: OperatorSession, body: DeviceStart) -> str:
        """Registration options (the route has already checked a step-up for adding this device)."""
        self._check_session_failures(session)
        bound = json.dumps({"session": session.token_hash, "label": body.label})
        challenge = await self._session_challenge(session, Purpose.ADD_DEVICE, bound)
        handle = await self.store.run(lambda s: s.operator_user_handle())
        existing = await self.store.run(lambda s: s.list_credentials())
        return self._registration_options(challenge, handle, existing)

    async def device_verify(self, session: OperatorSession, credential: dict[str, Any]) -> OperatorDevice:
        self._check_session_failures(session)
        try:
            challenge, bound = await self._take_challenge(credential, Purpose.ADD_DEVICE)
            binding = json.loads(bound)
            if binding.get("session") != session.token_hash:
                raise AuthError("auth_failed", 400, "challenge belongs to another session")
            new = self._verify_registration(credential, challenge, binding["label"])
            if not await self.store.run(lambda s: s.add_credential(new)):
                raise AuthError("already_enrolled", 409, "credential already enrolled")
        except AuthError as exc:
            raise await self._session_failed(session, "add_device", exc) from None
        self.audit.record("device_enrolled", device=new.credential_id, label=new.label,
                          by=session.record.credential_id)  # fmt: skip
        logger.warning("operator passkey %r added from a signed-in session", new.label)
        return _device(new)

    async def devices(self) -> list[OperatorDevice]:
        return [_device(c) for c in await self.store.run(lambda s: s.list_credentials())]

    async def remove_device(self, session: OperatorSession, device_id: str) -> bool:
        removed = await self.store.run(lambda s: s.remove_credential(device_id))
        if removed:
            self.streams.close_device(device_id)
            self.audit.record("device_removed", device=device_id, by=session.record.credential_id)
        return removed


def _device(credential: OperatorCredential) -> OperatorDevice:
    return OperatorDevice(
        device_id=credential.credential_id, label=credential.label, created_at=credential.created_at,
        last_used_at=credential.last_used_at,
    )  # fmt: skip
