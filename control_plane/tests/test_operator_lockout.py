"""Anonymous traffic cannot lock out the operator, a copied cookie cannot ride a step-up, and streams end with
their session (review findings H1 part 2, M2 and L3)."""

from __future__ import annotations

import asyncio
import time

import httpx
from conftest import OPERATOR_HEADERS, OPERATOR_ORIGIN, OperatorEnv, step_up_header
from soft_authenticator import SoftAuthenticator

from src.operator_app.auth import SESSION_COOKIE
from src.operator_app.live import live_updates


def _anonymous(env: OperatorEnv) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=env.app), base_url=OPERATOR_ORIGIN,
                             headers=OPERATOR_HEADERS)  # fmt: skip


async def test_anonymous_failures_do_not_block_login_or_step_up(operator_env: OperatorEnv) -> None:
    env = operator_env
    await env.enroll()
    await env.start_alpha()
    async with _anonymous(env) as attacker:
        for _ in range(40):
            await attacker.post("/api/auth/enroll/options", json={"code": "A" * 24, "label": "x"})
        for _ in range(100):
            assert (await attacker.post("/api/auth/login/options")).status_code == 200
            await attacker.post("/api/auth/login/verify", json={"response": {"clientDataJSON": "e30"}})
    assert (await env.client.post("/api/sandboxes/alpha/security-stop", json={})).status_code == 200
    shut = await env.confirmed("POST", "/api/sandboxes/alpha/stop")
    assert shut.status_code == 200, shut.text
    env.sign_out()
    assert (await env.login()).status_code == 200


async def test_anonymous_challenges_never_evict_a_sessions_step_up(operator_env: OperatorEnv) -> None:
    env = operator_env
    await env.enroll()
    hold = "/api/settings/approval-holds/egress"
    asked = (await env.client.put(hold, json={"enabled": True})).json()
    async with _anonymous(env) as attacker:
        for _ in range(300):  # more than every challenge pool
            await attacker.post("/api/auth/login/options")
    header = {"X-Histarium-Step-Up": step_up_header(env.authenticator.get(asked["step_up"]["options"]))}
    assert (await env.client.put(hold, json={"enabled": True}, headers=header)).status_code == 200


async def test_one_sessions_failures_do_not_limit_another_session(operator_env: OperatorEnv) -> None:
    env = operator_env
    await env.enroll()
    other = env.token
    assert (await env.login()).status_code == 200
    mine = env.token
    env.sign_in(other or "")
    for _ in range(12):  # exhaust the other session's failure budget with bad assertions
        await env.client.put("/api/settings/approval-holds/egress", json={"enabled": True},
                             headers={"X-Histarium-Step-Up": step_up_header({"response": {"clientDataJSON": "e30"}})})
    env.sign_in(mine or "")
    confirmed = await env.confirmed("PUT", "/api/settings/approval-holds/egress", json={"enabled": True})
    assert confirmed.status_code == 200


async def test_a_copied_cookie_cannot_ride_the_operators_step_up(operator_env: OperatorEnv) -> None:
    env = operator_env
    await env.enroll()
    thief = httpx.AsyncClient(transport=httpx.ASGITransport(app=env.app), base_url=OPERATOR_ORIGIN,
                              headers={**OPERATOR_HEADERS, "Cookie": f"{SESSION_COOKIE}={env.token}"})  # fmt: skip
    status = (await thief.get("/api/auth/status")).json()
    assert "step_up_valid_until" not in status
    # The real operator confirms something with the passkey.
    confirmed = await env.confirmed("PUT", "/api/settings/approval-holds/egress", json={"enabled": False})
    assert confirmed.status_code == 200
    # The thief, holding only the cookie, still cannot add a device, change holds or approve.
    thief_key = SoftAuthenticator()
    options = await thief.post("/api/auth/devices/options", json={"label": "thief"})
    assert options.status_code == 403 and options.json()["error"] == "step_up_required"
    own_assertion = step_up_header(thief_key.get(options.json()["step_up"]["options"]))  # not an enrolled key
    forged = await thief.post("/api/auth/devices/options", json={"label": "thief"},
                              headers={"X-Histarium-Step-Up": own_assertion})  # fmt: skip
    assert forged.status_code == 403
    verify = await thief.post("/api/auth/devices/verify", json=thief_key.create({
        "challenge": "AAAA", "rp": {"id": "localhost", "name": "Histarium"},
        "user": {"id": "AAAA", "name": "operator", "displayName": "x"}, "pubKeyCredParams": [{"type": "public-key",
        "alg": -7}]}))  # fmt: skip
    assert verify.status_code in (400, 401, 403)
    assert (await thief.put("/api/settings/approval-holds/egress", json={"enabled": True})).status_code == 403
    assert len((await env.client.get("/api/auth/devices")).json()) == 1
    await thief.aclose()


async def test_logout_closes_the_sessions_streams_at_once(operator_env: OperatorEnv) -> None:
    env = operator_env
    await env.enroll()
    services = env.app.app.state.services
    session = await services.auth.authenticate(env.token)
    ended = asyncio.Event()
    services.auth.streams.register(session, ended.set)
    stream = live_updates(services, env.token, (0, 0), ended=ended)
    assert (await anext(stream)).startswith("retry:")
    started = time.monotonic()
    assert (await env.client.post("/api/auth/logout")).status_code == 204
    assert ended.is_set()
    async for _chunk in stream:  # the generator ends without waiting for the 15 s re-check
        pass
    assert time.monotonic() - started < 2.0
    assert len(services.auth.streams) == 0


async def test_removing_a_device_closes_its_streams(operator_env: OperatorEnv) -> None:
    env = operator_env
    await env.enroll()
    phone = SoftAuthenticator()
    options = await env.confirmed("POST", "/api/auth/devices/options", json={"label": "Phone"})
    assert (await env.client.post("/api/auth/devices/verify", json=phone.create(options.json()))).status_code == 201
    async with _anonymous(env) as browser:  # the phone signs in from its own browser
        opts = await browser.post("/api/auth/login/options")
        login = await browser.post("/api/auth/login/verify", json=phone.get(opts.json()))
        phone_token = login.cookies.get(SESSION_COOKIE) or login.headers["set-cookie"].split(";")[0].split("=", 1)[1]
    services = env.app.app.state.services
    phone_session = await services.auth.authenticate(phone_token)
    assert phone_session is not None
    closed = asyncio.Event()
    services.auth.streams.register(phone_session, closed.set)
    removed = await env.confirmed("DELETE", f"/api/auth/devices/{phone.id}")
    assert removed.status_code == 204 and closed.is_set()
