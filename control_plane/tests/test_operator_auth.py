"""Operator authentication: enrollment codes, passkey login, cookie flags, CSRF/Origin/Host, step-up, devices."""

from __future__ import annotations

from datetime import timedelta

from conftest import OPERATOR_ORIGIN, OperatorEnv, session_cookie, step_up_header
from shared_data.launcher import LauncherAction, SandboxState
from soft_authenticator import SoftAuthenticator

from src.clock import utc_now
from src.operator_app.auth import SESSION_COOKIE, create_enrollment_code, normalize_code, sha256_hex
from src.tokens import mint_session_token


async def test_status_before_enrollment(operator_env: OperatorEnv) -> None:
    response = await operator_env.client.get("/api/auth/status")
    assert response.json() == {
        "enrolled": False, "authenticated": False, "session_expires_at": None, "newest_device": None,
        "rp_id": "localhost",
    }  # fmt: skip


async def test_enrollment_sets_a_strict_host_cookie(operator_env: OperatorEnv) -> None:
    code = await operator_env.new_code()
    options = await operator_env.client.post("/api/auth/enroll/options", json={"code": code, "label": "Mac"})
    assert options.status_code == 200
    body = options.json()
    assert body["rp"] == {"id": "localhost", "name": "Histarium"}
    assert body["authenticatorSelection"]["userVerification"] == "required"
    assert body["authenticatorSelection"]["residentKey"] == "required"
    verify = await operator_env.client.post("/api/auth/enroll/verify", json=operator_env.authenticator.create(body))
    assert verify.status_code == 200 and verify.json()["authenticated"] is True
    [cookie] = [c for c in verify.headers.get_list("set-cookie") if c.startswith(SESSION_COOKIE + "=")]
    attributes = {part.strip().split("=")[0].lower() for part in cookie.split(";")[1:]}
    assert {"secure", "httponly", "samesite", "path", "max-age"} <= attributes and "domain" not in attributes
    assert "SameSite=strict" in cookie and "Path=/" in cookie
    assert session_cookie(verify).startswith("gos_")
    operator_env.sign_in(session_cookie(verify))
    assert (await operator_env.client.get("/api/sandboxes")).status_code == 200


async def test_enrollment_code_is_single_use_hashed_and_expires(operator_env: OperatorEnv) -> None:
    code = await operator_env.new_code()
    await operator_env.client.post("/api/auth/enroll/options", json={"code": code, "label": "A"})
    raw = operator_env.store.path.read_bytes()
    assert normalize_code(code).encode() not in raw and code.encode() not in raw
    options = await operator_env.client.post("/api/auth/enroll/options", json={"code": code, "label": "A"})
    await operator_env.client.post("/api/auth/enroll/verify", json=operator_env.authenticator.create(options.json()))
    again = await operator_env.client.post("/api/auth/enroll/options", json={"code": code, "label": "B"})
    assert again.status_code == 403 and again.json() == {"error": "invalid_code"}
    # Expired
    old, _ = await operator_env.store.run(lambda s: create_enrollment_code(s, now=utc_now() - timedelta(minutes=11)))
    expired = await operator_env.client.post("/api/auth/enroll/options", json={"code": old, "label": "C"})
    assert expired.status_code == 403
    # A new code voids the previous one
    first = await operator_env.new_code()
    await operator_env.new_code()
    voided = await operator_env.client.post("/api/auth/enroll/options", json={"code": first, "label": "D"})
    assert voided.status_code == 403


async def test_code_spent_during_the_ceremony_is_refused(operator_env: OperatorEnv) -> None:
    code = await operator_env.new_code()
    one = await operator_env.client.post("/api/auth/enroll/options", json={"code": code, "label": "A"})
    two = await operator_env.client.post("/api/auth/enroll/options", json={"code": code, "label": "B"})
    other = SoftAuthenticator()
    ok = await operator_env.client.post("/api/auth/enroll/verify", json=operator_env.authenticator.create(one.json()))
    assert ok.status_code == 200
    late = await operator_env.client.post("/api/auth/enroll/verify", json=other.create(two.json()))
    assert late.status_code == 403
    assert len(await operator_env.store.run(lambda s: s.list_credentials())) == 1


async def test_login_logout_and_replay(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    logout = await operator_env.client.post("/api/auth/logout")
    assert logout.status_code == 204 and SESSION_COOKIE in logout.headers["set-cookie"]
    assert (await operator_env.client.get("/api/sandboxes")).status_code == 401  # old cookie is dead
    operator_env.sign_out()
    options = await operator_env.client.post("/api/auth/login/options")
    assert options.json().get("allowCredentials", []) == []  # nothing about devices before login
    assertion = operator_env.authenticator.get(options.json())
    login = await operator_env.client.post("/api/auth/login/verify", json=assertion)
    assert login.status_code == 200
    replay = await operator_env.client.post("/api/auth/login/verify", json=assertion)
    assert replay.status_code == 400  # the challenge was used
    operator_env.sign_in(session_cookie(login))
    assert (await operator_env.client.get("/api/auth/status")).json()["authenticated"] is True


async def test_login_refuses_bad_origin_unknown_key_missing_uv_and_counter_rollback(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    operator_env.sign_out()
    client, auth = operator_env.client, operator_env.authenticator
    options = (await client.post("/api/auth/login/options")).json()
    evil = auth.get(options, origin="http://evil.test")
    assert (await client.post("/api/auth/login/verify", json=evil)).status_code == 401
    options = (await client.post("/api/auth/login/options")).json()
    stranger = SoftAuthenticator()
    assert (await client.post("/api/auth/login/verify", json=stranger.get(options))).status_code == 401
    options = (await client.post("/api/auth/login/options")).json()
    assert (await client.post("/api/auth/login/verify", json=auth.get(options, uv=False))).status_code == 401
    options = (await client.post("/api/auth/login/options")).json()
    assert (await client.post("/api/auth/login/verify", json=auth.get(options, rp_id="evil.test"))).status_code == 401
    assert (await operator_env.login()).status_code == 200
    auth.sign_count = 0  # a cloned authenticator replays an old counter
    assert (await operator_env.login()).status_code == 401


async def test_sandbox_credentials_and_forwarded_identity_never_authenticate(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    operator_env.sign_out()
    token = mint_session_token()
    attempts = [
        {"Authorization": f"Bearer {token}"},
        {"x-api-key": token},
        {"Proxy-Authorization": f"Bearer {token}"},
        {"Tailscale-User-Login": "operator@example.com", "Tailscale-User-Name": "Operator"},
        {"X-Forwarded-User": "operator", "X-Forwarded-For": "100.64.0.1", "X-Remote-User": "operator"},
        {"Cookie": f"{SESSION_COOKIE}={token}"},
        {"Cookie": f"{SESSION_COOKIE}=gos_forged"},
    ]
    for headers in attempts:
        response = await operator_env.client.get("/api/sandboxes", headers=headers)
        assert response.status_code == 401, headers


async def test_csrf_origin_and_host_checks(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    client = operator_env.client
    bare = {"Cookie": client.headers["Cookie"]}
    url = "/api/sandboxes/alpha/stop"
    no_header = await client.post(url, headers={"X-Histarium-CSRF": ""})
    assert no_header.status_code == 403 and no_header.json() == {"error": "csrf_header_missing"}
    wrong_origin = await client.post(url, headers={"Origin": "http://evil.test"})
    assert wrong_origin.status_code == 403 and wrong_origin.json() == {"error": "bad_origin"}
    import httpx

    async with httpx.AsyncClient(transport=client._transport, base_url=OPERATOR_ORIGIN) as raw:  # noqa: SLF001
        missing = await raw.post(url, headers={**bare, "X-Histarium-CSRF": "1"})
        assert missing.status_code == 403 and missing.json() == {"error": "bad_origin"}
        rebinding = await raw.get("/api/auth/status", headers={"Host": "attacker.example:8090"})
        assert rebinding.status_code == 421
        assert (await raw.get("/health", headers={"Host": "127.0.0.1:8090"})).status_code == 200
    cross = await client.post(url, headers={"Sec-Fetch-Site": "cross-site"})
    assert cross.status_code == 403 and cross.json() == {"error": "cross_site"}
    # Login options are state-changing too (login CSRF).
    assert (await client.post("/api/auth/login/options", headers={"Origin": "null"})).status_code == 403
    # Bodies must be JSON (no form posts).
    form = await client.post("/api/sandboxes/alpha/sessions", content=b"harness=claude-code",
                             headers={"Content-Type": "application/x-www-form-urlencoded"})  # fmt: skip
    assert form.status_code == 415


async def test_step_up_is_required_for_sensitive_actions(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()  # signing in is not a step-up for anything
    await operator_env.start_alpha()
    client = operator_env.client
    assert (await client.put("/api/settings/approval-holds/egress", json={"enabled": True})).status_code == 403
    assert (await client.post("/api/auth/devices/options", json={"label": "Phone"})).status_code == 403
    nothing = await client.post("/api/sandboxes/alpha/resume")  # not frozen: nothing to confirm
    assert nothing.status_code == 409 and nothing.json()["error"] == "not_frozen"
    # The emergency freeze needs no step-up.
    freeze = await client.post("/api/sandboxes/alpha/security-stop")
    assert freeze.status_code == 200 and freeze.json()["process_stop"]["action"] == "freeze"
    # Resume needs a step-up, and nothing happens without it.
    asked = await client.post("/api/sandboxes/alpha/resume")
    assert asked.status_code == 403 and asked.json()["error"] == "step_up_required"
    assert LauncherAction.THAW not in [a for a, _ in operator_env.launcher.calls]
    assert (await client.get("/api/sandboxes/alpha")).json()["access"] == "suspended"
    # Shutting down a frozen sandbox destroys the frozen container: step-up.
    shut = await client.post("/api/sandboxes/alpha/stop")
    assert shut.status_code == 403 and shut.json()["error"] == "step_up_required"
    assert shut.json()["step_up"]["action"] == ("Shut down alpha and destroy its frozen container (it cannot be "
                                                "resumed afterwards)")  # fmt: skip
    assert shut.json()["step_up"]["options"]["userVerification"] == "required"
    assert operator_env.launcher.states["alpha"] is SandboxState.FROZEN  # nothing happened yet
    shut = await operator_env.confirmed("POST", "/api/sandboxes/alpha/stop")
    assert shut.status_code == 200, shut.text
    result = shut.json()
    assert result["process_stop"]["action"] == "stop" and result["process_stop"]["confirmed"] is True
    assert result["process_stop"]["observed_state"] in ("stopped", "absent")
    # The sandbox stays cut off: Start needs a step-up after a security stop.
    summary = (await client.get("/api/sandboxes/alpha")).json()
    assert summary["access"] == "cut_off"
    start = await client.post("/api/sandboxes/alpha/start")
    assert start.status_code == 403 and start.json()["error"] == "step_up_required"
    assert start.json()["step_up"]["action"] == "Start alpha after a security stop (its earlier tokens stay revoked)"
    assert [a for a, _ in operator_env.launcher.calls].count(LauncherAction.START) == 1  # nothing started
    assert (await operator_env.confirmed("POST", "/api/sandboxes/alpha/start")).status_code == 200
    assert (await client.get("/api/sandboxes/alpha")).json()["access"] == "enabled"
    # Each confirmation authorizes one action: a shut down with access enabled needs none, the next Start neither.
    assert (await client.post("/api/sandboxes/alpha/stop")).status_code == 200
    await operator_env.start_alpha()


async def _asserted(env: OperatorEnv, method: str, path: str, **kwargs: object) -> dict[str, str]:
    asked = (await env.client.request(method, path, **kwargs)).json()  # type: ignore[arg-type]
    return {"X-Histarium-Step-Up": step_up_header(env.authenticator.get(asked["step_up"]["options"]))}


async def test_a_step_up_is_bound_to_its_action_parameters_and_session(operator_env: OperatorEnv) -> None:
    env = operator_env
    await env.enroll()
    client = env.client
    hold = "/api/settings/approval-holds/egress"
    # The same assertion, used for different parameters, another action or another session, fails.
    header = await _asserted(env, "PUT", hold, json={"enabled": False})
    other_params = await client.put(hold, json={"enabled": True}, headers=header)
    assert other_params.status_code == 403 and other_params.json()["error"] == "step_up_failed"
    header = await _asserted(env, "PUT", hold, json={"enabled": False})
    other_action = await client.post("/api/auth/devices/options", json={"label": "Phone"}, headers=header)
    assert other_action.status_code == 403 and other_action.json()["error"] == "step_up_failed"
    header = await _asserted(env, "PUT", hold, json={"enabled": False})
    first = env.token
    assert (await env.login()).status_code == 200 and env.token != first
    other_session = await client.put(hold, json={"enabled": False}, headers=header)
    assert other_session.status_code == 403 and other_session.json()["error"] == "step_up_failed"
    # Used once, an assertion is spent.
    header = await _asserted(env, "PUT", hold, json={"enabled": False})
    assert (await client.put(hold, json={"enabled": False}, headers=header)).status_code == 200
    assert (await client.put(hold, json={"enabled": False}, headers=header)).status_code == 403
    # A malformed header is treated as absent: a fresh challenge is offered.
    garbage = await client.put(hold, json={"enabled": False}, headers={"X-Histarium-Step-Up": "!!!"})
    assert garbage.status_code == 403 and garbage.json()["error"] == "step_up_required"


async def test_step_up_endpoints_are_gone(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    assert (await operator_env.client.post("/api/auth/step-up/options")).status_code in (404, 405)


async def test_sessions_expire_when_idle(operator_env: OperatorEnv) -> None:
    token = await operator_env.enroll()
    token_hash = sha256_hex(token)
    await operator_env.store.run(
        lambda s: s.touch_operator_session(token_hash, at=utc_now() - timedelta(hours=3))
    )
    assert (await operator_env.client.get("/api/sandboxes")).status_code == 401
    assert await operator_env.store.run(lambda s: s.get_operator_session(token_hash)) is None


async def test_add_and_remove_devices(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    phone = SoftAuthenticator()
    options = await operator_env.confirmed("POST", "/api/auth/devices/options", json={"label": "Phone"})
    assert options.status_code == 200
    assert len(options.json()["excludeCredentials"]) == 1
    added = await operator_env.client.post("/api/auth/devices/verify", json=phone.create(options.json()))
    assert added.status_code == 201 and added.json()["label"] == "Phone"
    status = (await operator_env.client.get("/api/auth/status")).json()
    assert status["newest_device"]["label"] == "Phone"  # the UI points out the newest device
    devices = (await operator_env.client.get("/api/auth/devices")).json()
    assert {d["label"] for d in devices} == {"Test Mac", "Phone"}
    log = (operator_env.config.activity_dir / "operator-audit.jsonl").read_text()
    assert '"action":"device_enrolled"' in log and '"label":"Phone"' in log
    mac_token = operator_env.token
    assert (await operator_env.login(phone)).status_code == 200  # signing in again replaces this browser's session
    assert mac_token is not None
    operator_env.sign_in(mac_token)
    assert (await operator_env.client.get("/api/sandboxes")).status_code == 401
    assert (await operator_env.login(phone)).status_code == 200
    removed = await operator_env.confirmed("DELETE", f"/api/auth/devices/{phone.id}", authenticator=phone)
    assert removed.status_code == 204
    assert (await operator_env.client.get("/api/sandboxes")).status_code == 401  # its sessions ended
    assert (await operator_env.login(phone)).status_code == 401
    assert (await operator_env.login()).status_code == 200
    assert (await operator_env.client.get("/api/sandboxes")).status_code == 200


async def test_failed_enrollments_are_rate_limited_without_locking_out_login(operator_env: OperatorEnv) -> None:
    await operator_env.enroll()
    operator_env.sign_out()
    for _ in range(31):
        await operator_env.client.post("/api/auth/enroll/options", json={"code": "WRONG-CODE", "label": "X"})
    limited = await operator_env.client.post("/api/auth/enroll/options", json={"code": "WRONG-CODE", "label": "X"})
    assert limited.status_code == 429
    assert (await operator_env.login()).status_code == 200


async def test_audit_log_records_auth_without_secrets(operator_env: OperatorEnv) -> None:
    token = await operator_env.enroll()
    log = (operator_env.config.activity_dir / "operator-audit.jsonl").read_text()
    assert "device_enrolled" in log and token not in log
