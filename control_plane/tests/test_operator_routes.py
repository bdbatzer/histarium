"""Operator API routes through the real supervisor on the fake launcher and runner."""

from __future__ import annotations

from datetime import timedelta

import pytest
from conftest import OperatorEnv, step_up_header
from shared_data.common import EventSource
from shared_data.operator_api import (
    ApprovalRequest,
    ApprovalState,
    EgressOperation,
    SecurityEventKind,
    approval_operation_digest,
)

from src.clock import utc_now
from src.operator_app.guard import CONTENT_SECURITY_POLICY
from src.tokens import hash_token


@pytest.fixture
async def env(operator_env: OperatorEnv) -> OperatorEnv:
    await operator_env.enroll()
    return operator_env


async def test_routes_need_a_session(operator_env: OperatorEnv) -> None:
    client = operator_env.client
    for method, url in [
        ("GET", "/api/projects"), ("GET", "/api/sandboxes/alpha"), ("POST", "/api/sandboxes/alpha/start"),
        ("GET", "/api/approvals"), ("GET", "/api/events"), ("GET", "/api/settings/approval-holds"),
        ("GET", "/api/sandboxes/alpha/runs"), ("GET", "/api/sandboxes/alpha/attachments"), ("GET", "/api/live"),
    ]:  # fmt: skip
        assert (await client.request(method, url)).status_code == 401, url


async def test_projects_and_unknown_sandboxes(env: OperatorEnv) -> None:
    (env.config.definitions_root / "broken").mkdir()
    (env.config.definitions_root / "broken" / "sandbox.yaml").write_text("name: broken\nharnesses: []\n")
    (env.config.definitions_root / ".git" / "objects").mkdir(parents=True)  # the definitions root is a git repo
    projects = (await env.client.get("/api/projects")).json()
    assert [s["name"] for s in projects["sandboxes"]] == ["alpha"]
    assert [e["project"] for e in projects["errors"]] == ["broken"]
    assert (await env.client.get("/api/sandboxes")).json()[0]["state"] == "absent"  # asked the launcher
    assert (await env.client.get("/api/sandboxes/nope")).status_code == 404
    assert (await env.client.get("/api/sandboxes/..%2Fetc")).status_code == 404
    broken = await env.client.post("/api/sandboxes/broken/start")
    assert broken.status_code == 422 and broken.json()["error"] == "invalid_definition"


async def test_start_and_stop(env: OperatorEnv) -> None:
    started = (await env.start_alpha()).json()
    assert started["state"] == "running"
    for gone in ("baseline", "changes", "commits", "diff?path=a"):  # replay step 2 removed the baseline views
        assert (await env.client.get(f"/api/sandboxes/alpha/{gone}")).status_code == 404
    stopped = await env.client.post("/api/sandboxes/alpha/stop")
    assert stopped.status_code == 200 and stopped.json()["process_stop"]["confirmed"] is True


async def test_launcher_errors_map_to_statuses(env: OperatorEnv) -> None:
    await env.launcher.close()
    response = await env.client.post("/api/sandboxes/alpha/start")
    assert response.status_code == 503 and response.json()["error"] == "launcher_unavailable"


async def test_a_launcher_refusal_reaches_the_operator_with_its_reason(env: OperatorEnv) -> None:
    """The launcher's reason code and fixed message pass through as they are (and nothing else of Docker's)."""
    from shared_data.launcher import LauncherAction, LauncherReason

    env.launcher.fail[LauncherAction.START] = LauncherReason.OPERATOR_ON_SANDBOX_NETWORK
    response = await env.client.post("/api/sandboxes/alpha/start")
    assert response.status_code == 502
    assert response.json() == {
        "error": "launcher_refused",
        "detail": "launcher could not start alpha: the operator container is attached to a sandbox network",
        "launcher": {"reason": "operator_on_sandbox_network",
                     "message": "the operator container is attached to a sandbox network"},
    }  # fmt: skip


async def test_sessions_lifecycle(env: OperatorEnv) -> None:
    client = env.client
    not_running = await client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})
    assert not_running.status_code == 409 and not_running.json()["error"] == "not_running"
    await env.start_alpha()
    denied = await client.post("/api/sandboxes/alpha/sessions", json={"harness": "codex"})
    assert denied.status_code == 403 and denied.json()["error"] == "harness_not_allowed"
    bad = await client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code", "cols": 5})
    assert bad.status_code == 422
    opened = await client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code", "cols": 100})
    assert opened.status_code == 201
    session_id = opened.json()["session_id"]
    assert env.runner.sessions[session_id].command.cols == 100
    assert env.runner.sessions[session_id].command.resume is False
    listed = (await client.get("/api/sandboxes/alpha/sessions")).json()
    assert [s["session_id"] for s in listed] == [session_id]
    interrupt = await client.post(f"/api/sandboxes/alpha/sessions/{session_id}/interrupt")
    assert interrupt.status_code == 200 and interrupt.json()["ok"] is True
    stop = await client.post(f"/api/sandboxes/alpha/sessions/{session_id}/stop")
    assert stop.status_code == 200 and stop.json()["ended_at"] is not None
    ended = await client.post(f"/api/sandboxes/alpha/sessions/{session_id}/interrupt")
    assert ended.status_code == 410 and ended.json()["error"] == "session_ended"
    unknown = await client.post(f"/api/sandboxes/alpha/sessions/{'f' * 32}/interrupt")
    assert unknown.status_code == 404 and unknown.json()["error"] == "unknown_session"
    assert (await client.post("/api/sandboxes/alpha/sessions/BAD/interrupt")).status_code == 404
    resumed = await client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code", "resume": True})
    assert resumed.status_code == 201 and env.runner.sessions[resumed.json()["session_id"]].command.resume is True



async def test_security_stop_and_resume(env: OperatorEnv) -> None:
    await env.start_alpha()
    session = (await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})).json()
    [token] = env.runner.received_tokens
    stop = await env.client.post("/api/sandboxes/alpha/security-stop")
    assert stop.status_code == 200
    body = stop.json()
    assert body["process_stop"]["action"] == "freeze" and body["reason"] == "operator"
    assert body["access_cutoff"]["sessions_suspended"] == 1 and body["access_cutoff"]["sessions_revoked"] == 0
    frozen = (await env.client.get("/api/sandboxes/alpha")).json()
    assert frozen["access"] == "suspended" and frozen["suspension"]["causes"][0]["trigger"] == "operator"
    assert frozen["policy"]["freeze_timeout_minutes"] == 60
    again = await env.client.post("/api/sandboxes/alpha/start")
    assert again.status_code == 409 and again.json()["error"] == "access_suspended"  # never over a frozen one
    asked = await env.client.post("/api/sandboxes/alpha/resume")
    assert asked.status_code == 403 and asked.json()["error"] == "step_up_required"
    text = asked.json()["step_up"]["action"]
    assert text.startswith("Resume alpha, frozen at ") and "UTC: Emergency freeze by the operator" in text
    assert text.endswith("Resuming continues the same processes and sessions, with their tokens")
    resumed = await env.confirmed("POST", "/api/sandboxes/alpha/resume")
    assert resumed.status_code == 200, resumed.text
    summary = resumed.json()
    assert summary["access"] == "enabled" and summary["state"] == "running" and summary["suspension"] is None
    assert [s["session_id"] for s in summary["sessions"]] == [session["session_id"]]  # the same session continues
    check = await env.store.run(lambda s: s.check_token(hash_token(token)))
    assert check.valid  # with its token
    nothing = await env.confirmed("POST", "/api/sandboxes/alpha/resume")
    assert nothing.status_code == 409 and nothing.json()["error"] == "not_frozen"
    audit = (env.config.activity_dir / "operator-audit.jsonl").read_text()
    assert '"sandbox_resume"' in audit and '"causes":["operator"]' in audit


async def test_a_resume_confirmation_is_bound_to_its_freeze(env: OperatorEnv) -> None:
    """A passkey assertion made for resuming one freeze cannot resume a later one."""
    await env.start_alpha()
    await env.client.post("/api/sandboxes/alpha/security-stop")
    asked = (await env.client.post("/api/sandboxes/alpha/resume")).json()
    header = {"X-Histarium-Step-Up": step_up_header(env.authenticator.get(asked["step_up"]["options"]))}
    await env.confirmed("POST", "/api/sandboxes/alpha/resume")
    await env.client.post("/api/sandboxes/alpha/security-stop")  # frozen again, later
    stale = await env.client.post("/api/sandboxes/alpha/resume", headers=header)
    assert stale.status_code == 403 and stale.json()["error"] == "step_up_failed"
    assert (await env.client.get("/api/sandboxes/alpha")).json()["access"] == "suspended"


async def test_a_start_after_a_security_stop_is_confirmed_and_audited(env: OperatorEnv) -> None:
    await env.start_alpha()
    await env.client.post("/api/sandboxes/alpha/security-stop")
    assert (await env.confirmed("POST", "/api/sandboxes/alpha/stop")).status_code == 200
    started = await env.confirmed("POST", "/api/sandboxes/alpha/start")
    assert started.status_code == 200 and started.json()["access"] == "enabled"
    audit = (env.config.activity_dir / "operator-audit.jsonl").read_text()
    assert '"sandbox_start_after_security_stop"' in audit
    kinds = [e.kind.value for _, e in await env.store.run(lambda s: s.security_events_after(0))]
    assert "started_after_security_stop" in kinds


async def test_approvals_pending_and_decide(env: OperatorEnv) -> None:
    await env.start_alpha()
    session_id = (await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})).json()[
        "session_id"
    ]
    operation = EgressOperation(kind="egress", host="example.com", port=443)
    now = utc_now()
    request = ApprovalRequest(
        request_id="a" * 32, sandbox="alpha", session_id=session_id, operation=operation,
        operation_digest=approval_operation_digest(operation), created_at=now, expires_at=now + timedelta(minutes=5),
        state=ApprovalState.PENDING,
    )  # fmt: skip
    await env.store.run(lambda s: s.create_approval(request))
    pending = (await env.client.get("/api/approvals")).json()
    assert [p["request_id"] for p in pending] == ["a" * 32]
    assert (await env.client.get("/api/approvals?sandbox=other")).json() == []
    decision = {"request_id": "a" * 32, "sandbox": "alpha", "session_id": session_id,
                "operation_digest": request.operation_digest, "verdict": "approve"}  # fmt: skip
    mismatch = await env.client.post(f"/api/approvals/{'b' * 32}/decision", json=decision)
    assert mismatch.status_code == 422
    wrong_digest = await env.confirmed("POST", f"/api/approvals/{'a' * 32}/decision",
                                       json={**decision, "operation_digest": "0" * 64})  # fmt: skip
    assert wrong_digest.json()["outcome"] == "mismatch"
    unconfirmed = await env.client.post(f"/api/approvals/{'a' * 32}/decision", json=decision)
    assert unconfirmed.status_code == 403 and unconfirmed.json()["error"] == "step_up_required"
    assert unconfirmed.json()["step_up"]["action"] == "Approve example.com:443 for alpha"
    applied = await env.confirmed("POST", f"/api/approvals/{'a' * 32}/decision", json=decision)
    assert applied.json() == {"request_id": "a" * 32, "outcome": "applied", "state": "approved"}
    twice = await env.confirmed("POST", f"/api/approvals/{'a' * 32}/decision", json=decision)
    assert twice.json()["outcome"] == "already_decided"
    assert (await env.client.get("/api/approvals")).json() == []


async def test_security_events_are_paginated_by_seq(env: OperatorEnv) -> None:
    for index in range(5):
        await env.supervisor.events.emit(sandbox="alpha", kind=SecurityEventKind.CREDENTIAL_REJECTED,
                                         summary=f"denied {index}")  # fmt: skip
    newest = (await env.client.get("/api/events?limit=2")).json()
    seqs = [e["seq"] for e in newest["events"]]
    assert len(seqs) == 2 and newest["has_more"] is True and seqs == sorted(seqs)
    older = (await env.client.get(f"/api/events?before={seqs[0]}&limit=10")).json()
    assert [e["seq"] for e in older["events"]] == list(range(1, seqs[0])) and older["has_more"] is False
    forward = (await env.client.get("/api/events?after=0&limit=3")).json()
    assert [e["event"]["summary"] for e in forward["events"]] == ["denied 0", "denied 1", "denied 2"]
    assert forward["events"][0]["event"]["source"] == EventSource.CONTROL_PLANE.value
    assert (await env.client.get("/api/events?after=1&before=3")).status_code == 422
    assert (await env.client.get("/api/events?sandbox=other")).json()["events"] == []


async def test_approval_hold_settings(env: OperatorEnv) -> None:
    assert (await env.client.get("/api/settings/approval-holds")).json() == {"egress": False, "oracle": False}
    updated = await env.confirmed("PUT", "/api/settings/approval-holds/egress", json={"enabled": True})
    assert updated.json() == {"egress": True, "oracle": False}
    assert (await env.client.put("/api/settings/approval-holds/nope", json={"enabled": True})).status_code == 404
    assert await env.store.run(lambda s: s.get_setting("approvals.egress.hold")) == "on"


async def test_ui_shell_and_security_headers(env: OperatorEnv) -> None:
    index = await env.client.get("/")
    assert index.status_code == 200 and 'src="/static/app.js"' in index.text
    assert "<script>" not in index.text and "<style" not in index.text  # no inline script or style
    assert (await env.client.get("/static/fonts/cormorant-garamond-latin-500-normal.woff2")).status_code == 200
    for response in (index, await env.client.get("/static/app.js"), await env.client.get("/api/sandboxes")):
        headers = response.headers
        assert headers["content-security-policy"] == CONTENT_SECURITY_POLICY
        assert "default-src 'self'" in CONTENT_SECURITY_POLICY and "frame-ancestors 'none'" in CONTENT_SECURITY_POLICY
        assert "connect-src 'self'" in CONTENT_SECURITY_POLICY and "unsafe-inline" not in CONTENT_SECURITY_POLICY
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["cross-origin-opener-policy"] == "same-origin"
        assert headers["cache-control"] == "no-store"
        assert "strict-transport-security" not in headers  # http://localhost origin
        # The phone's Paste reads the clipboard on the operator's tap: clipboard-read for the page itself only.
        assert headers["permissions-policy"] == (
            "camera=(), microphone=(), geolocation=(), usb=(), payment=(), clipboard-read=(self)"
        )
    # Installable to the home screen: the manifest and its icons are static files, under the same CSP.
    assert 'rel="manifest" href="/static/manifest.webmanifest"' in index.text
    manifest = await env.client.get("/static/manifest.webmanifest")
    assert manifest.status_code == 200
    assert manifest.headers["content-type"].startswith("application/manifest+json")
    assert manifest.headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    assert manifest.json()["display"] == "standalone"
    for icon in manifest.json()["icons"]:
        assert (await env.client.get(icon["src"])).status_code == 200
    rejected = await env.client.post("/api/sandboxes/alpha/stop", headers={"X-Histarium-CSRF": ""})
    assert rejected.headers["content-security-policy"] == CONTENT_SECURITY_POLICY


async def test_hsts_on_https_origin(tmp_path, store, launcher) -> None:  # type: ignore[no-untyped-def]
    import httpx
    from conftest import make_config

    from src.config import OperatorSettings
    from src.operator_app.app import create_operator_app

    settings = OperatorSettings(origin="https://histarium.tail1234.ts.net", rp_id="histarium.tail1234.ts.net")
    config = make_config(tmp_path, operator=settings)

    class _Sup:
        store = None

    app = create_operator_app(config, supervisor=_Sup())  # type: ignore[arg-type]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://histarium.tail1234.ts.net") as client:
        response = await client.get("/health")
    assert response.headers["strict-transport-security"].startswith("max-age=")


async def test_denying_an_approval_needs_no_step_up(env: OperatorEnv) -> None:
    await env.start_alpha()
    session_id = (await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})).json()[
        "session_id"
    ]
    operation = EgressOperation(kind="egress", host="example.com", port=443)
    now = utc_now()
    request = ApprovalRequest(
        request_id="c" * 32, sandbox="alpha", session_id=session_id, operation=operation,
        operation_digest=approval_operation_digest(operation), created_at=now, expires_at=now + timedelta(minutes=5),
        state=ApprovalState.PENDING,
    )  # fmt: skip
    await env.store.run(lambda s: s.create_approval(request))
    decision = {"request_id": "c" * 32, "sandbox": "alpha", "session_id": session_id,
                "operation_digest": request.operation_digest, "verdict": "deny"}  # fmt: skip
    denied = await env.client.post(f"/api/approvals/{'c' * 32}/decision", json=decision)
    assert denied.status_code == 200 and denied.json()["state"] == "denied"


async def test_a_resume_confirmation_is_bound_to_the_newest_cutoff_and_names_every_cause(env: OperatorEnv) -> None:
    """F1 and F2: a match while frozen keeps frozen_at but adds a cutoff and its cause; a confirmation made before
    it is refused, and the new one names both causes."""
    await env.start_alpha()
    await env.client.post("/api/sandboxes/alpha/security-stop")
    asked = (await env.client.post("/api/sandboxes/alpha/resume")).json()
    header = {"X-Histarium-Step-Up": step_up_header(env.authenticator.get(asked["step_up"]["options"]))}
    await env.supervisor.proxy_cut_off("alpha", rules=("cp-credential-anthropic",), session_id=None)
    stale = await env.client.post("/api/sandboxes/alpha/resume", headers=header)
    assert stale.status_code == 403 and stale.json()["error"] == "step_up_failed"
    again = (await env.client.post("/api/sandboxes/alpha/resume")).json()["step_up"]["action"]
    assert "Emergency freeze by the operator" in again and "then at" in again
    assert "one of Histarium's own credentials was in a request" in again
    assert (await env.client.get("/api/sandboxes/alpha")).json()["access"] == "suspended"
