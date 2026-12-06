"""Every runner endpoint requires a fresh, single-use HMAC response to a runner nonce; the secret never travels."""

from __future__ import annotations

import json
import os
from typing import Any

import aiohttp
import pytest
from conftest import SECRET, TOKEN, Runner, signed, signed_headers, start_command
from shared_data.runner_auth import (
    CHALLENGE_PATH,
    KIND_REQUEST,
    KIND_RESPONSE,
    PROOF_HEADER,
    RunnerChannel,
    format_authorization,
    parse_authorization,
    request_mac,
    runner_proof,
)

import runner.__main__ as entrypoint
from runner.auth import NonceStore

SESSION = "0123456789abcdef0123456789abcdef"
ENDPOINTS: list[tuple[str, str]] = [
    ("POST", "/commands"),
    ("GET", "/sessions"),
    ("GET", "/no-such-path"),
    ("GET", f"/sessions/{SESSION}/terminal"),
    ("GET", "/events"),
]


CN = "client-nonce-" + "c" * 20


async def _nonce(runner: Runner) -> str:
    response = await runner.client.post(CHALLENGE_PATH)
    body = await response.json()
    assert response.status == 200 and body["expires_in"] == int(runner.config.auth_nonce_ttl_seconds)
    nonce: str = body["nonce"]
    return nonce


async def _assert_401(runner: Runner, method: str, path: str, headers: dict[str, str], body: bytes = b"") -> None:
    response = await runner.client.request(method, path, data=body or None, headers=headers)
    assert response.status == 401, (method, path, headers)
    assert response.headers["WWW-Authenticate"] == "Histarium-HMAC"


async def test_requests_without_valid_hmac_are_rejected_everywhere(runner: Runner) -> None:
    body = start_command(SESSION)
    for method, path in ENDPOINTS:
        await _assert_401(runner, method, path, {})
        await _assert_401(runner, method, path, {"Authorization": f"Bearer {SECRET}"})  # bearer is not accepted
        nonce = await _nonce(runner)
        await _assert_401(runner, method, path, {"Authorization": format_authorization(nonce, "0" * 64, CN)})
        unknown = format_authorization("A" * 43, request_mac(SECRET, "A" * 43, method, path, cnonce=CN), CN)
        await _assert_401(runner, method, path, {"Authorization": unknown})
        nonce = await _nonce(runner)
        wrong_secret = request_mac("x" * 40, nonce, method, path, cnonce=CN)
        await _assert_401(runner, method, path, {"Authorization": format_authorization(nonce, wrong_secret, CN)})
    assert runner.manager.sessions == {}
    assert body  # the rejected starts did nothing


async def test_a_nonce_is_single_use_even_after_a_failed_attempt(runner: Runner) -> None:
    nonce = await _nonce(runner)
    good = {"Authorization": format_authorization(nonce, request_mac(SECRET, nonce, "GET", "/sessions", cnonce=CN), CN)}
    assert (await runner.client.get("/sessions", headers=good)).status == 200
    await _assert_401(runner, "GET", "/sessions", good)  # replay

    nonce = await _nonce(runner)
    await _assert_401(runner, "GET", "/sessions", {"Authorization": format_authorization(nonce, "f" * 64, CN)})
    mac = request_mac(SECRET, nonce, "GET", "/sessions", cnonce=CN)
    retry = {"Authorization": format_authorization(nonce, mac, CN)}
    await _assert_401(runner, "GET", "/sessions", retry)  # the failed attempt burned the nonce


async def test_the_mac_binds_method_target_and_body(runner: Runner) -> None:
    nonce = await _nonce(runner)
    for_other_path = request_mac(SECRET, nonce, "GET", "/events", cnonce=CN)
    await _assert_401(runner, "GET", "/sessions", {"Authorization": format_authorization(nonce, for_other_path, CN)})

    command = b'{"type": "interrupt", "session_id": "%s"}' % SESSION.encode()
    nonce = await _nonce(runner)
    signed_for_other_body = request_mac(SECRET, nonce, "POST", "/commands", b"{}", cnonce=CN)
    headers = {"Authorization": format_authorization(nonce, signed_for_other_body, CN)}
    await _assert_401(runner, "POST", "/commands", headers, command)

    nonce = await _nonce(runner)
    sealed = RunnerChannel(SECRET, nonce, CN, runner=False).seal(command, KIND_REQUEST)
    mac = request_mac(SECRET, nonce, "POST", "/commands", sealed, cnonce=CN)
    headers = {"Authorization": format_authorization(nonce, mac, CN)}
    response = await runner.client.post("/commands", data=sealed, headers=headers)
    assert response.status == 404  # authenticated; the session just does not exist

    # Correctly signed, but the body is not sealed (or sealed for another exchange): refused before any handler.
    nonce = await _nonce(runner)
    mac = request_mac(SECRET, nonce, "POST", "/commands", command, cnonce=CN)
    headers = {"Authorization": format_authorization(nonce, mac, CN)}
    await _assert_401(runner, "POST", "/commands", headers, command)


async def test_the_cnonce_is_covered_by_the_mac(runner: Runner) -> None:
    """Review N6: a cnonce changed on the way (the MAC was for another) is refused."""
    nonce = await _nonce(runner)
    mac = request_mac(SECRET, nonce, "GET", "/sessions", cnonce=CN)
    other = "other-client-nonce-0001"
    await _assert_401(runner, "GET", "/sessions", {"Authorization": format_authorization(nonce, mac, other)})


async def test_requests_without_a_cnonce_are_refused(runner: Runner) -> None:
    nonce = await _nonce(runner)
    mac = request_mac(SECRET, nonce, "GET", "/sessions", cnonce=CN)
    await _assert_401(runner, "GET", "/sessions", {"Authorization": f"Histarium-HMAC nonce={nonce},mac={mac}"})


async def test_replies_and_frames_are_sealed_so_a_relay_learns_and_changes_nothing(runner: Runner) -> None:
    """What a relay in the middle sees: no session token, no reply, no terminal byte; a forged frame closes."""
    command = json.dumps(start_command(SESSION)).encode()
    headers, channel, body = await signed(runner.client, "POST", "/commands", command)
    assert TOKEN.encode() not in body
    response = await runner.client.post("/commands", data=body, headers=headers)
    raw = await response.read()
    assert b"start_session" not in raw and response.status == 200
    assert json.loads(channel.open(raw, (KIND_RESPONSE,), b"200")[1])["ok"] is True
    headers, channel, _ = await signed(runner.client, "GET", f"/sessions/{SESSION}/terminal")
    ws = await runner.client.ws_connect(f"/sessions/{SESSION}/terminal", headers=headers)
    await ws.send_bytes(b"Bunsealed keystrokes")  # not sealed: the runner closes, nothing reaches the harness
    message = await ws.receive(timeout=5)
    assert message.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.BINARY)
    while message.type is aiohttp.WSMsgType.BINARY:  # sealed scrollback may arrive before the close
        assert b"unsealed" not in message.data
        message = await ws.receive(timeout=5)
    assert ws.close_code == 1008


async def test_expired_nonces_are_rejected(runner_factory) -> None:  # type: ignore[no-untyped-def]
    built: Runner = await runner_factory(auth_nonce_ttl_seconds=0.0)
    nonce = await _nonce(built)
    mac = request_mac(SECRET, nonce, "GET", "/sessions", cnonce=CN)
    headers = {"Authorization": format_authorization(nonce, mac, CN)}
    await _assert_401(built, "GET", "/sessions", headers)


async def test_runner_proves_knowledge_of_the_secret(runner: Runner) -> None:
    cnonce = "client-nonce-" + "c" * 20
    headers = await signed_headers(runner.client, "GET", "/sessions", cnonce=cnonce)
    nonce = parse_authorization(headers["Authorization"])[0]  # type: ignore[index]
    response = await runner.client.get("/sessions", headers=headers)
    assert response.headers[PROOF_HEADER] == runner_proof(SECRET, nonce, cnonce)
    assert response.headers[PROOF_HEADER] != request_mac(SECRET, nonce, "GET", "/sessions", cnonce=CN)

    await runner.start(SESSION)
    headers = await signed_headers(runner.client, "GET", "/events", cnonce=cnonce)
    nonce = parse_authorization(headers["Authorization"])[0]  # type: ignore[index]
    ws = await runner.client.ws_connect("/events", headers=headers)
    assert ws._response.headers[PROOF_HEADER] == runner_proof(SECRET, nonce, cnonce)
    await ws.close()



@pytest.mark.parametrize("path", [f"/sessions/{SESSION}/terminal", "/events"])
async def test_websockets_reject_unsigned_upgrades(runner: Runner, path: str) -> None:
    await runner.start(SESSION)
    for headers in ({}, {"Authorization": f"Bearer {SECRET}"}):
        with pytest.raises(aiohttp.WSServerHandshakeError) as excinfo:
            await runner.client.ws_connect(path, headers=headers)
        assert excinfo.value.status == 401


async def test_signed_requests_are_accepted_everywhere(runner: Runner) -> None:
    await runner.start(SESSION)
    assert (await runner.get("/sessions")).status == 200
    assert (await runner.get("/no-such-path")).status == 404
    await (await runner.ws(f"/sessions/{SESSION}/terminal")).close()
    await (await runner.ws("/events")).close()


def test_nonce_store_bounds_each_peer_and_the_total() -> None:
    now = [0.0]
    store = NonceStore(ttl_seconds=30, per_peer=2, total=3, clock=lambda: now[0])
    first, second = store.issue("10.0.0.2"), store.issue("10.0.0.2")
    cp = store.issue("10.0.0.9")
    store.issue("10.0.0.2")  # the flooding peer evicts only its own oldest nonce
    assert not store.consume(first)
    assert store.consume(cp)
    assert len(store) == 2
    store.issue("10.0.0.3")
    store.issue("10.0.0.4")  # total cap: oldest overall goes
    assert len(store) == 3 and not store.consume(second)
    later = store.issue("10.0.0.5")
    now[0] = 31.0
    assert not store.consume(later)


def test_authorization_header_parsing() -> None:
    assert parse_authorization(f"Histarium-HMAC nonce={'n' * 20},mac={'a' * 64}") is None  # a cnonce is required
    assert parse_authorization(f"Histarium-HMAC nonce={'n' * 20}, mac={'a' * 64}, cnonce={'c' * 16}") == (
        "n" * 20,
        "a" * 64,
        "c" * 16,
    )
    for bad in ["", f"Bearer {SECRET}", f"Histarium-HMAC nonce=short,mac={'a' * 64}", "Histarium-HMAC nonce=x"]:
        assert parse_authorization(bad) is None


def test_entrypoint_pops_secret_and_refuses_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(entrypoint, "started_isolated", lambda: True)
    monkeypatch.setattr(entrypoint, "disable_process_dumping", lambda: calls.append("dumping"))
    monkeypatch.delenv("HISTARIUM_RUNNER_SECRET", raising=False)
    assert entrypoint.main() == 2
    assert calls == ["dumping"]

    monkeypatch.setenv("HISTARIUM_RUNNER_SECRET", "too-short")
    assert entrypoint.main() == 2
    assert "HISTARIUM_RUNNER_SECRET" not in os.environ


def test_entrypoint_refuses_when_dumping_cannot_be_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail() -> None:
        raise RuntimeError("Sandbox process hardening requires Linux")

    monkeypatch.setattr(entrypoint, "disable_process_dumping", fail)
    monkeypatch.setattr(entrypoint, "started_isolated", lambda: True)
    monkeypatch.setenv("HISTARIUM_RUNNER_SECRET", SECRET)
    assert entrypoint.main() == 2
    assert "HISTARIUM_RUNNER_SECRET" not in os.environ


def test_entrypoint_serves_with_a_valid_secret(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    served: dict[str, Any] = {}
    monkeypatch.setattr(entrypoint, "disable_process_dumping", lambda: None)
    monkeypatch.setattr(entrypoint, "started_isolated", lambda: True)
    monkeypatch.setattr("aiohttp.web.run_app", lambda app, **kwargs: served.update(kwargs))
    monkeypatch.setattr("security.landlock.landlock_abi_version", lambda: 0)  # never probe Landlock on macOS
    monkeypatch.setenv("HISTARIUM_RUNNER_SECRET", SECRET)
    monkeypatch.setenv("HISTARIUM_RUNNER_PORT", "7123")
    assert entrypoint.main() == 0
    assert served["port"] == 7123 and served["host"] == "0.0.0.0"
    assert "HISTARIUM_RUNNER_SECRET" not in os.environ
