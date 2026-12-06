"""Antigravity's token check, answered by the forward proxy under its own CA: only that path, only for agy, nothing
forwarded, and a CA key nobody else can read."""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import json
import os
import ssl
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from conftest import ProxyUnderTest, make_config, make_definition, seed_session
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError
from fakes import FakeLauncher
from shared_data.common import Harness, ModelProvider
from shared_data.operator_api import SecurityEventKind
from test_forward_proxy import PUBLIC_IP, Network, _connect, _status

from src.clients.launcher import LauncherClient
from src.connections import ConnectionKind
from src.sandbox_facing.server import SandboxFacingServer
from src.sandbox_facing.userinfo import SYNTHETIC_PROFILE, UserinfoCa, UserinfoCaError
from src.store import AsyncStore

UID = os.getuid()
TARGET = "www.googleapis.com:443"


@pytest.fixture
async def net() -> Network:
    network = Network(echo_port=9)  # no destination answers: nothing may be connected to
    network.answers["www.googleapis.com"] = [[PUBLIC_IP]]
    return network


@pytest.fixture
async def proxy(tmp_path: Path, store: AsyncStore, launcher: FakeLauncher, net: Network
                ) -> AsyncIterator[SandboxFacingServer]:  # fmt: skip
    server = ProxyUnderTest(make_config(tmp_path), credentials={}, resolver=net.resolve, connector=net.connect,
                            launcher=LauncherClient(launcher.socket_path))  # fmt: skip
    await server.start()
    yield server
    await server.stop()


async def _agy(store: AsyncStore, **definition: Any) -> str:
    return await seed_session(store, make_definition(harnesses=["antigravity"], **definition),
                              harness=Harness.ANTIGRAVITY, provider=ModelProvider.GOOGLE)  # fmt: skip


def _trusting(proxy: SandboxFacingServer) -> ssl.SSLContext:
    """What agy's SSL_CERT_FILE gives it: trust in the userinfo CA."""
    assert proxy.ctx is not None
    return ssl.create_default_context(cadata=proxy.ctx.userinfo.pem.decode())


async def _ask(proxy: SandboxFacingServer, token: str, request: bytes) -> tuple[int, Any]:
    reader, writer = await _connect(proxy, TARGET, token)
    assert await _status(reader) == 200
    await writer.start_tls(_trusting(proxy), server_hostname="www.googleapis.com")
    writer.write(request)
    await writer.drain()
    raw = await asyncio.wait_for(reader.read(), 5.0)
    writer.close()
    head, _, body = raw.partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), json.loads(body)


GET_USERINFO = (b"GET /oauth2/v2/userinfo HTTP/1.1\r\nHost: www.googleapis.com\r\nUser-Agent: Go-http-client/1.1\r\n"
                b"Authorization: Bearer stand-in\r\nAccept-Encoding: gzip\r\n\r\n")  # fmt: skip


async def _events(store: AsyncStore) -> list[tuple[SecurityEventKind, str]]:
    return [(e.kind, e.summary) for _seq, e in await store.run(lambda s: s.security_events_after(0))]


async def test_agys_token_check_gets_a_synthetic_profile_and_nothing_is_forwarded(proxy, store, net) -> None:
    token = await _agy(store)
    status, body = await _ask(proxy, token, GET_USERINFO)
    assert (status, body) == (200, SYNTHETIC_PROFILE)
    assert body["email"] == "agent@histarium.invalid"  # never the operator's account
    assert net.resolutions == [] and net.connected == []  # no connection to Google at all
    assert await _events(store) == []


@pytest.mark.parametrize("request_bytes", [
    b"GET /oauth2/v2/tokeninfo HTTP/1.1\r\nHost: www.googleapis.com\r\n\r\n",
    b"GET /oauth2/v2/userinfo?alt=json HTTP/1.1\r\nHost: www.googleapis.com\r\n\r\n",
    b"POST /oauth2/v2/userinfo HTTP/1.1\r\nHost: www.googleapis.com\r\nContent-Length: 0\r\n\r\n",
    b"GET /drive/v3/files HTTP/1.1\r\nHost: www.googleapis.com\r\n\r\n",
    b"GET /oauth2/v2/userinfo HTTP/1.1\r\nHost: storage.googleapis.com\r\n\r\n".replace(b"userinfo", b"userinfo/x"),
])  # fmt: skip
async def test_every_other_request_is_refused_and_reported(proxy, store, net, request_bytes) -> None:
    token = await _agy(store)
    status, body = await _ask(proxy, token, request_bytes)
    assert status == 403 and body["error"]["status"] == "PERMISSION_DENIED"
    assert net.connected == []
    [(kind, summary)] = await _events(store)
    assert kind is SecurityEventKind.EGRESS_DENIED and "only GET /oauth2/v2/userinfo is answered" in summary


@pytest.mark.parametrize("host", ["oauth2.googleapis.com", "storage.googleapis.com", "googleapis.com",
                                  "lh3.googleusercontent.com", "staging-aicode.sandbox.googleapis.com"])  # fmt: skip
async def test_other_google_hosts_are_refused_as_before(proxy, store, net, host) -> None:
    token = await _agy(store)
    reader, _writer = await _connect(proxy, f"{host}:443", token)
    assert await _status(reader) == 403
    assert net.connected == []
    assert [k for k, _ in await _events(store)] == [SecurityEventKind.EGRESS_DENIED]


@pytest.mark.parametrize(("host", "outcome"), [
    ("play.googleapis.com", "telemetry_refused"),  # telemetry, every few seconds
    ("aicode.googleapis.com", "ai_code_refused"),  # AI Code config and model route, every ~59 s (the real run)
    ("businessaicode.googleapis.com", "ai_code_refused"),
])  # fmt: skip
async def test_agys_periodic_calls_are_refused_without_an_event_each_time(proxy, store, net, host, outcome) -> None:
    token = await _agy(store)
    for _ in range(3):
        reader, _writer = await _connect(proxy, f"{host}:443", token)
        assert await _status(reader) == 403
    assert net.resolutions == [] and await _events(store) == []  # refused; the audit log has it, the feed does not
    audit = [json.loads(line) for line in
             (proxy.config.proxy_state_dir / "activity" / "security-audit.jsonl").read_text().splitlines()]  # fmt: skip
    quiet = [a for a in audit if a.get("outcome") == outcome]
    assert len(quiet) == 3 and all(a["metadata"]["destination"] == f"{host}:443" for a in quiet)
    claude = await seed_session(store, make_definition(name="beta", harnesses=["claude-code"]),
                                session_id="session-0002")  # fmt: skip
    reader, _writer = await _connect(proxy, f"{host}:443", claude)
    assert await _status(reader) == 403
    assert [k for k, _ in await _events(store)] == [SecurityEventKind.EGRESS_DENIED]  # only agy's are known


@pytest.mark.parametrize("host", ["play.googleapis.com", "aicode.googleapis.com"])
async def test_a_quiet_host_listed_in_extra_domains_is_allowed_like_any_other(proxy, store, net, host) -> None:
    token = await _agy(store, extra_domains=[host])
    net.answers[host] = [[PUBLIC_IP]]
    reader, _writer = await _connect(proxy, f"{host}:443", token)
    await _status(reader)
    assert net.resolutions == [host] and net.connected == [(PUBLIC_IP, 443)]  # not refused: on to the destination


async def test_the_token_check_counts_against_the_tunnel_limit(proxy, store, net) -> None:
    token = await _agy(store)
    assert proxy.ctx is not None
    sandbox = (await store.run(lambda s: s.list_sandboxes()))[0].name
    for _ in range(proxy.ctx.config.sandbox_facing.max_tunnels_per_sandbox):  # the sandbox's tunnels are all open
        proxy.ctx.registry.register(ConnectionKind.TUNNEL, sandbox, lambda: None)
    reader, _writer = await _connect(proxy, TARGET, token)
    assert await _status(reader) == 503  # refused before the interception, like any other CONNECT
    assert net.connected == []


async def test_other_harnesses_get_the_normal_connect(proxy, store, net) -> None:
    claude = await seed_session(store, make_definition(harnesses=["claude-code"]))
    reader, _writer = await _connect(proxy, TARGET, claude)
    assert await _status(reader) == 403  # not in extra_domains: refused, never intercepted
    assert [k for k, _ in await _events(store)] == [SecurityEventKind.EGRESS_DENIED]


async def test_an_allowed_host_for_another_harness_is_tunnelled_untouched(tmp_path, store, launcher, net) -> None:
    net.answers["www.googleapis.com"] = [[PUBLIC_IP]]
    server = ProxyUnderTest(make_config(tmp_path), credentials={}, resolver=net.resolve, connector=net.connect,
                            launcher=LauncherClient(launcher.socket_path))  # fmt: skip
    await server.start()
    try:
        codex = await seed_session(store, make_definition(harnesses=["codex"], extra_domains=["www.googleapis.com"]),
                                   harness=Harness.CODEX, provider=ModelProvider.OPENAI)  # fmt: skip
        reader, _writer = await _connect(server, TARGET, codex)
        assert await _status(reader) == 502  # no destination in this test: what matters is that it was dialled
        assert net.resolutions == ["www.googleapis.com"] and net.connected == [(PUBLIC_IP, 443)]
    finally:
        await server.stop()


async def test_a_client_that_does_not_trust_the_ca_gets_nothing(proxy, store, net) -> None:
    token = await _agy(store)
    reader, writer = await _connect(proxy, TARGET, token)
    assert await _status(reader) == 200
    with pytest.raises(ssl.SSLCertVerificationError):
        await writer.start_tls(ssl.create_default_context(), server_hostname="www.googleapis.com")
    for _ in range(50):
        if await _events(store):
            break
        await asyncio.sleep(0.05)
    [(kind, summary)] = await _events(store)
    assert kind is SecurityEventKind.EGRESS_DENIED and "token check failed" in summary


async def test_the_ca_is_handed_to_agy_sessions_only(proxy, store) -> None:
    token = await _agy(store)
    claude = await seed_session(store, make_definition(name="beta", harnesses=["claude-code"]),
                                session_id="session-0002")  # fmt: skip
    url = f"http://127.0.0.1:{proxy.port}/histarium/userinfo-ca.pem"
    async with aiohttp.ClientSession() as http:
        async with http.get(url, headers={"Authorization": f"Bearer {token}"}) as response:
            assert response.status == 200 and await response.read() == proxy.ctx.userinfo.pem  # type: ignore[union-attr]
        async with http.get(url, headers={"Authorization": f"Bearer {claude}"}) as response:
            assert response.status == 403
        async with http.get(url, headers={"Authorization": "Bearer gst_" + "x" * 43}) as response:
            assert response.status == 401
        async with http.get(url) as response:
            assert response.status == 401
    assert b"PRIVATE KEY" not in proxy.ctx.userinfo.pem  # type: ignore[union-attr]


# -- the CA: name-constrained, persisted in the proxy's own state, private -------------------------------------


def test_the_ca_may_sign_only_www_googleapis_com(tmp_path: Path) -> None:
    ca = UserinfoCa.load_or_create(tmp_path / "userinfo-ca", owner_uid=UID)
    constraints = ca.certificate.extensions.get_extension_for_class(x509.NameConstraints)
    assert constraints.critical and constraints.value.permitted_subtrees == [x509.DNSName("www.googleapis.com")]
    assert constraints.value.excluded_subtrees == [x509.IPAddress(ipaddress.IPv4Network("0.0.0.0/0")),
                                                   x509.IPAddress(ipaddress.IPv6Network("::/0"))]  # fmt: skip
    assert ca.certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
    key = serialization.load_pem_private_key((tmp_path / "userinfo-ca" / "ca.key").read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    now = dt.datetime.now(dt.UTC)
    store = Store([ca.certificate])

    def leaf(name: str, *extra: x509.GeneralName) -> x509.Certificate:
        own = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        return (x509.CertificateBuilder().subject_name(subject)
                .issuer_name(ca.certificate.subject).public_key(own.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(hours=1))
                .not_valid_after(now + dt.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name), *extra]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
                .sign(key, hashes.SHA256()))  # fmt: skip

    PolicyBuilder().store(store).build_server_verifier(x509.DNSName("www.googleapis.com")).verify(
        leaf("www.googleapis.com"), [])
    for other in ("oauth2.googleapis.com", "accounts.google.com", "github.com"):  # even with the key, nothing else
        with pytest.raises(VerificationError):
            PolicyBuilder().store(store).build_server_verifier(x509.DNSName(other)).verify(leaf(other), [])
    for address in ("142.250.0.1", "2001:db8::1"):  # no IP address either, even beside the permitted name
        ip = ipaddress.ip_address(address)
        with pytest.raises(VerificationError):
            PolicyBuilder().store(store).build_server_verifier(x509.IPAddress(ip)).verify(
                leaf("www.googleapis.com", x509.IPAddress(ip)), [])


def test_the_key_stays_private_and_persists_across_restarts(tmp_path: Path) -> None:
    directory = tmp_path / "userinfo-ca"
    first = UserinfoCa.load_or_create(directory, owner_uid=UID)
    assert os.stat(directory).st_mode & 0o777 == 0o700 and os.stat(directory / "ca.key").st_mode & 0o777 == 0o600
    first.server_context()
    assert sorted(p.name for p in directory.iterdir()) == ["ca.key", "ca.pem"]  # the leaf never stays on disk
    again = UserinfoCa.load_or_create(directory, owner_uid=UID)
    assert again.pem == first.pem  # running agy sessions keep trusting it after a proxy restart


@pytest.mark.parametrize("damage", ["key_mode", "key_missing", "cert_missing", "key_symlink", "foreign_cert",
                                    "without_ip_exclusions", "dir_mode", "other_owner"])  # fmt: skip
def test_unusable_ca_files_stop_the_proxy(tmp_path: Path, damage: str) -> None:
    directory = tmp_path / "userinfo-ca"
    UserinfoCa.load_or_create(directory, owner_uid=UID)
    key, cert = directory / "ca.key", directory / "ca.pem"
    if damage == "key_mode":
        key.chmod(0o640)
    elif damage == "key_missing":
        key.unlink()
    elif damage == "cert_missing":
        cert.unlink()
    elif damage == "key_symlink":
        (tmp_path / "elsewhere").write_bytes(key.read_bytes())
        key.unlink()
        key.symlink_to(tmp_path / "elsewhere")
    elif damage == "foreign_cert":  # a CA without the name constraint, with the same key
        loaded = serialization.load_pem_private_key(key.read_bytes(), password=None)
        assert isinstance(loaded, ec.EllipticCurvePrivateKey)
        now = dt.datetime.now(dt.UTC)
        name = x509.Name([])
        unconstrained = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(loaded.public_key())
                         .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
                         .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                         .sign(loaded, hashes.SHA256()))  # fmt: skip
        cert.write_bytes(unconstrained.public_bytes(serialization.Encoding.PEM))
    elif damage == "without_ip_exclusions":  # a CA made before the IP exclusions: refused, never patched up
        loaded = serialization.load_pem_private_key(key.read_bytes(), password=None)
        assert isinstance(loaded, ec.EllipticCurvePrivateKey)
        now = dt.datetime.now(dt.UTC)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Histarium userinfo CA")])
        older = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(loaded.public_key())
                 .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
                 .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                 .add_extension(x509.NameConstraints(permitted_subtrees=[x509.DNSName("www.googleapis.com")],
                                                     excluded_subtrees=None), critical=True)
                 .sign(loaded, hashes.SHA256()))  # fmt: skip
        cert.write_bytes(older.public_bytes(serialization.Encoding.PEM))
    elif damage == "dir_mode":
        directory.chmod(0o755)
    with pytest.raises(UserinfoCaError):
        UserinfoCa.load_or_create(directory, owner_uid=UID + 1 if damage == "other_owner" else UID)
