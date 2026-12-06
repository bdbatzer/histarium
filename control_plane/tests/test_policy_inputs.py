"""Address policy, upstream credential files, config loading and token parsing."""

from __future__ import annotations

import base64
import ipaddress
from pathlib import Path

import pytest
from conftest import MINIMAL_CONFIG
from shared_data.common import ModelProvider

from src.config import ConfigError, load_config, parse_config
from src.providers import PROVIDER_SPECS, CredentialError, load_upstream_credentials
from src.security.addresses import forbidden_reason, looks_like_ip_literal, parse_ip
from src.tokens import bearer_value, looks_like_token, mint_session_token, proxy_authorization_token


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "100.127.255.254",
        "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1", "::1", "fe80::1", "fd7a:115c:a1e0::1",
        "fc00::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "fd00:ec2::254", "::",
    ],
)  # fmt: skip
def test_forbidden_addresses(address: str) -> None:
    assert forbidden_reason(ipaddress.ip_address(address)) is not None


@pytest.mark.parametrize("address", ["93.184.216.34", "151.101.0.223", "2606:4700::6810:84e5"])
def test_public_addresses(address: str) -> None:
    assert forbidden_reason(ipaddress.ip_address(address)) is None


def test_own_address_is_forbidden() -> None:
    own = ipaddress.ip_address("93.184.216.34")
    assert forbidden_reason(own, own_addresses=[own]) == "control-plane address"


@pytest.mark.parametrize("host", ["127.1", "0x7f000001", "2130706433", "[::1]", "::1", "1.2.3.4"])
def test_ip_literals(host: str) -> None:
    assert looks_like_ip_literal(host)


def test_hostnames_are_not_literals() -> None:
    assert not looks_like_ip_literal("pypi.org")
    assert parse_ip("[::1]") == ipaddress.ip_address("::1")


def _write(path: Path, text: str, mode: int = 0o600) -> None:
    path.write_text(text)
    path.chmod(mode)


def test_credentials_load(tmp_path: Path) -> None:
    _write(tmp_path / "anthropic.env", "# operator-installed\nANTHROPIC_API_KEY='sk-ant-api03-abcdef'\n")
    _write(tmp_path / "openai.env", "OPENAI_API_KEY=sk-proj-12345678\n", 0o640)
    creds = load_upstream_credentials(tmp_path)
    assert creds[ModelProvider.ANTHROPIC].kind == "api_key"
    assert creds[ModelProvider.ANTHROPIC].value == "sk-ant-api03-abcdef"
    assert "sk-ant" not in repr(creds[ModelProvider.ANTHROPIC])
    assert creds[ModelProvider.OPENAI].kind == "api_key"
    assert ModelProvider.GOOGLE not in creds


@pytest.mark.parametrize(
    "text,mode",
    [
        ("ANTHROPIC_API_KEY=sk-ant-api-123456\n", 0o604),  # world-readable
        ("ANTHROPIC_API_KEY=sk-ant-api-123456\n", 0o620),  # group-writable
        ("ANTHROPIC_API_KEY=aaaaaaaaaa\nANTHROPIC_API_KEY=bbbbbbbbbb\n", 0o600),  # two credentials
        ("CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-abcdef\n", 0o600),  # the Claude sign-in lives in the state dir
        ("OPENAI_API_KEY=sk-12345678\n", 0o600),  # wrong provider key
        ("ANTHROPIC_API_KEY=short\n", 0o600),
    ],
)
def test_unsafe_or_malformed_credentials(tmp_path: Path, text: str, mode: int) -> None:
    _write(tmp_path / "anthropic.env", text, mode)
    with pytest.raises(CredentialError) as info:
        load_upstream_credentials(tmp_path)
    assert "sk-" not in str(info.value)


@pytest.mark.parametrize("text", ["GEMINI_API_KEY=AIzaSyOPERATORKEY0001\n", "GOOGLE_API_KEY=AIza0001abcd\n", ""])
def test_google_has_no_api_key_mode(tmp_path: Path, text: str) -> None:
    """One credential mode per provider: Google is the control plane's own sign-in, never a google.env key."""
    _write(tmp_path / "google.env", text)
    with pytest.raises(CredentialError, match="google.env is not used"):
        load_upstream_credentials(tmp_path)


def test_credential_symlink_is_refused(tmp_path: Path) -> None:
    _write(tmp_path / "real", "ANTHROPIC_API_KEY=sk-ant-api-123456\n")
    (tmp_path / "anthropic.env").symlink_to(tmp_path / "real")
    with pytest.raises(CredentialError):
        load_upstream_credentials(tmp_path)


def test_provider_allowlist() -> None:
    spec = PROVIDER_SPECS[ModelProvider.ANTHROPIC]
    assert spec.allows("POST", "/v1/messages") and spec.allows("post", "/v1/messages/count_tokens")
    assert not spec.allows("GET", "/v1/messages") and not spec.allows("POST", "/v1/complete")
    google = PROVIDER_SPECS[ModelProvider.GOOGLE]
    assert google.allows("POST", "/v1internal:streamGenerateContent")
    assert google.allows("GET", "/v1internal/cascadeNuxes")
    assert not google.allows("GET", "/v1internal:streamGenerateContent")
    # telemetry is answered by the proxy itself, never forwarded; anything agy does not need is refused
    for path in ("/v1internal:recordTrajectoryAnalytics", "/v1internal:setUserSettings", "/v1internal:onboardUser",
                 "/v1internal:countTokens", "/v1beta/models/gemini:streamGenerateContent"):
        assert not google.allows("POST", path), path


def test_the_config_file_and_the_held_bytes_limit_are_required(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="missing.toml"):
        load_config(tmp_path / "missing.toml")
    with pytest.raises(ConfigError, match=r"\[sandbox_facing\] is required"):
        parse_config({})
    with pytest.raises(ConfigError, match="sandbox_facing.max_held_bytes_per_sandbox is required"):
        parse_config({"sandbox_facing": {"port": 8080}})
    with pytest.raises(ConfigError, match="must be positive"):
        parse_config({"sandbox_facing": {"max_held_bytes_per_sandbox": 0}})
    config = parse_config(MINIMAL_CONFIG)
    assert config.sandbox_facing.port == 8080 and config.operator.port == 8090
    assert config.sandbox_facing.max_held_bytes_per_sandbox == 1024
    assert config.state_db == Path("/var/lib/histarium/state.db")
    assert config.network_binding


def test_config_parses_upstreams(tmp_path: Path) -> None:
    path = tmp_path / "cp.toml"
    path.write_text(
        'state_dir = "/data"\n'
        "[sandbox_facing]\nport = 9000\nwatch_interval_seconds = 1\nmax_held_bytes_per_sandbox = 1024\n"
        '[providers.anthropic]\nupstream = "https://anthropic.example.net/"\n'
    )
    config = load_config(path)
    assert config.state_dir == Path("/data") and config.sandbox_facing.port == 9000
    assert config.upstreams[ModelProvider.ANTHROPIC] == "https://anthropic.example.net"


@pytest.mark.parametrize(
    "raw",
    [
        {"unknown": 1},
        {"sandbox_facing": {"port": "8080", "max_held_bytes_per_sandbox": 1024}},
        {"providers": {"anthropic": {"upstream": "http://insecure.example"}}},
        {"providers": {"nope": {"upstream": "https://x.example"}}},
        {"state_dir": "relative"},
        {"approvals": {"egress_ttl_seconds": 7200}},
    ],
)
def test_config_rejects(raw: dict) -> None:
    with pytest.raises(ConfigError):
        parse_config({**MINIMAL_CONFIG, **raw})


def test_example_config_parses() -> None:
    load_config(Path(__file__).resolve().parents[1] / "examples" / "control-plane.toml")


def test_unknown_top_level_keys_are_refused() -> None:
    with pytest.raises(ConfigError, match="secret_rules"):  # secret rules live in each sandbox.yaml only
        parse_config({**MINIMAL_CONFIG, "secret_rules": [{"name": "x", "action": "warn", "regex": ".*"}]})


def test_token_parsing() -> None:
    token = mint_session_token()
    assert looks_like_token(token) and len(token) == 47
    assert bearer_value(f"Bearer {token}") == token and bearer_value("Basic x") is None
    basic = "Basic " + base64.b64encode(f"histarium:{token}".encode()).decode()
    assert proxy_authorization_token(basic) == token
    assert proxy_authorization_token(f"Bearer {token}") == token
    assert proxy_authorization_token("Basic !!!") is None
    assert proxy_authorization_token("Basic " + base64.b64encode(b"nopassword").decode()) is None
