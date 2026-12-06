from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from src.config import (
    GITLOG_MOUNTS,
    OPERATOR_MOUNTS,
    PROXY_MOUNTS,
    DeployConfig,
    DeployConfigError,
    load_config,
    parse_config,
)

REPO = Path(__file__).resolve().parents[2]
EXAMPLE = REPO / "deploy" / "examples" / "deploy.toml"


def test_example_lists_every_key_with_its_default() -> None:
    raw = tomllib.loads(EXAMPLE.read_text())
    assert parse_config(raw) == DeployConfig()
    assert load_config(None) == DeployConfig()
    assert set(raw) | {"cp_gid", "proxy_gid", "gitlog_gid"} == {name for name in DeployConfig.__dataclass_fields__}


@pytest.mark.parametrize(
    "raw",
    [
        {"operator_bind": "0.0.0.0"},
        {"operator_bind": "192.168.1.10"},
        {"operator_bind": "localhost"},
        {"operator_uid": 0},
        {"proxy_uid": 0},
        {"proxy_uid": 10001},  # the proxy must not share the operator's uid
        {"gitlog_uid": 10002},
        {"cp_gid": 0},
        {"image": "Bad Image"},
        {"surprise": True},
        {"operator_uid": "10001"},
        {"operator_port": 70000},
        {"state_dir": "/var/lib/histarium"},  # host paths are fixed now (the launcher checks them)
    ],
)
def test_invalid_settings_are_refused(raw: dict[str, object]) -> None:
    with pytest.raises(DeployConfigError):
        parse_config(raw)


def test_ipv6_loopback_is_allowed() -> None:
    assert parse_config({"operator_bind": "::1"}).operator_bind == "::1"


def test_group_lookup() -> None:
    assert DeployConfig(cp_gid=4242).gid("cp") == 4242
    with pytest.raises(DeployConfigError, match="groupadd"):
        DeployConfig(proxy_group="no-such-group-histarium").gid("proxy")


def test_mounts_match_the_control_plane_defaults() -> None:
    cp = tomllib.loads((REPO / "control_plane" / "examples" / "control-plane.toml").read_text())
    assert cp["state_dir"] in OPERATOR_MOUNTS and cp["state_dir"] not in PROXY_MOUNTS
    assert cp["shared_dir"] in OPERATOR_MOUNTS and PROXY_MOUNTS[cp["shared_dir"]] is True
    assert Path(cp["rpc_socket"]).parent == Path(cp["shared_dir"])
    assert cp["proxy_state_dir"] in PROXY_MOUNTS and Path(cp["relay_socket"]).parent in map(Path, OPERATOR_MOUNTS)
    assert cp["gitlog_jobs_dir"] in GITLOG_MOUNTS and Path(cp["gitlog_socket"]).parent in map(Path, GITLOG_MOUNTS)
    for name in ("definitions_root", "workspace_root", "attachments_root", "credentials_dir"):
        assert cp[name] in OPERATOR_MOUNTS, name
    assert Path(cp["launcher_socket"]).parent == Path(cp["runner_secrets_dir"]).parent
    assert str(Path(cp["launcher_socket"]).parent) in OPERATOR_MOUNTS
    assert str(Path(cp["launcher_socket"]).parent) not in PROXY_MOUNTS
    assert cp["uids"] == {"operator": 10001, "proxy": 10002, "gitlog": 10003}


def test_mounts_match_what_the_launcher_checks() -> None:
    launcher = tomllib.loads((REPO / "launcher" / "examples" / "launcher.toml").read_text())
    as_modes = {path: "ro" if read_only else "rw" for path, read_only in PROXY_MOUNTS.items()}
    assert launcher["proxy_mounts"] == as_modes
    assert launcher["operator_mounts"] == {p: "ro" if ro else "rw" for p, ro in OPERATOR_MOUNTS.items()}
    assert launcher["proxy_container"] == "histarium-proxy" and launcher["operator_container"] == "histarium-operator"


def test_uids_and_apparmor_profiles_match_what_the_launcher_checks() -> None:
    from src.compose import APPARMOR_PROFILES, OPERATOR, PROXY

    launcher = tomllib.loads((REPO / "launcher" / "examples" / "launcher.toml").read_text())
    deploy = DeployConfig()
    assert (launcher["proxy_uid"], launcher["operator_uid"]) == (deploy.proxy_uid, deploy.operator_uid)
    assert launcher["proxy_apparmor_profile"] == APPARMOR_PROFILES[PROXY]
    assert launcher["operator_apparmor_profile"] == APPARMOR_PROFILES[OPERATOR]
