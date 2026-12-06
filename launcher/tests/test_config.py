"""Config loading is strict; overlapping or relative roots and unsafe host layouts are refused."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from conftest import SECCOMP_SOURCE, Host, current_group_name, make_host
from histarium_launcher.config import (
    SECCOMP_DENY_ACTIONS,
    ConfigError,
    LauncherConfig,
    check_host,
    check_seccomp_content,
    check_trusted_inputs,
    load_config,
    parse_config,
    paths_overlap,
)

BASE = {
    "definitions_root": "/srv/g/defs",
    "workspace_root": "/srv/g/ws",
    "attachments_root": "/srv/g/att",
    "runner_secrets_dir": "/run/g/secrets",
    "seccomp_profile_sha256": "0" * 64,
    "operator_uid": 10001,
    "proxy_uid": 10002,
}


def toml(**values: object) -> str:
    merged = {**BASE, **values}
    lines = []
    for key, value in merged.items():
        lines.append(f"{key} = {json.dumps(value)}")
    return "\n".join(lines) + "\n"


def test_defaults_are_valid() -> None:
    config = LauncherConfig(seccomp_profile_sha256="a" * 64, operator_uid=10001, proxy_uid=10002)
    assert config.socket_path == "/run/histarium/launcher.sock"
    assert config.control_plane_group == "histarium-cp"


@pytest.mark.parametrize("key, value", [("operator_uid", 10001), ("proxy_uid", 10002)])
def test_the_container_uids_are_required_with_no_default(key: str, value: int) -> None:
    """The uids the control-plane containers must run as (and the only peer allowed to thaw, the operator's) are
    never a default the host did not write down."""
    text = toml()
    assert getattr(parse_config(text), key) == value
    with pytest.raises(ConfigError, match=key):
        parse_config(text.replace(f"{key} = {value}\n", ""))


@pytest.mark.parametrize(
    "mounts",
    [
        {"/run/histarium": "ro"},  # the launcher socket's directory (and the runner secrets)
        {"/run/g/secrets": "ro"},  # the runner secrets
        {"/var/run/docker.sock": "ro"},
        {"/srv/histarium": "ro"},  # contains the launcher's roots
        {"/srv/g/ws": "ro"},  # the workspaces
        {"/var/lib/histarium-shared": "rwx"},
    ],
)
def test_the_proxy_contract_never_allows_launcher_paths(mounts: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        LauncherConfig(**BASE, proxy_mounts=mounts)  # type: ignore[arg-type]
    with pytest.raises(ConfigError):
        parse_config(toml() + "[proxy_mounts]\n" + "".join(f'"{k}" = "{v}"\n' for k, v in mounts.items()))


def test_parse_minimal() -> None:
    config = parse_config(toml(stop_timeout_seconds=20, allowed_peer_uids=[1001]))
    assert config.stop_timeout_seconds == 20
    assert config.allowed_peer_uids == (1001,)


def test_trailing_slash_normalized() -> None:
    assert parse_config(toml(workspace_root="/srv/g/ws/")).workspace_root == "/srv/g/ws"


@pytest.mark.parametrize(
    "text",
    [
        toml(unknown_key="x"),
        toml(stop_timeout_seconds="10"),
        toml(stop_timeout_seconds=0),
        toml(stop_timeout_seconds=1000),
        toml(stop_timeout_seconds=61),
        toml(seccomp_profile_sha256="abc"),
        toml(seccomp_profile_sha256="A" * 64),
        "definitions_root = \"/srv/g/defs\"\n",  # missing seccomp_profile_sha256
        toml(require_isolated_gateway="yes"),
        toml(allowed_peer_uids=["1000"]),
        toml(proxy_container="cp name"),
        toml(proxy_container="histarium-operator"),  # the same container for both roles
        toml(proxy_uid=10001),  # the same uid for both roles
        toml(operator_uid=0),
        toml(proxy_apparmor_profile="unconfined profile"),
        toml(control_plane_group="Bad Group"),
        "definitions_root = ",
        "[section]\nkey = 1\n",
    ],
)
def test_strict_parsing(text: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(text)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("workspace_root", "srv/ws"),
        ("workspace_root", "./ws"),
        ("workspace_root", "/srv/../etc"),
        ("workspace_root", "/srv/a,b"),
        ("workspace_root", '/srv/a"b'),
        ("workspace_root", "/srv/a\nb"),
        ("workspace_root", "/"),
        ("workspace_root", "//srv/ws"),
        ("workspace_root", "/srv//ws"),
        ("workspace_root", "/srv/./ws"),
        ("workspace_root", "/srv/a b"),
        ("workspace_root", "/srv/a:b"),
        ("workspace_root", "/srv/a=b"),
        ("workspace_root", "/srv/a\\b"),
        ("workspace_root", "/srv/a\u2028b"),
        ("workspace_root", "/srv/caf\u00e9"),
        ("seccomp_profile", "seccomp.json"),
        ("socket_path", "launcher.sock"),
        ("docker_binary", "docker"),
    ],
)
def test_paths_must_be_absolute_and_safe(key: str, value: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(toml(**{key: value}))


@pytest.mark.parametrize(
    "overrides",
    [
        {"workspace_root": "/srv/g/defs"},  # equal
        {"workspace_root": "/srv/g/defs/ws"},  # nested inside
        {"definitions_root": "/srv/g/ws/defs"},  # definitions inside workspaces
        {"attachments_root": "/srv/g/ws/demo/att"},
        {"attachments_root": "/srv"},  # contains everything
        {"runner_secrets_dir": "/srv/g/att/secrets"},
        {"runner_secrets_dir": "/srv/g/defs"},
        {"definitions_root": "/srv/g/att"},
        {"harness_state_root": "/srv/g/ws/demo/state"},  # harness state inside a workspace
        {"harness_state_root": "/srv/g/att"},
    ],
)
def test_overlapping_roots_refused(overrides: dict[str, str]) -> None:
    with pytest.raises(ConfigError, match="must not be the same directory or nested"):
        parse_config(toml(**overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"seccomp_profile": "/srv/g/ws/seccomp.json"},
        {"seccomp_profile": "/srv/g/att/seccomp.json"},
        {"seccomp_profile": "/run/g/secrets/seccomp.json"},
        {"socket_path": "/srv/g/ws/l.sock"},
        {"socket_path": "/srv/g/defs/l.sock"},
        {"socket_path": "/run/g/secrets/l.sock"},
    ],
)
def test_profile_and_socket_not_in_writable_roots(overrides: dict[str, str]) -> None:
    with pytest.raises(ConfigError, match="must not be inside"):
        parse_config(toml(**overrides))


def test_siblings_with_common_prefix_do_not_overlap() -> None:
    assert not paths_overlap(Path("/srv/ws"), Path("/srv/ws2"))
    assert paths_overlap(Path("/srv/ws"), Path("/srv/ws/a"))


def test_load_config_file(tmp_path: Path) -> None:
    path = tmp_path / "launcher.toml"
    path.write_text(toml())
    assert load_config(path).workspace_root == "/srv/g/ws"
    path.write_text("x" * (70 * 1024))
    with pytest.raises(ConfigError, match="exceeds"):
        load_config(path)
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_config(path)
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "missing.toml")


def test_errors_do_not_echo_values() -> None:
    with pytest.raises(ConfigError) as info:
        parse_config(toml(proxy_container="s3cr3t value"))
    assert "s3cr3t" not in str(info.value)


# ---------------------------------------------------------------------------
# Host checks
# ---------------------------------------------------------------------------


def test_check_host_ok(host: Host) -> None:
    assert check_host(host.config) == host.gid


def test_check_host_symlinked_roots_overlap(short_base: Path) -> None:
    host = make_host(short_base)
    alias = short_base / "ws-alias"
    alias.symlink_to(host.definitions)
    config = host.config.model_copy(update={"workspace_root": str(alias)})
    with pytest.raises(ConfigError, match="resolve to the same or nested"):
        check_host(config)


def test_check_host_seccomp_resolving_into_workspace(short_base: Path) -> None:
    host = make_host(short_base)
    inside = host.workspaces / "seccomp.json"
    inside.write_text(host.seccomp.read_text())
    link = short_base / "etc" / "link.json"
    link.symlink_to(inside)
    config = host.config.model_copy(update={"seccomp_profile": str(link)})
    with pytest.raises(ConfigError, match="resolves inside workspace_root"):
        check_host(config)


def test_check_host_missing_root(short_base: Path) -> None:
    host = make_host(short_base)
    config = host.config.model_copy(update={"definitions_root": str(short_base / "nope")})
    with pytest.raises(ConfigError, match="does not exist"):
        check_host(config)


def test_check_host_attachments_root_group_writable(host: Host) -> None:
    os.chmod(host.attachments, 0o775)
    with pytest.raises(ConfigError, match="writable by group or others"):
        check_host(host.config)


def test_check_host_harness_state_root_must_be_the_launchers_and_not_writable(host: Host) -> None:
    os.chmod(host.harness_state, 0o777)
    with pytest.raises(ConfigError, match="harness_state_root"):
        check_host(host.config)
    os.chmod(host.harness_state, 0o755)
    host.harness_state.rmdir()
    with pytest.raises(ConfigError, match="harness_state_root .* does not exist"):
        check_host(host.config)


def test_check_host_attachments_root_symlink(short_base: Path) -> None:
    host = make_host(short_base)
    real = short_base / "att-real"
    real.mkdir(mode=0o755)
    host.attachments.rmdir()
    host.attachments.symlink_to(real)
    with pytest.raises(ConfigError, match="must be a directory"):
        check_host(host.config)


def test_check_host_existing_secrets_dir_world_writable(host: Host) -> None:
    host.secrets.mkdir()
    os.chmod(host.secrets, 0o777)
    with pytest.raises(ConfigError, match="runner_secrets_dir"):
        check_host(host.config)


def _pin(host: Host, content: str) -> LauncherConfig:
    host.seccomp.write_text(content)
    return host.config.model_copy(update={"seccomp_profile_sha256": hashlib.sha256(content.encode()).hexdigest()})


@pytest.mark.parametrize(
    "default_action",
    ["SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_TRACE", "SCMP_ACT_TRAP", "SCMP_ACT_NOTIFY", "bogus", None],
)
def test_seccomp_default_action_must_deny(host: Host, default_action: str | None) -> None:
    config = _pin(host, json.dumps({"defaultAction": default_action, "syscalls": []}))
    with pytest.raises(ConfigError, match="defaultAction"):
        check_host(config)


@pytest.mark.parametrize("default_action", sorted(SECCOMP_DENY_ACTIONS))
def test_seccomp_deny_default_actions_accepted(host: Host, default_action: str) -> None:
    check_host(_pin(host, json.dumps({"defaultAction": default_action, "syscalls": []})))


@pytest.mark.parametrize("rule_action", ["SCMP_ACT_LOG", "SCMP_ACT_TRACE", "SCMP_ACT_NOTIFY", None])
def test_seccomp_rule_actions_restricted(host: Host, rule_action: str | None) -> None:
    profile = {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["read"], "action": rule_action}]}
    with pytest.raises(ConfigError, match="rule actions"):
        check_host(_pin(host, json.dumps(profile)))


@pytest.mark.parametrize("content", ["[]", "not json", '{"syscalls": []}'])
def test_check_host_rejects_broken_seccomp(host: Host, content: str) -> None:
    with pytest.raises(ConfigError, match="seccomp_profile"):
        check_host(_pin(host, content))


def test_seccomp_hash_mismatch_refused(host: Host) -> None:
    host.seccomp.write_text(host.seccomp.read_text().replace("SCMP_ACT_ERRNO", "SCMP_ACT_KILL", 1))
    with pytest.raises(ConfigError, match="does not match seccomp_profile_sha256"):
        check_host(host.config)


def test_repo_seccomp_profile_passes_content_checks() -> None:
    check_seccomp_content(SECCOMP_SOURCE.read_bytes())


@pytest.mark.parametrize("target", ["definitions", "workspaces", "seccomp", "docker"])
def test_trusted_inputs_must_not_be_group_writable(host: Host, target: str) -> None:
    path = getattr(host, target)
    os.chmod(path, 0o664 if target == "seccomp" else 0o775)
    with pytest.raises(ConfigError, match="writable by group or others"):
        check_trusted_inputs(host.config)


def test_trusted_inputs_must_be_owned_by_root_or_launcher(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    import histarium_launcher.config as config_mod

    monkeypatch.setattr(config_mod.os, "geteuid", lambda: os.getuid() + 4242)
    with pytest.raises(ConfigError, match="owned by root or the launcher"):
        check_trusted_inputs(host.config)


def test_definitions_root_symlink_refused(short_base: Path) -> None:
    host = make_host(short_base)
    real = short_base / "defs-real"
    real.mkdir(mode=0o755)
    alias = short_base / "defs-link"
    alias.symlink_to(real)
    with pytest.raises(ConfigError, match="not a symlink"):
        check_trusted_inputs(host.config.model_copy(update={"definitions_root": str(alias)}))


def test_check_host_unknown_group(short_base: Path) -> None:
    host = make_host(short_base, control_plane_group="no-such-group-xyz")
    with pytest.raises(ConfigError, match="does not exist"):
        check_host(host.config)


def test_check_host_docker_binary_not_executable(host: Host) -> None:
    host.docker.chmod(0o644)
    with pytest.raises(ConfigError, match="docker_binary"):
        check_host(host.config)


def test_current_group_resolves() -> None:
    assert current_group_name()


def test_example_config_parses_and_pins_the_repo_profile() -> None:
    example = Path(__file__).resolve().parents[1] / "examples" / "launcher.toml"
    config = parse_config(example.read_text())
    assert config.seccomp_profile_sha256 == hashlib.sha256(SECCOMP_SOURCE.read_bytes()).hexdigest()
    assert config == LauncherConfig(seccomp_profile_sha256=config.seccomp_profile_sha256, operator_uid=10001,
                                    proxy_uid=10002)
