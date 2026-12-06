from __future__ import annotations

import json
from typing import Any

import yaml  # type: ignore[import-untyped]

from src.compose import GITLOG, OPERATOR, PROXY, generate_compose, render
from src.config import DeployConfig

GIDS = {"cp": 4242, "proxy": 4343, "gitlog": 4444}


def _compose(config: DeployConfig | None = None) -> dict[str, Any]:
    return generate_compose(config or DeployConfig(), gids=GIDS)


def _service(name: str, config: DeployConfig | None = None) -> dict[str, Any]:
    return _compose(config)["services"][name]


def _mounts(name: str) -> dict[str, bool]:
    return {m["target"]: m["read_only"] for m in _service(name)["volumes"]}


def test_three_containers_and_no_sandbox() -> None:
    compose = _compose()
    assert list(compose["services"]) == [OPERATOR, PROXY, GITLOG]
    assert compose["name"] == "histarium"
    assert compose["networks"] == {
        "operator": {"name": "histarium-operator", "driver": "bridge"},
        "egress": {"name": "histarium-egress", "driver": "bridge"},
    }
    assert not any(network.get("internal") for network in compose["networks"].values())


def test_every_container_is_hardened_under_its_own_profile() -> None:
    for name, uid in ((OPERATOR, 10001), (PROXY, 10002), (GITLOG, 10003)):
        service = _service(name)
        assert service["container_name"] == f"histarium-{name}"
        assert service["user"] == f"{uid}:{uid}"
        assert service["cap_drop"] == ["ALL"] and "cap_add" not in service
        assert service["privileged"] is False and service["read_only"] is True and service["init"] is True
        assert service["security_opt"] == ["no-new-privileges:true", f"apparmor=histarium-{name}"]
        assert service["pull_policy"] == "never"
        assert all(m["type"] == "bind" and m["bind"] == {"create_host_path": False} for m in service["volumes"])
        assert all(m["source"] == m["target"] for m in service["volumes"])  # what the launcher compares
        assert not any("docker.sock" in m["source"] for m in service["volumes"])


def test_groups_give_launcher_and_runner_access_to_the_operator_only() -> None:
    assert _service(OPERATOR)["group_add"] == ["4242", "4343"]
    assert _service(PROXY)["group_add"] == ["4343"]
    assert _service(GITLOG)["group_add"] == ["4444"]


def test_the_proxy_has_no_operator_authority() -> None:
    assert _mounts(PROXY) == {
        "/var/lib/histarium-shared": True,  # read-only: access.db, sign-ins, the RPC socket
        "/var/lib/histarium-proxy": False,
        "/etc/histarium/credentials": True,
        "/etc/histarium/control-plane.toml": True,
    }
    for forbidden in ("/var/lib/histarium", "/run/histarium", "/srv/histarium/sandboxes", "/srv/histarium/workspaces",
                      "/srv/histarium/attachments", "/var/lib/histarium-gitlog/jobs"):  # fmt: skip
        assert forbidden not in _mounts(PROXY)
    assert _service(PROXY)["networks"] == ["egress"] and "ports" not in _service(PROXY)


def test_operator_mounts_and_its_own_network() -> None:
    assert _mounts(OPERATOR) == {
        "/var/lib/histarium": False,
        "/var/lib/histarium-runs": False,  # the recordings, on a filesystem of their own
        "/var/lib/histarium-shared": False,
        "/var/lib/histarium-proxy/relay": True,
        "/var/lib/histarium-gitlog/jobs": False,
        "/var/lib/histarium-gitlog/run": True,
        "/run/histarium": True,
        "/srv/histarium/sandboxes": True,
        "/srv/histarium/workspaces": True,
        "/srv/histarium/attachments": False,
        "/etc/histarium/credentials": True,
        "/etc/histarium/control-plane.toml": True,
    }
    assert _service(OPERATOR)["networks"] == ["operator"]  # never the proxy's egress network, never a sandbox's


def test_only_the_proxy_can_read_its_userinfo_ca_key() -> None:
    """The proxy signs Antigravity's token-check certificate with a CA whose key it keeps in
    /var/lib/histarium-proxy/userinfo-ca: no other container mounts that directory or anything above it (the operator
    gets only the relay socket's directory, read-only), and the operator's AppArmor profile denies it as well."""
    from pathlib import Path

    ca = Path("/var/lib/histarium-proxy/userinfo-ca")
    assert _mounts(PROXY)["/var/lib/histarium-proxy"] is False  # the proxy's own, read-write
    for name in (OPERATOR, GITLOG):
        for target in _mounts(name):
            assert not (ca == Path(target) or ca.is_relative_to(target)), (name, target)
    profile = (Path(__file__).resolve().parents[1] / "apparmor" / "histarium-operator").read_text()
    assert "deny /var/lib/histarium-proxy/userinfo-ca/** rwklx," in profile


def test_the_git_worker_has_no_network_and_only_its_directories() -> None:
    service = _service(GITLOG)
    assert service["network_mode"] == "none" and "networks" not in service and "ports" not in service
    assert _mounts(GITLOG) == {"/var/lib/histarium-gitlog/jobs": True, "/var/lib/histarium-gitlog/run": False}
    assert "--client-uid" in service["command"] and service["command"][-1] == "10001"
    assert "environment" not in service  # no config, no credentials


def test_operator_port_is_loopback_only_and_8080_is_not_published() -> None:
    [port] = _service(OPERATOR)["ports"]
    assert port == {"target": 8090, "published": "8090", "host_ip": "127.0.0.1", "protocol": "tcp"}
    custom = _service(OPERATOR, DeployConfig(operator_bind="::1", operator_port=9443))
    assert custom["ports"][0]["host_ip"] == "::1" and custom["ports"][0]["published"] == "9443"
    assert all("expose" not in s for s in _compose()["services"].values())


def test_commands_and_health_checks() -> None:
    assert _service(OPERATOR)["command"] == ["python", "-m", "src.operator_app"]
    assert _service(PROXY)["command"] == ["python", "-m", "src.sandbox_facing"]
    for name in (OPERATOR, PROXY):
        assert _service(name)["healthcheck"]["test"] == ["CMD", "python", "-m", "src.healthcheck", name]
    # The git worker has no control-plane.toml: its check is given the socket, as the worker itself is.
    socket = "/var/lib/histarium-gitlog/run/gitlog.sock"
    assert _service(GITLOG)["healthcheck"]["test"] == ["CMD", "python", "-m", "src.healthcheck", GITLOG, socket]
    assert _service(GITLOG)["command"][3:5] == ["--socket", socket]


def test_no_stale_environment_or_sandbox_settings() -> None:
    text = render(_compose())
    for stale in ("sandbox-base", "agent-net", "ANTHROPIC_API_KEY", "AUTH_MODE", "SECURITY_PROFILES", "NET_ADMIN",
                  "/var/lib/cp", "claude-home", "seccomp", "INSTANCE_NAME", "src.main",
                  "apparmor=histarium-control-plane"):  # fmt: skip
        assert stale not in text, stale


def test_render_is_valid_compose_yaml() -> None:
    text = render(_compose())
    assert yaml.safe_load(text) == json.loads(text)


def test_the_operator_gets_the_descriptors_it_checks_for_at_start() -> None:
    """Review N5: the operator refuses to start below 16384 open files; deploy gives it 65536."""
    assert _service(OPERATOR)["ulimits"] == {"nofile": {"soft": 65536, "hard": 65536}}
