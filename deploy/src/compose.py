"""The Compose project: the control plane's three containers (roadmap step 4c), no sandbox.

Sandboxes are not in it: the host launcher (``launcher/``) starts each sandbox on its own internal network and
connects only ``histarium-proxy`` to it as ``control-plane``. One image, three services, each matching its own
contract (``control_plane/AGENTS.md``, "Containers"; the launcher checks the proxy's and the operator's before
every start):

- ``operator`` (``histarium-operator``, uid 10001): the supervisor, the state store, the operator API on 8090
  (published on host loopback only) and the RPC socket for the proxy. Groups: ``histarium-cp`` (the launcher
  socket, runner secrets, attachments, the relay and git worker sockets) and ``histarium-proxy`` (to read the
  config and API keys it shares with the proxy). Its own bridge network ``<project>-operator``, which no sandbox
  and no other container joins.
- ``proxy`` (``histarium-proxy``, uid 10002): the model and forward proxy on 8080 (not published) and the runner
  relay. Group ``histarium-proxy`` only. Its own bridge network ``<project>-egress`` for upstream traffic; the
  launcher adds the sandbox networks. The shared directory (access.db, sign-ins, the RPC socket) is read-only.
- ``gitlog`` (``histarium-gitlog``, uid 10003): the dulwich commit reader. Group ``histarium-gitlog``. No network at
  all, the jobs directory read-only.

Every service: numeric non-root ``user``; ``cap_drop: [ALL]``, no added capabilities, not privileged,
``no-new-privileges``; its own host AppArmor profile (``deploy/apparmor/histarium-{operator,proxy,gitlog}``);
``read_only`` with a small ``noexec`` ``/tmp``; ``init``; bind mounts never created by Docker
(``create_host_path: false``); ``pull_policy: never``; restart unless stopped.

The document is JSON (valid Compose YAML) and is piped to ``docker compose -f -``, so no generated file is left on
disk.
"""

from __future__ import annotations

import json
from typing import Any

from .config import (
    CP_CONFIG,
    GITLOG_CONTAINER,
    GITLOG_MOUNTS,
    OPERATOR_CONTAINER,
    OPERATOR_CONTAINER_PORT,
    OPERATOR_MOUNTS,
    PROXY_CONTAINER,
    PROXY_MOUNTS,
    DeployConfig,
)

OPERATOR, PROXY, GITLOG = "operator", "proxy", "gitlog"
SERVICES = (OPERATOR, PROXY, GITLOG)
APPARMOR_PROFILES = {OPERATOR: "histarium-operator", PROXY: "histarium-proxy", GITLOG: "histarium-gitlog"}
OPERATOR_DESCRIPTORS = 65536  # the operator refuses to start below 16384 (src/operator_app/__main__.py)
"""Host AppArmor profile of each service (``deploy/apparmor/``); ``up`` refuses unless all are loaded."""


def _volumes(mounts: dict[str, bool]) -> list[dict[str, Any]]:
    return [{"type": "bind", "source": path, "target": path, "read_only": read_only,
             "bind": {"create_host_path": False}} for path, read_only in mounts.items()]  # fmt: skip


def _service(config: DeployConfig, role: str, *, uid: int, groups: list[int], mounts: dict[str, bool],
             command: list[str], memory: str, container: str) -> dict[str, Any]:  # fmt: skip
    return {
        "image": config.image,
        "pull_policy": "never",  # the image is built locally; never fetch a same-named image from a registry
        "container_name": container,
        "command": command,
        "user": f"{uid}:{uid}",
        "group_add": [str(gid) for gid in groups],
        "init": True,
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true", f"apparmor={APPARMOR_PROFILES[role]}"],
        "privileged": False,
        "tmpfs": ["/tmp:rw,noexec,nosuid,nodev,size=64m"],
        "environment": {"HISTARIUM_CP_CONFIG": CP_CONFIG},
        "volumes": _volumes(mounts),
        "healthcheck": {"test": ["CMD", "python", "-m", "src.healthcheck", role], "interval": "30s",
                        "timeout": "5s", "start_period": "10s", "retries": 3},  # fmt: skip
        "restart": "unless-stopped",
        "stop_grace_period": "20s",
        "mem_limit": memory,
        "pids_limit": config.pids_limit,
        "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}},
    }


GITLOG_SOCKET = "/var/lib/histarium-gitlog/run/gitlog.sock"


def generate_compose(config: DeployConfig, *, gids: dict[str, int] | None = None) -> dict[str, Any]:
    """The Compose document. *gids* (``cp``, ``proxy``, ``gitlog``) skips the host group lookup (tests)."""
    gid = gids or {which: config.gid(which) for which in ("cp", "proxy", "gitlog")}
    operator = _service(
        config, OPERATOR, uid=config.operator_uid, groups=[gid["cp"], gid["proxy"]], mounts=OPERATOR_MOUNTS,
        command=["python", "-m", "src.operator_app"], memory=config.operator_memory, container=OPERATOR_CONTAINER,
    )  # fmt: skip
    operator["ports"] = [{"target": OPERATOR_CONTAINER_PORT, "published": str(config.operator_port),
                          "host_ip": config.operator_bind, "protocol": "tcp"}]  # fmt: skip
    operator["networks"] = [OPERATOR]
    operator["ulimits"] = {"nofile": {"soft": OPERATOR_DESCRIPTORS, "hard": OPERATOR_DESCRIPTORS}}  # it checks
    proxy = _service(
        config, PROXY, uid=config.proxy_uid, groups=[gid["proxy"]], mounts=PROXY_MOUNTS,
        command=["python", "-m", "src.sandbox_facing"], memory=config.proxy_memory, container=PROXY_CONTAINER,
    )  # fmt: skip
    proxy["networks"] = ["egress"]
    proxy["depends_on"] = [OPERATOR]  # access.db and the RPC socket come from the operator (the proxy fails closed)
    gitlog = _service(
        config, GITLOG, uid=config.gitlog_uid, groups=[gid["gitlog"]], mounts=GITLOG_MOUNTS,
        command=["python", "-m", "src.workspace_files.gitlog_service", "--socket", GITLOG_SOCKET,
                 "--jobs", "/var/lib/histarium-gitlog/jobs", "--client-uid", str(config.operator_uid)],
        memory=config.gitlog_memory, container=GITLOG_CONTAINER,
    )  # fmt: skip
    gitlog["network_mode"] = "none"
    del gitlog["environment"]  # it reads no config (and could not: control-plane.toml is not mounted)
    gitlog["healthcheck"]["test"] = [*gitlog["healthcheck"]["test"], GITLOG_SOCKET]  # nor does its health check
    return {
        "name": config.project_name,
        "services": {OPERATOR: operator, PROXY: proxy, GITLOG: gitlog},
        "networks": {
            OPERATOR: {"name": f"{config.project_name}-operator", "driver": "bridge"},
            "egress": {"name": f"{config.project_name}-egress", "driver": "bridge"},
        },
    }


def render(compose: dict[str, Any]) -> str:
    return json.dumps(compose, indent=2) + "\n"
