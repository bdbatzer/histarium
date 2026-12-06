"""Deploy configuration: how the control plane's three containers run (roadmap step 4c).

One optional TOML file (``deploy/examples/deploy.toml`` lists every key with its
default). Unknown keys are errors. Only the standard library is used, so the
CLI runs as root with the system ``python3`` (no virtualenv needed).

The host paths are fixed and mounted at the same paths in each container
(``OPERATOR_MOUNTS``, ``PROXY_MOUNTS``, ``GITLOG_MOUNTS``): the launcher checks
each container's mounts against exactly these (``launcher.toml``,
``proxy_mounts`` / ``operator_mounts``), and the control plane's own
``control-plane.toml`` keeps its paths at their defaults. The uids must equal
``[uids]`` in ``control-plane.toml`` (every local socket checks them; ``up``
compares the two).
"""

from __future__ import annotations

import grp
import ipaddress
import re
import tomllib
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

# host path = container path -> read-only
OPERATOR_MOUNTS: dict[str, bool] = {
    "/var/lib/histarium": False,  # state.db, access.db, activity/, credentials/ (operator only)
    "/var/lib/histarium-runs": False,  # recorded runs (operator only), on a filesystem of its own
    "/var/lib/histarium-shared": False,  # access.db, credentials/ (sign-ins), operator.sock: the operator writes
    "/var/lib/histarium-proxy/relay": True,  # the proxy's runner relay socket
    "/var/lib/histarium-gitlog/jobs": False,  # confined .git copies for the git worker
    "/var/lib/histarium-gitlog/run": True,  # the git worker's socket
    "/run/histarium": True,  # launcher.sock, runner-secrets/ (the directory, not the socket)
    "/srv/histarium/sandboxes": True,
    "/srv/histarium/workspaces": True,
    "/srv/histarium/attachments": False,
    "/etc/histarium/credentials": True,
    "/etc/histarium/control-plane.toml": True,
}
PROXY_MOUNTS: dict[str, bool] = {
    "/var/lib/histarium-shared": True,  # read-only: it can use the credentials and access.db, never change them
    "/var/lib/histarium-proxy": False,  # its own logs, its relay socket and its userinfo CA (the key never leaves it)
    "/etc/histarium/credentials": True,
    "/etc/histarium/control-plane.toml": True,
}
GITLOG_MOUNTS: dict[str, bool] = {
    "/var/lib/histarium-gitlog/jobs": True,
    "/var/lib/histarium-gitlog/run": False,
}
CP_CONFIG = "/etc/histarium/control-plane.toml"
OPERATOR_CONTAINER = "histarium-operator"  # = operator_container in launcher.toml
PROXY_CONTAINER = "histarium-proxy"  # = proxy_container in launcher.toml
GITLOG_CONTAINER = "histarium-gitlog"
OPERATOR_CONTAINER_PORT = 8090
_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}(?::[A-Za-z0-9._-]{1,128})?$")


class DeployConfigError(ValueError):
    pass


@dataclass(frozen=True)
class DeployConfig:
    project_name: str = "histarium"
    image: str = "histarium-control-plane:latest"
    sandbox_base_image: str = "histarium-sandbox-base:latest"
    operator_uid: int = 10001  # the three must differ and equal [uids] in control-plane.toml
    proxy_uid: int = 10002
    gitlog_uid: int = 10003
    cp_group: str = "histarium-cp"  # launcher socket, runner secrets, attachments, the relay and git sockets (operator)
    proxy_group: str = "histarium-proxy"  # what the proxy may read: config, API keys, the shared directory
    gitlog_group: str = "histarium-gitlog"  # what the git worker may read: the jobs directory
    cp_gid: int = -1  # set to skip a group-name lookup (tests, or hosts without the group name)
    proxy_gid: int = -1
    gitlog_gid: int = -1
    operator_bind: str = "127.0.0.1"  # loopback only; Tailscale Serve proxies to it on the server
    operator_port: int = 8090
    operator_memory: str = "2g"
    proxy_memory: str = "2g"
    gitlog_memory: str = "1536m"
    pids_limit: int = 512

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.project_name):
            raise DeployConfigError("project_name must be a short lowercase name")
        for image in (self.image, self.sandbox_base_image):
            if not _IMAGE.fullmatch(image):
                raise DeployConfigError(f"invalid image reference {image!r}")
        uids = (self.operator_uid, self.proxy_uid, self.gitlog_uid)
        if min(uids) <= 0:
            raise DeployConfigError("every control-plane container must run as a non-root uid")
        if len(set(uids)) != 3:
            raise DeployConfigError("operator_uid, proxy_uid and gitlog_uid must differ")
        if 0 in (self.cp_gid, self.proxy_gid, self.gitlog_gid):
            raise DeployConfigError("a group id must not be the root group")
        try:
            bind = ipaddress.ip_address(self.operator_bind)
        except ValueError:
            raise DeployConfigError("operator_bind must be an IP address") from None
        if not bind.is_loopback:
            raise DeployConfigError("operator_bind must be a loopback address (publish to the host only)")
        if not 0 < self.operator_port < 65536:
            raise DeployConfigError("operator_port must be a TCP port")

    def gid(self, which: str) -> int:
        """The host gid of ``cp``, ``proxy`` or ``gitlog``: the ``<which>_gid`` override, else the group's."""
        override = getattr(self, f"{which}_gid")
        if override > 0:
            return int(override)
        name = getattr(self, f"{which}_group")
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError:
            raise DeployConfigError(f"host group {name!r} does not exist (sudo groupadd --system {name})") from None


def parse_config(raw: dict[str, Any]) -> DeployConfig:
    allowed = {f.name: f for f in fields(DeployConfig)}
    unknown = sorted(set(raw) - set(allowed))
    if unknown:
        raise DeployConfigError(f"unknown key(s): {', '.join(unknown)}")
    defaults = DeployConfig()
    values: dict[str, Any] = {}
    for name, value in raw.items():
        expected = type(getattr(defaults, name))
        if type(value) is not expected:
            raise DeployConfigError(f"{name} must be a {expected.__name__}")
        values[name] = value
    return DeployConfig(**values)


def load_config(path: Path | None) -> DeployConfig:
    if path is None:
        return DeployConfig()
    try:
        with open(path, "rb") as handle:
            return parse_config(tomllib.load(handle))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise DeployConfigError(f"cannot read {path}: {exc}") from None
