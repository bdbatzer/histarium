"""Optional end-to-end test against a real Docker engine. Skipped by default.

Run it on a machine with Docker (the Lima VM or the server; Docker Desktop works
for everything except Landlock, which this test does not need):

    cd launcher
    HISTARIUM_LAUNCHER_DOCKER_TESTS=1 \\
    HISTARIUM_LAUNCHER_TEST_IMAGE=sandbox-base \\
    uv run python -m pytest tests/test_integration_docker.py -v

``HISTARIUM_LAUNCHER_TEST_IMAGE`` must be a *local* image (the launcher uses
``--pull never``) whose default command keeps running, such as the
``sandbox-base`` image ``deploy`` builds (``CMD ["sleep", "infinity"]``). The
test creates and removes its own containers and network, all named with a
random ``it-`` prefix, plus a stand-in control-plane container from the same
image.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from conftest import make_host
from histarium_launcher.actions import Launcher
from histarium_launcher.engine import (
    ISOLATED_GATEWAY_MIN_VERSION,
    DockerEngine,
    SubprocessDockerRunner,
    parse_version,
)
from histarium_launcher.secrets_store import prepare_secrets_dir
from shared_data.launcher import LauncherAction, LauncherRequest, SandboxState

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        os.environ.get("HISTARIUM_LAUNCHER_DOCKER_TESTS") != "1", reason="set HISTARIUM_LAUNCHER_DOCKER_TESTS=1"
    ),
]

IMAGE = os.environ.get("HISTARIUM_LAUNCHER_TEST_IMAGE", "sandbox-base")


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


def inspect(kind: str, name: str) -> dict[str, Any]:
    return json.loads(docker(kind, "inspect", name).stdout)[0]


@pytest.fixture
def env(short_base: Path) -> Iterator[tuple[Any, str, str]]:
    if shutil.which("docker") is None or docker("image", "inspect", IMAGE, check=False).returncode != 0:
        pytest.skip(f"docker or local image {IMAGE!r} not available")
    suffix = secrets.token_hex(3)
    name, cp = f"it-{suffix}", f"it-cp-{suffix}"
    operator = f"it-op-{suffix}"
    # Stand-in control plane: the proxy and the operator, each matching its contract (no mounts configured here).
    # Needs the host AppArmor profiles deploy installs (deploy/apparmor/), as the sandbox's own does.
    common = ("--cap-drop", "ALL", "--read-only", "--init", "--label", "histarium.test=1",
              "--security-opt", "no-new-privileges:true")  # fmt: skip
    docker("run", "-d", "--name", cp, "--user", "10002:10002", "--security-opt", "apparmor=histarium-proxy",
           *common, IMAGE)  # fmt: skip
    docker("run", "-d", "--name", operator, "--user", "10001:10001", "--group-add", str(os.getgid()),
           "--security-opt", "apparmor=histarium-operator", *common, IMAGE)  # fmt: skip
    host = make_host(
        short_base,
        docker_binary=os.path.realpath(shutil.which("docker") or ""),
        proxy_container=cp,
        operator_container=operator,
        proxy_mounts={},
        operator_mounts={},
    )
    host.add_project(name, image=IMAGE)
    try:
        yield host, name, cp
    finally:
        docker("rm", "-f", f"histarium-sbx-{name}", cp, operator, check=False)
        docker("network", "rm", f"histarium-sbx-{name}", check=False)


async def test_lifecycle_against_real_docker(env: tuple[Any, str, str]) -> None:
    host, name, cp = env
    prepare_secrets_dir(host.secrets, host.gid)
    launcher = Launcher(host.config, DockerEngine(host.config, SubprocessDockerRunner()), host.gid)

    async def act(action: LauncherAction) -> SandboxState:
        response = await launcher.handle(LauncherRequest(action=action, sandbox=name))
        assert response.ok, response
        return response.state

    assert await act(LauncherAction.START) is SandboxState.RUNNING
    info = inspect("container", f"histarium-sbx-{name}")
    hc = info["HostConfig"]
    assert hc["ReadonlyRootfs"] is True
    assert hc["CapDrop"] == ["ALL"]
    assert hc["Privileged"] is False
    assert hc["Init"] is True
    assert hc["PidsLimit"] == 256
    assert hc["Memory"] == 2048 * 1024 * 1024
    assert hc["NetworkMode"] == f"histarium-sbx-{name}"
    assert hc["RestartPolicy"]["Name"] in ("no", "")
    assert "no-new-privileges" in hc["SecurityOpt"]
    assert any(opt.startswith("seccomp=") for opt in hc["SecurityOpt"])
    assert "apparmor=histarium-sandbox" in hc["SecurityOpt"]
    assert info["Config"]["User"] == "1000:1000"
    assert list(info["NetworkSettings"]["Networks"]) == [f"histarium-sbx-{name}"]
    mounts = {m["Destination"]: m for m in info["Mounts"]}
    assert mounts["/workspace"]["RW"] is True
    assert mounts["/workspace/.git"]["RW"] is True  # a mountpoint, so it cannot be renamed
    assert mounts["/harness-state"]["RW"] is True and mounts["/harness-state"]["Source"] == str(
        host.harness_state / name
    )
    for target in ("/attachments", "/workspace/.git/hooks", "/workspace/.git/config", "/workspace/.envrc",
                   "/workspace/.agents", "/workspace/.agent", "/workspace/_agents", "/workspace/_agent"):
        assert mounts[target]["RW"] is False, target
    assert all(m["Type"] == "bind" for m in info["Mounts"])
    assert hc["LogConfig"]["Type"] == "local"
    labels = info["Config"]["Labels"]
    assert labels["histarium.workspace"] == str(host.workspaces / name)
    assert len(labels["histarium.definition-sha256"]) == 64
    secret = (host.secrets / name).read_text()
    assert f"HISTARIUM_RUNNER_SECRET={secret}" in info["Config"]["Env"]

    network = inspect("network", f"histarium-sbx-{name}")
    assert network["Internal"] is True
    assert cp in {c["Name"] for c in network["Containers"].values()}
    server_version = parse_version(docker("version", "--format", "{{.Server.Version}}").stdout)
    if server_version is not None and server_version >= ISOLATED_GATEWAY_MIN_VERSION:
        assert network["Options"].get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated"

    assert network["EnableIPv6"] is False

    # The protected paths really are read-only, and .git cannot be renamed away from under them.
    sbx = f"histarium-sbx-{name}"
    for command in (
        "echo x > /workspace/.envrc",
        "echo x > /workspace/.git/config",
        "touch /workspace/.git/hooks/pre-commit",
        "mv /workspace/.git /workspace/.git-moved",
        "mv /workspace/.envrc /workspace/.envrc-moved",
        "mv /workspace/.vscode /workspace/.vscode-moved",
        "echo '{}' > /workspace/.agents/hooks.json",
        "mkdir /workspace/_agent/skills",
        "mv /workspace/.agent /workspace/.agent-moved",
    ):
        denied = docker("exec", sbx, "sh", "-c", command, check=False)
        assert denied.returncode != 0, command
    assert (host.workspaces / name / ".git" / "config").read_text() == "[core]\n"
    allowed = docker("exec", sbx, "sh", "-c", "echo x > /workspace/ok.txt", check=False)
    assert allowed.returncode == 0, allowed.stderr

    # The tightened seccomp profile: the container runs, but cannot make namespaces (no unshare binary is
    # assumed; busybox 'unshare' exists in alpine-based test images and must fail).
    probe = docker("exec", sbx, "sh", "-c", "command -v unshare >/dev/null && unshare -U true", check=False)
    assert probe.returncode != 0

    # Starting again from an edited definition is refused while it runs.
    yaml_path = host.definitions / name / "sandbox.yaml"
    yaml_path.write_text(yaml_path.read_text().replace("pids: 256", "pids: 300"))
    drift = await launcher.handle(LauncherRequest(action=LauncherAction.START, sandbox=name))
    assert drift.ok is False and drift.state is SandboxState.RUNNING

    assert await act(LauncherAction.FREEZE) is SandboxState.FROZEN
    assert await act(LauncherAction.STATUS) is SandboxState.FROZEN
    assert await act(LauncherAction.STOP) is SandboxState.ABSENT
    assert not (host.secrets / name).exists()
    assert await act(LauncherAction.START) is SandboxState.RUNNING
    assert await act(LauncherAction.KILL) is SandboxState.ABSENT
    assert not (host.secrets / name).exists()


async def test_image_with_volume_refused_against_real_docker(env: tuple[Any, str, str], short_base: Path) -> None:
    host, name, _ = env
    tag = f"histarium-launcher-it-volume:{secrets.token_hex(3)}"
    build = subprocess.run(
        ["docker", "build", "-q", "-t", tag, "-"],
        input=f"FROM {IMAGE}\nVOLUME /data\n", capture_output=True, text=True, check=False,
    )  # fmt: skip
    if build.returncode != 0:
        pytest.skip("could not build a derived test image")
    try:
        (host.definitions / name / "sandbox.yaml").write_text(
            f"name: {name}\nworkspace: {name}\nharnesses: [claude-code]\nimage: {tag}\n"
            "security: {freeze_timeout_minutes: 60}\n"
        )
        prepare_secrets_dir(host.secrets, host.gid)
        launcher = Launcher(host.config, DockerEngine(host.config, SubprocessDockerRunner()), host.gid)
        response = await launcher.handle(LauncherRequest(action=LauncherAction.START, sandbox=name))
        assert response.ok is False and response.state is SandboxState.ABSENT
    finally:
        docker("image", "rm", "-f", tag, check=False)
