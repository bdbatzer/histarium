"""State mapping, version parsing, the subprocess runner and the entry point."""

from __future__ import annotations

import json
import shutil

import pytest

from conftest import FakeDocker, Host
from histarium_launcher.engine import (
    CommandResult,
    DockerEngine,
    EngineFailure,
    SubprocessDockerRunner,
    map_state,
    parse_version,
)
from histarium_launcher.log import JsonFormatter, truncate
from shared_data.launcher import SandboxState


@pytest.mark.parametrize(
    ("status", "paused", "state"),
    [
        ("running", False, SandboxState.RUNNING),
        ("running", True, SandboxState.FROZEN),
        ("paused", False, SandboxState.FROZEN),
        ("created", False, SandboxState.STOPPED),
        ("exited", False, SandboxState.STOPPED),
        ("dead", False, SandboxState.STOPPED),
        ("restarting", False, SandboxState.UNKNOWN),
        ("removing", False, SandboxState.UNKNOWN),
        ("", False, SandboxState.UNKNOWN),
    ],
)
def test_map_state(status: str, paused: bool, state: SandboxState) -> None:
    assert map_state(status, paused) is state


@pytest.mark.parametrize(
    ("text", "version"),
    [("28.1.1\n", (28, 1)), ("27.5.0-ce", (27, 5)), ("29.0.0-rc.1", (29, 0)), ("garbage", None), ("", None)],
)
def test_parse_version(text: str, version: tuple[int, int] | None) -> None:
    assert parse_version(text) == version


async def test_subprocess_runner_uses_fixed_minimal_env() -> None:
    env_binary = shutil.which("env") or "/usr/bin/env"
    runner = SubprocessDockerRunner({"DOCKER_HOST": "unix:///x.sock", "PATH": "/evil", "SECRET": "nope"})
    result = await runner.run([env_binary], extra_env={"HISTARIUM_RUNNER_SECRET": "abc"}, timeout=10)
    lines = set(result.stdout.decode().splitlines())
    assert result.returncode == 0
    assert "PATH=/usr/sbin:/usr/bin:/sbin:/bin" in lines
    assert "DOCKER_HOST=unix:///x.sock" in lines
    assert "HISTARIUM_RUNNER_SECRET=abc" in lines
    assert not any(line.startswith("SECRET=") for line in lines)


async def test_subprocess_runner_no_shell() -> None:
    runner = SubprocessDockerRunner({})
    result = await runner.run(["/bin/echo", "$(id)", ";", "x"], timeout=10)
    assert result.stdout == b"$(id) ; x\n"


async def test_subprocess_runner_timeout_kills() -> None:
    runner = SubprocessDockerRunner({})
    with pytest.raises(TimeoutError):
        await runner.run(["/bin/sleep", "5"], timeout=0.2)


async def test_engine_timeout_and_missing_binary_become_engine_failure(host: Host) -> None:
    config = host.config.model_copy(update={"docker_binary": "/nonexistent/docker"})
    engine = DockerEngine(config, SubprocessDockerRunner({}))
    with pytest.raises(EngineFailure):
        await engine.observe("demo")


async def test_inspect_garbage_is_engine_failure(host: Host) -> None:
    docker = FakeDocker()
    docker.add_container("histarium-sbx-demo", "demo")
    engine = DockerEngine(host.config, docker)

    async def garbage(argv, *, extra_env=None, timeout):
        return CommandResult(0, b"{not json", b"")

    docker.run = garbage
    with pytest.raises(EngineFailure):
        await engine.observe("demo")


async def test_inspect_unexpected_error_is_engine_failure(host: Host) -> None:
    docker = FakeDocker()
    docker.fail.add("container inspect")
    with pytest.raises(EngineFailure):
        await DockerEngine(host.config, docker).observe("demo")


async def test_isolated_detection_failure_is_unsupported_and_not_cached(host: Host) -> None:
    docker = FakeDocker()
    docker.fail.add("version --format")
    engine = DockerEngine(host.config, docker)
    assert await engine.isolated_gateway_supported() is False
    docker.fail.clear()
    assert await engine.isolated_gateway_supported() is True
    assert await engine.isolated_gateway_supported() is True
    assert docker.keys().count("version --format") == 2


def test_json_formatter_and_truncate() -> None:
    import logging

    record = logging.LogRecord("x", logging.INFO, "f", 1, "hello", None, None)
    record.sandbox = "demo"
    entry = json.loads(JsonFormatter().format(record))
    assert entry["msg"] == "hello" and entry["sandbox"] == "demo" and entry["level"] == "info"
    assert truncate(b"x" * 5000).endswith("[truncated]")


def test_audit_definitions_reports_untrusted_or_invalid(host: Host) -> None:
    import os

    from histarium_launcher.__main__ import audit_definitions

    host.add_project("good")
    host.add_project("loose")
    os.chmod(host.definitions / "loose" / "sandbox.yaml", 0o666)
    (host.definitions / "broken").mkdir()
    (host.definitions / "broken" / "sandbox.yaml").write_text("name: broken\n")
    assert audit_definitions(host.config) == ["broken", "loose"]
