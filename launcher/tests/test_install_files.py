"""The install files agree: the systemd unit, its tmpfiles entry, the example config and the secrets-dir mode."""

from __future__ import annotations

import configparser
import tomllib
from pathlib import PurePosixPath

from conftest import REPO_ROOT
from histarium_launcher.config import LauncherConfig, parse_config
from histarium_launcher.secrets_store import SECRETS_DIR_MODE

SYSTEMD = REPO_ROOT / "launcher" / "systemd"
UNIT = SYSTEMD / "histarium-launcher.service"
TMPFILES = SYSTEMD / "histarium-launcher.tmpfiles"
EXAMPLE = REPO_ROOT / "launcher" / "examples" / "launcher.toml"


def _unit() -> configparser.SectionProxy:
    parser = configparser.ConfigParser(strict=False, interpolation=None, comment_prefixes=("#", ";"))
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    parser.read_string(UNIT.read_text())
    return parser["Service"]


def _tmpfiles() -> dict[str, tuple[str, int, str, str]]:
    entries: dict[str, tuple[str, int, str, str]] = {}
    for line in TMPFILES.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        kind, path, mode, user, group, _age = line.split()
        entries[path] = (kind, int(mode, 8), user, group)
    return entries


def _example() -> LauncherConfig:
    return parse_config(EXAMPLE.read_text())


def test_tmpfiles_creates_the_runtime_directory_before_docker_starts_containers() -> None:
    config = _example()
    runtime = str(PurePosixPath(config.socket_path).parent)
    assert runtime == "/run/histarium"
    assert str(PurePosixPath(config.runner_secrets_dir).parent) == runtime
    entries = _tmpfiles()
    assert set(entries) == {runtime, config.runner_secrets_dir}
    for path, (kind, mode, user, group) in entries.items():
        assert kind == "d", path  # create if missing; never "D" (that empties it at boot)
        assert user == "root", path
        assert group == config.control_plane_group, path
        assert mode & 0o022 == 0, path  # the launcher refuses a group- or world-writable directory
    assert entries[config.runner_secrets_dir][1] == SECRETS_DIR_MODE


def test_tmpfiles_matches_the_units_runtime_directory() -> None:
    service = _unit()
    names = service["RuntimeDirectory"].split()
    assert sorted(f"/run/{name}" for name in names) == sorted(_tmpfiles())
    assert service["RuntimeDirectoryPreserve"] == "yes"  # the operator's bind mount must keep its inode
    assert service["Group"] == _example().control_plane_group
    mode = int(service["RuntimeDirectoryMode"], 8)
    assert {entry[1] for entry in _tmpfiles().values()} == {mode}


def test_the_operator_mounts_the_runtime_directory_tmpfiles_creates() -> None:
    launcher = tomllib.loads(EXAMPLE.read_text())
    assert launcher["operator_mounts"]["/run/histarium"] == "ro"
    assert "/run/histarium" in _tmpfiles()


def test_the_unit_runs_the_installed_launcher_with_the_example_config_path() -> None:
    service = _unit()
    assert service["ExecStart"].split() == [
        "/opt/histarium/launcher/.venv/bin/python", "-P", "-m", "histarium_launcher",
        "--config", "/etc/histarium/launcher.toml",
    ]
    config = _example()
    writable = set(service["ReadWritePaths"].split())
    assert writable == {config.workspace_root, config.attachments_root, config.harness_state_root}
