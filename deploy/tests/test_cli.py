from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from src import cli
from src.config import GITLOG_MOUNTS, OPERATOR_MOUNTS, PROXY_MOUNTS, DeployConfig, load_config


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[tuple[list[str], str | None]]:
    recorded: list[tuple[list[str], str | None]] = []

    def fake_run(argv: list[str], *, stdin: str | None = None) -> int:
        recorded.append((list(argv), stdin))
        return 0

    monkeypatch.setattr(cli, "_run", fake_run)
    return recorded


@pytest.fixture(autouse=True)
def apparmor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The kernel's profile list, with the control plane's three profiles loaded in enforce mode."""
    profiles = tmp_path / "apparmor-profiles"
    profiles.write_text("docker-default (enforce)\nhistarium-sandbox (enforce)\nhistarium-operator (enforce)\n"
                        "histarium-proxy (enforce)\nhistarium-gitlog (enforce)\n")  # fmt: skip
    monkeypatch.setattr(cli, "APPARMOR_PROFILES_FILE", profiles)
    # The recordings and the .git copies are filesystems of their own on a prepared host; here all is in tmp_path.
    real = cli.filesystem
    own = {"histarium-runs": -1, "jobs": -2}
    monkeypatch.setattr(cli, "filesystem", lambda path: own.get(path.name, real(path)))
    return profiles


def _host(tmp_path: Path) -> tuple[Path, Path]:
    """A complete host layout under tmp_path/root (owned by this user), and a deploy config for it."""
    root = tmp_path / "root"
    gid = os.getgid()
    for path in sorted({*OPERATOR_MOUNTS, *PROXY_MOUNTS, *GITLOG_MOUNTS}):
        host = root / path.lstrip("/")
        if path.endswith(".toml"):
            host.parent.mkdir(parents=True, exist_ok=True)
            host.write_text(f"[uids]\noperator = {os.getuid()}\nproxy = {os.getuid() + 1}\ngitlog = {os.getuid() + 2}\n")
        else:
            host.mkdir(parents=True, exist_ok=True)
    (root / "var/lib/histarium-shared/credentials").mkdir()
    (root / "run/histarium/launcher.sock").touch()
    config = tmp_path / "deploy.toml"
    uid = os.getuid()
    config.write_text(f"operator_uid = {uid}\nproxy_uid = {uid + 1}\ngitlog_uid = {uid + 2}\n"
                      f"cp_gid = {gid}\nproxy_gid = {gid}\ngitlog_gid = {gid}\n")  # fmt: skip
    return config, root


def _own_like_deploy(root: Path, config: Path) -> None:
    """Modes as `up` wants them (owners stay this user: the uids in the test config are mapped onto it)."""
    for want in cli.layout(load_config(config)):
        os.chmod(root / want.path.lstrip("/"), want.mode)


def test_up_pipes_the_compose_document(tmp_path: Path, calls: list[tuple[list[str], str | None]],
                                       monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    config, _root = _host(tmp_path)
    monkeypatch.setattr(cli, "preflight", lambda _config: [])
    assert cli.main(["--config", str(config), "up"]) == 0
    [(argv, stdin)] = calls
    assert argv == ["docker", "compose", "-p", "histarium", "-f", "-", "up", "-d", "--remove-orphans"]
    assert stdin is not None and list(json.loads(stdin)["services"]) == ["operator", "proxy", "gitlog"]


def test_preflight_checks_the_layout_that_keeps_the_containers_apart(tmp_path: Path) -> None:
    config_path, root = _host(tmp_path)
    config = load_config(config_path)
    problems = cli.preflight(config, root=root)
    # Owners: only the operator's directories are this user's; the proxy's and the git worker's must be theirs.
    assert any("/var/lib/histarium-proxy must be owned by" in p for p in problems)
    assert any("/var/lib/histarium-gitlog/run must be owned by" in p for p in problems)
    _own_like_deploy(root, config_path)
    remaining = cli.preflight(config, root=root)
    assert all(("histarium-proxy" in p or "histarium-gitlog/run" in p) and "owned by" in p for p in remaining), remaining
    # A shared directory without its setgid bit (the proxy's group would not follow) is a problem.
    os.chmod(root / "var/lib/histarium-shared", 0o750)
    assert any("/var/lib/histarium-shared must be" in p and "2750" in p for p in cli.preflight(config, root=root))


def test_the_recordings_must_be_a_filesystem_of_their_own(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path, root = _host(tmp_path)
    _own_like_deploy(root, config_path)
    monkeypatch.setattr(cli, "filesystem", lambda path: 1)  # /var/lib/histarium-runs on the state's filesystem
    problems = cli.preflight(load_config(config_path), root=root)
    assert any(p.startswith("/var/lib/histarium-runs must be a filesystem of its own") for p in problems)


@pytest.mark.parametrize("shares", ["histarium", "histarium-runs"])
def test_the_git_copies_must_be_a_filesystem_of_their_own(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         shares: str) -> None:  # fmt: skip
    """Review N3: a huge hostile repository copied for the commit log must never fill the state's or the runs' disk."""
    config_path, root = _host(tmp_path)
    _own_like_deploy(root, config_path)
    devices = {"histarium": 1, "histarium-runs": 2, "jobs": 1 if shares == "histarium" else 2}
    monkeypatch.setattr(cli, "filesystem", lambda path: devices.get(path.name, 3))
    problems = cli.preflight(load_config(config_path), root=root)
    assert [p for p in problems if "filesystem of its own" in p] == [
        f"/var/lib/histarium-gitlog/jobs must be a filesystem of its own, not on {shares}'s, so a huge repository "
        "copied for the commit log never fills it (docs/admin-guide.md, section 4.1)"]


def test_up_refuses_an_incomplete_host(tmp_path: Path, calls: list[tuple[list[str], str | None]],
                                       capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    config, root = _host(tmp_path)
    (root / "run/histarium/launcher.sock").unlink()
    (root / "etc/histarium/credentials").rmdir()
    real = cli.preflight
    monkeypatch.setattr(cli, "preflight", lambda c: real(c, root=root))
    assert cli.main(["--config", str(config), "up"]) == 2
    err = capsys.readouterr().err
    assert "launcher.sock" in err and "/etc/histarium/credentials does not exist" in err
    assert calls == []


def test_uids_must_match_the_control_plane_config(tmp_path: Path) -> None:
    config_path, root = _host(tmp_path)
    cp = root / "etc/histarium/control-plane.toml"
    cp.write_text("[uids]\noperator = 10001\n")
    problems = cli.uid_problems(load_config(config_path), cp)
    assert len(problems) == 3 and all("[uids]" in p for p in problems)


def test_up_refuses_without_the_apparmor_profiles(tmp_path: Path, apparmor: Path,
                                                  calls: list[tuple[list[str], str | None]],
                                                  capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    config, _root = _host(tmp_path)
    apparmor.write_text("docker-default (enforce)\nhistarium-sandbox (enforce)\nhistarium-operator (enforce)\n")
    assert cli.main(["--config", str(config), "up"]) == 2
    err = capsys.readouterr().err
    assert "histarium-proxy is not loaded" in err and "histarium-gitlog is not loaded" in err
    assert "apparmor_parser -r -W" in err
    assert calls == []


def test_apparmor_check_needs_enforce_mode_and_a_readable_list(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profiles.write_text("histarium-operator (complain)\nhistarium-proxy (enforce)\nhistarium-gitlog (enforce)\n")
    assert any("complain mode" in p for p in cli.apparmor_problems(profiles))
    profiles.write_text("histarium-operator-old (enforce)\nhistarium-proxy (enforce)\nhistarium-gitlog (enforce)\n")
    assert any("not loaded" in p for p in cli.apparmor_problems(profiles))
    assert any("not enabled" in p for p in cli.apparmor_problems(tmp_path / "missing"))
    profiles.write_text("histarium-operator (enforce)\nhistarium-proxy (enforce)\nhistarium-gitlog (enforce)\n")
    assert cli.apparmor_problems(profiles) == []


def test_down_logs_enroll_and_build(tmp_path: Path, calls: list[tuple[list[str], str | None]]) -> None:
    config = str(_host(tmp_path)[0])
    assert cli.main(["--config", config, "down"]) == 0
    assert cli.main(["--config", config, "logs", "-f", "--tail", "50", "proxy"]) == 0
    assert cli.main(["--config", config, "enroll"]) == 0
    assert cli.main(["--config", config, "build", "--only", "control-plane"]) == 0
    argvs = [argv for argv, _ in calls]
    assert argvs[0][-2:] == ["down", "--remove-orphans"]
    assert argvs[1][-5:] == ["logs", "--tail", "50", "-f", "proxy"]
    assert argvs[2][:2] == ["docker", "exec"] and argvs[2][-4:] == [
        "histarium-operator", "python", "-m", "src.operator_app.enroll",
    ]  # fmt: skip
    build = argvs[3]
    assert build[:2] == ["docker", "build"] and build[build.index("-t") + 1] == "histarium-control-plane:latest"
    assert build[build.index("-f") + 1].endswith("control_plane/Dockerfile") and build[-1] == str(cli.REPO_ROOT)


def test_build_both_images() -> None:
    commands = cli.build_commands(DeployConfig(), docker="docker", no_cache=True, only=None)
    assert [c[c.index("-t") + 1] for c in commands] == ["histarium-control-plane:latest", "histarium-sandbox-base:latest"]
    assert all("--no-cache" in c for c in commands)


def test_compose_command_prints_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--config", str(_host(tmp_path)[0]), "compose"]) == 0
    services = json.loads(capsys.readouterr().out)["services"]
    assert services["operator"]["group_add"] == [str(os.getgid())] * 2 and services["proxy"]["group_add"] == [
        str(os.getgid())]


def test_bad_config_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "deploy.toml"
    config.write_text('operator_bind = "0.0.0.0"\n')
    assert cli.main(["--config", str(config), "compose"]) == 2
    assert "loopback" in capsys.readouterr().err
