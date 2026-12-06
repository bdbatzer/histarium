"""Harness environment scrubbing, per-session directories, harness config and the cage's grants."""

from __future__ import annotations

import json
import os
import stat
import sys

import pytest
from conftest import SECRET, TOKEN, Runner, fake_cage_command

from runner import cage
from runner.config import RunnerConfig
from security import landlock

SESSION = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"


async def _env(runner: Runner, session_id: str) -> dict[str, str]:
    term = await runner.terminal(session_id)
    await term.expect("READY")
    await term.send("env")
    match = await term.expect(r"ENV:(\{.*?\})\r?\n")
    env: dict[str, str] = json.loads(match.group(1))
    if sys.platform == "darwin":  # macOS CoreFoundation adds this inside every new process
        env.pop("__CF_USER_TEXT_ENCODING", None)
    if env.get("LC_CTYPE") == "C.UTF-8" and env.get("LANG") != "C.UTF-8":
        env.pop("LC_CTYPE")  # PEP 538: the fake harness (Python) coerces an unavailable locale itself
    return env


async def test_harness_environment_is_exactly_the_allowlist(runner: Runner, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HISTARIUM_RUNNER_SECRET", SECRET)
    monkeypatch.setenv("OUTER_LEAK_CANARY", "leak")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-outer")
    await runner.start(SESSION, env={"lang": "en_US.UTF-8", "tz": "Europe/Berlin"})
    env = await _env(runner, SESSION)
    paths = runner.manager.get(SESSION).paths  # type: ignore[union-attr]
    install = runner.layout.install
    assert env == {
        "PATH": f"{install}/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(paths.home),
        "TMPDIR": str(paths.tmp),
        "TERM": "xterm-256color",
        "SHELL": "/bin/bash",
        "LANG": "en_US.UTF-8",
        "TZ": "Europe/Berlin",
        "HTTPS_PROXY": f"http://histarium:{TOKEN}@control-plane:8080",
        "https_proxy": f"http://histarium:{TOKEN}@control-plane:8080",
        "NO_PROXY": "control-plane,localhost,127.0.0.1,::1",
        "no_proxy": "control-plane,localhost,127.0.0.1,::1",
        "GIT_HTTP_PROXY_AUTHMETHOD": "basic",
        "ANTHROPIC_BASE_URL": "http://control-plane:8080/proxy/anthropic",
        "CLAUDE_CODE_OAUTH_TOKEN": TOKEN,
        "DISABLE_AUTOUPDATER": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
        "DISABLE_TELEMETRY": "1",
        "DISABLE_ERROR_REPORTING": "1",
    }
    assert SECRET not in json.dumps(env)


async def test_default_lang_and_configurable_base_url(runner_factory) -> None:  # type: ignore[no-untyped-def]
    built: Runner = await runner_factory(anthropic_base_url="https://proxy.example.net/proxy/anthropic")
    await built.start(SESSION)
    env = await _env(built, SESSION)
    assert env["LANG"] == "C.UTF-8" and "TZ" not in env
    assert env["ANTHROPIC_BASE_URL"] == "https://proxy.example.net/proxy/anthropic"


async def test_git_identity_reaches_every_harness(runner_factory) -> None:  # type: ignore[no-untyped-def]
    identity = '{"name": "Demo Agents", "email": "a@example.com"}'
    config = RunnerConfig.from_env({"HISTARIUM_RUNNER_GIT_IDENTITY": identity})
    built: Runner = await runner_factory(git_identity=config.git_identity)
    await built.start(SESSION)
    env = await _env(built, SESSION)
    assert {k: v for k, v in env.items() if k.startswith(("GIT_AUTHOR", "GIT_COMMITTER"))} == {
        "GIT_AUTHOR_NAME": "Demo Agents", "GIT_AUTHOR_EMAIL": "a@example.com",
        "GIT_COMMITTER_NAME": "Demo Agents", "GIT_COMMITTER_EMAIL": "a@example.com",
    }  # fmt: skip
    with pytest.raises(ValueError):
        RunnerConfig.from_env({"HISTARIUM_RUNNER_GIT_IDENTITY": '{"name": "x", "email": "a@b", "more": 1}'})


async def test_cage_gets_no_environment_and_the_token_stays_out_of_argv(runner: Runner) -> None:
    await runner.start(SESSION)
    assert runner.manager.get(SESSION).pid is not None  # type: ignore[union-attr]
    # The token travels over a pipe; argv is world-readable through /proc/<pid>/cmdline.
    record = runner.layout.records()[0]
    assert TOKEN not in json.dumps(record)


async def test_sessions_get_separate_private_directories(runner: Runner) -> None:
    await runner.start(SESSION)
    await runner.start(OTHER)
    first = runner.manager.get(SESSION).paths  # type: ignore[union-attr]
    second = runner.manager.get(OTHER).paths  # type: ignore[union-attr]
    assert first.home != second.home and first.tmp != second.tmp
    for paths in (first, second):
        for directory in (paths.root, paths.home, paths.tmp):
            assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert stat.S_IMODE(paths.hook_socket.stat().st_mode) == 0o600
    assert stat.S_IMODE(runner.layout.sessions_root.stat().st_mode) == 0o700

    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("where")
    where = json.loads((await term.expect(r"WHERE:(\{.*?\})\r?\n")).group(1))
    assert where == {"home": str(first.home), "tmp": str(first.tmp), "cwd": str(runner.layout.workspace)}


async def test_cage_grants_only_this_sessions_paths(runner: Runner) -> None:
    await runner.start(SESSION)
    await runner.start(OTHER)
    first, second = runner.layout.records()
    paths = runner.manager.get(SESSION).paths  # type: ignore[union-attr]
    other = runner.manager.get(OTHER).paths  # type: ignore[union-attr]
    workspace = str(runner.layout.workspace)
    assert first["rw"][: len(cage.SYSTEM_READ_WRITE)] == list(cage.SYSTEM_READ_WRITE)
    assert first["rw"][len(cage.SYSTEM_READ_WRITE)].startswith("/dev/")  # this session's PTY slave
    assert first["rw"][-3:] == [workspace, str(paths.home), str(paths.tmp)]
    assert str(runner.layout.attachments) in first["ro"]
    assert str(runner.layout.install) in first["ro"]
    for grants in (first["rw"], first["ro"]):
        assert str(runner.layout.sessions_root) not in grants
        assert str(other.home) not in grants and str(other.tmp) not in grants
        assert "/tmp" not in grants
    assert first["rw"][len(cage.SYSTEM_READ_WRITE)] != second["rw"][len(cage.SYSTEM_READ_WRITE)]
    assert first["restrict_tcp_bind"] is False and first["allowed_bind_ports"] == []
    assert first["scope_signals"] is True and first["scope_abstract_unix_sockets"] is True


async def test_claude_code_config_registers_hooks_for_its_own_socket(runner: Runner) -> None:
    await runner.start(SESSION)
    paths = runner.manager.get(SESSION).paths  # type: ignore[union-attr]
    settings_path = paths.home / ".claude" / "settings.json"
    assert stat.S_IMODE(settings_path.stat().st_mode) == 0o444
    settings = json.loads(settings_path.read_text())
    assert settings["skipWebFetchPreflight"] is True  # no domain_info call to api.anthropic.com
    events = {event: [entry.get("matcher") for entry in entries] for event, entries in settings["hooks"].items()}
    assert events == {
        "SessionStart": [None],
        "UserPromptSubmit": [None],
        "Notification": ["permission_prompt", "idle_prompt"],
        "Stop": [None],
        "SubagentStart": [None],
        "SubagentStop": [None],
    }
    command = settings["hooks"]["Stop"][0]["hooks"][0]["command"]
    assert command == f"{runner.layout.hook_helper} --socket {paths.hook_socket} turn_finished"
    state = json.loads((paths.home / ".claude.json").read_text())
    assert state == {
        "hasCompletedOnboarding": True,
        "projects": {str(runner.layout.workspace): {"hasTrustDialogAccepted": True}},
    }


async def test_mcp_tools_are_written_into_the_harness_config(runner_factory, layout) -> None:  # type: ignore[no-untyped-def]
    from runner.config import load_mcp_tools

    tools_file = layout.root / "mcp.json"
    tools_file.write_text(
        json.dumps([{"kind": "sandbox", "name": "lint", "command": ["/usr/local/bin/lint-mcp", "-q"]}])
    )
    built: Runner = await runner_factory(mcp_tools=load_mcp_tools(tools_file))
    await built.start(SESSION)
    paths = built.manager.get(SESSION).paths  # type: ignore[union-attr]
    state = json.loads((paths.home / ".claude.json").read_text())
    assert state["mcpServers"] == {
        "lint": {"type": "stdio", "command": "/usr/local/bin/lint-mcp", "args": ["-q"], "env": {}}
    }

    tools_file.write_text(json.dumps([{"kind": "trusted", "name": "oracle", "action": "oracle"}]))
    with pytest.raises(ValueError):
        load_mcp_tools(tools_file)


async def test_stale_session_directories_are_cleared_on_startup(runner_factory, layout) -> None:  # type: ignore[no-untyped-def]
    stale = layout.sessions_root / "deadbeefdeadbeef"
    (stale / "home").mkdir(parents=True)
    (stale / "home" / "f").write_text("x")
    os.chmod(stale / "home", 0o500)
    await runner_factory()
    assert list(layout.sessions_root.iterdir()) == []


@pytest.mark.skipif(
    sys.platform != "linux" or landlock.landlock_abi_version() < cage.REQUIRED_ABI,
    reason="needs a Linux kernel with Landlock ABI >= 6",
)
async def test_real_landlock_confines_the_harness(runner_factory, layout) -> None:  # type: ignore[no-untyped-def]
    from runner.config import default_cage_command

    built: Runner = await runner_factory(cage_command=default_cage_command())
    await built.start(SESSION)
    await built.start(OTHER)
    other = built.manager.get(OTHER).paths  # type: ignore[union-attr]
    (other.home / "private.txt").write_text("other-session-secret")

    term = await built.terminal(SESSION)
    await term.expect("READY")
    await term.send(f"read {layout.workspace}/ok.txt")
    await term.expect("READ:OK:hello-from-workspace")
    await term.send(f"write {layout.workspace}/new.txt")
    await term.expect("WRITE:OK")
    await term.send(f"read {layout.outside}/secret.txt")
    await term.expect("READ:ERR:EACCES")
    await term.send(f"read {other.home}/private.txt")
    await term.expect("READ:ERR:EACCES")
    await term.send(f"write {layout.attachments}/x.txt")
    await term.expect("WRITE:ERR:EACCES")
    await term.send("write /tmp/histarium-landlock-probe.txt")
    await term.expect("WRITE:ERR:EACCES")
    # The runner (this test process) is outside the harness's domain: no environ, no signals, no port 7000.
    await term.send(f"read /proc/{os.getpid()}/environ")
    await term.expect("READ:ERR:EACCES")
    await term.send("read /proc/1/environ")
    await term.expect("READ:ERR:EACCES")
    await term.send(f"signal {os.getpid()}")
    await term.expect("SIGNAL:ERR:EPERM")
    await term.send("bind 7000")
    await term.expect("BIND:ERR:EACCES")
    await term.send("bind 0")
    await term.expect("BIND:ERR:EACCES")
    # Hooks still work from inside the cage (socket connect is not a filesystem write).
    events = await built.ws("/events")
    await term.send("hook Stop")
    await term.expect("HOOKED:0:0")
    message = await events.receive(timeout=5)
    assert json.loads(message.data)["kind"] == "turn_finished"


def test_fake_cage_helper_is_not_the_production_default(layout) -> None:  # type: ignore[no-untyped-def]
    from runner.config import default_cage_command

    assert default_cage_command()[-1].endswith("runner/cage.py")
    assert fake_cage_command(layout)[-1] != default_cage_command()[-1]
