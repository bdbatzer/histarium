"""The Codex adapter: config, the stand-in login, environment, hooks, interrupt and persisted conversations."""

from __future__ import annotations

import json
import stat
import tomllib
from pathlib import Path
from typing import Any

import aiohttp
from conftest import TOKEN, Runner
from shared_data.common import Harness
from shared_data.definitions import SandboxMcpTool

from runner.adapters import SessionPaths, build_adapters
from runner.adapters.codex import FIXED_TABLES, CodexAdapter

SESSION = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"


async def _start_codex(runner: Runner, session_id: str = SESSION, **overrides: Any) -> SessionPaths:
    await runner.start(session_id, harness="codex", **overrides)
    session = runner.manager.get(session_id)
    assert session is not None
    return session.paths


def _config(paths: SessionPaths) -> dict[str, Any]:
    return tomllib.loads((paths.home / ".codex" / "config.toml").read_text())


async def test_config_points_codex_at_the_proxy_with_its_own_sandbox_off(runner: Runner) -> None:
    paths = await _start_codex(runner)
    config_path = paths.home / ".codex" / "config.toml"
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o444
    config = _config(paths)
    assert config["model_provider"] == "histarium"
    assert config["model_providers"]["histarium"] == {
        "name": "OpenAI (through Histarium)",
        "base_url": "http://control-plane:8080/proxy/openai/v1",
        "wire_api": "responses",
        "requires_openai_auth": True,
        "supports_websockets": False,
    }
    assert config["chatgpt_base_url"] == "http://control-plane:8080/proxy/openai/backend-api/"
    assert (config["sandbox_mode"], config["approval_policy"]) == ("danger-full-access", "on-request")
    assert config["check_for_update_on_startup"] is False and config["cli_auth_credentials_store"] == "file"
    assert config["web_search"] == "disabled"  # Codex declares only live search under danger-full-access
    for table, values in FIXED_TABLES.items():
        assert config[table] == values
    assert config["features"]["enable_request_compression"] is False  # the proxy must read plain JSON
    assert config["analytics"] == {"enabled": False} and config["otel"]["metrics_exporter"] == "none"
    assert config["projects"] == {str(runner.layout.workspace): {"trust_level": "trusted"}}
    assert "mcp_servers" not in config


async def test_the_stand_in_login_holds_only_the_session_token(runner: Runner) -> None:
    paths = await _start_codex(runner)
    auth = paths.home / ".codex" / "auth.json"
    assert stat.S_IMODE(auth.stat().st_mode) == 0o600
    assert json.loads(auth.read_text()) == {"auth_mode": "apikey", "OPENAI_API_KEY": TOKEN}
    files = sorted(p.name for p in (paths.home / ".codex").iterdir())
    assert files == ["auth.json", "config.toml"]  # nothing persists without harness state
    # The session token appears in the login and nowhere else the runner wrote.
    assert TOKEN not in (paths.home / ".codex" / "config.toml").read_text()


async def test_environment_and_argv(runner: Runner) -> None:
    paths = await _start_codex(runner)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("env")
    env = json.loads((await term.expect(r"ENV:(\{.*\})")).group(1))
    assert env["CODEX_HOME"] == str(paths.home / ".codex")
    assert env["CODEX_REFRESH_TOKEN_URL_OVERRIDE"] == "http://control-plane:8080/proxy/openai/oauth/token"
    assert "OPENAI_API_KEY" not in env and "CLAUDE_CODE_OAUTH_TOKEN" not in env and "ANTHROPIC_BASE_URL" not in env
    assert env["HTTPS_PROXY"] == f"http://histarium:{TOKEN}@control-plane:8080"
    await term.send("argv")
    assert json.loads((await term.expect(r"ARGV:(\[.*\])")).group(1)) == ["--dangerously-bypass-hook-trust"]


async def test_resume_continues_the_last_conversation(runner: Runner) -> None:
    await _start_codex(runner, resume=True)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("argv")
    argv = json.loads((await term.expect(r"ARGV:(\[.*\])")).group(1))
    assert argv == ["--dangerously-bypass-hook-trust", "resume", "--last"]


async def test_hooks_map_codex_events_to_status_and_carry_the_prompt(runner: Runner) -> None:
    events = await runner.ws("/events")
    paths = await _start_codex(runner)
    hooks = _config(paths)["hooks"]
    assert sorted(hooks) == sorted(
        ["SessionStart", "UserPromptSubmit", "PermissionRequest", "Stop", "Interrupt", "SubagentStop"]
    )
    command = hooks["Stop"][0]["hooks"][0]
    helper = f"{runner.layout.hook_helper} --socket {paths.hook_socket} turn_finished"
    assert command == {"type": "command", "timeout": 3, "command": helper}
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    expected = [
        ("SessionStart", "session_started"),
        ("UserPromptSubmit:fix the \x1b[31mflaky\x1b[0m test", "prompt_submitted"),
        ("PermissionRequest", "waiting_for_permission"),
        ("Interrupt", "waiting_for_input"),
        ("Stop", "turn_finished"),
    ]
    for spec, kind in expected:
        await term.send(f"hook {spec}")
        await term.expect(r"HOOKED:0:0\s")
        message = await events.receive(timeout=5)
        assert message.type is aiohttp.WSMsgType.TEXT
        event = json.loads(message.data)
        assert (event["session_id"], event["kind"]) == (SESSION, kind)
        if kind == "prompt_submitted":
            assert event["payload"]["prompt"] == "fix the flaky test"  # escape sequences removed


async def test_interrupt_types_esc(runner: Runner) -> None:
    await _start_codex(runner)
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("raw")
    await term.expect("RAW")
    status, reply = await runner.command({"type": "interrupt", "session_id": SESSION})
    assert status == 200 and reply["ok"]
    await term.expect("BYTE:1b")
    assert b"GOT:SIGINT" not in term.output


async def test_conversations_persist_in_harness_state_and_config_does_not(runner: Runner) -> None:
    state = runner.config.harness_state
    state.mkdir()
    paths = await _start_codex(runner)
    link = paths.home / ".codex" / "sessions"
    rollouts = state / "codex" / "sessions"
    assert link.is_symlink() and link.resolve() == rollouts.resolve() and rollouts.is_dir()
    [record] = runner.layout.records()
    assert record["rw"][-1] == str(state / "codex")
    (link / "2026").mkdir()
    (link / "2026" / "rollout-1.jsonl").write_text("{}\n")
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("exit 0")
    await term.until_closed()
    assert sorted(p.name for p in (state / "codex").iterdir()) == ["sessions"]  # no config, no login
    second = await _start_codex(runner, OTHER)
    assert (second.home / ".codex" / "sessions" / "2026" / "rollout-1.jsonl").read_text() == "{}\n"


async def test_a_planted_sessions_link_turns_persistence_off(runner: Runner) -> None:
    harness_dir = runner.config.harness_state / "codex"
    harness_dir.mkdir(parents=True)
    (harness_dir / "sessions").symlink_to(runner.layout.outside, target_is_directory=True)
    paths = await _start_codex(runner)
    assert not (paths.home / ".codex" / "sessions").exists()


def test_mcp_tools_and_a_custom_base_url(tmp_path: Path) -> None:
    adapter = CodexAdapter(base_url="http://cp.internal:8080/proxy/openai/v1/")
    lint = '{"kind": "sandbox", "name": "lint", "command": ["/usr/bin/lint", "-q"]}'
    tools = [SandboxMcpTool.model_validate_json(lint)]
    text = adapter.config_toml(hook_helper=Path("/usr/local/bin/histarium-hook"), hook_socket=tmp_path / "h.sock",
                               workspace=Path("/workspace"), mcp_tools=tools)  # fmt: skip
    config = tomllib.loads(text)
    assert config["mcp_servers"] == {"lint": {"command": "/usr/bin/lint", "args": ["-q"]}}
    assert config["model_providers"]["histarium"]["base_url"] == "http://cp.internal:8080/proxy/openai/v1"
    assert adapter.refresh_url == "http://cp.internal:8080/proxy/openai/oauth/token"


def test_build_adapters_registers_codex() -> None:
    adapters = build_adapters(anthropic_base_url="http://control-plane:8080/proxy/anthropic")
    assert isinstance(adapters[Harness.CODEX], CodexAdapter) and adapters[Harness.CODEX].interrupt_key == b"\x1b"
