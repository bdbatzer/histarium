"""The Antigravity CLI adapter: the stand-in token and settings, the userinfo CA, hooks, OSC 7501 status, interrupt
and persisted conversations."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from conftest import TOKEN, CaServer, Runner, fake_certificate
from shared_data.common import Harness
from shared_data.definitions import SandboxMcpTool

from runner.adapters import AntigravityAdapter, SessionPaths, build_adapters
from runner.adapters.antigravity import ca_bundle_path

SESSION = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"


async def _start(runner: Runner, session_id: str = SESSION, **overrides: Any) -> SessionPaths:
    await runner.start(session_id, harness="antigravity", **overrides)
    session = runner.manager.get(session_id)
    assert session is not None
    return session.paths


def _cli(paths: SessionPaths) -> Path:
    return paths.home / ".gemini" / "antigravity-cli"


async def test_the_stand_in_token_and_settings(agy_runner: Runner) -> None:
    paths = await _start(agy_runner)
    token_file = _cli(paths) / "antigravity-oauth-token"
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert json.loads(token_file.read_text()) == {
        "token": {"access_token": TOKEN, "token_type": "Bearer", "refresh_token": "histarium-placeholder",
                  "expiry": "2099-01-01T00:00:00Z", "expires_in": 3599},
        "auth_method": "consumer",
        "id_token_email": "agent@histarium.invalid",
    }  # fmt: skip
    assert json.loads((_cli(paths) / "cache" / "onboarding.json").read_text())["onboardingComplete"] is True
    assert (_cli(paths) / "cache" / "default_project_id.txt").read_text() == "default-cli-project\n"
    settings = json.loads((_cli(paths) / "settings.json").read_text())
    assert settings == {"colorScheme": "dark", "showTips": False, "showFeedbackSurvey": False,
                        "enableTerminalSandbox": False, "trustedWorkspaces": [str(agy_runner.layout.workspace)]}
    project = paths.home / ".gemini" / "config" / "projects" / "default-cli-project.json"
    assert json.loads(project.read_text()) == {"id": "default-cli-project", "name": "CLI Project",
                                               "projectResources": {}}  # fmt: skip
    assert json.loads((paths.home / ".gemini" / "config" / "mcp_config.json").read_text()) == {"mcpServers": {}}
    # The session token is in the token file and nowhere else the runner wrote; no persisted state without the mount.
    written = [p for p in paths.home.rglob("*") if p.is_file() and p != token_file]
    assert written and all(TOKEN not in p.read_text() for p in written)
    assert not any(p.is_symlink() for p in _cli(paths).iterdir())


async def test_environment_argv_and_the_ca_bundle(agy_runner: Runner, ca_server: CaServer) -> None:
    paths = await _start(agy_runner)
    term = await agy_runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("env")
    env = json.loads((await term.expect(r"ENV:(\{.*\})")).group(1))
    assert env["CLOUD_CODE_URL"] == "http://control-plane:8080/proxy/google"
    assert env["AGY_CLI_OSC7501"] == "on" and env["AGY_CLI_OSC7501_MESSAGES"] == "brief"
    assert env["HTTPS_PROXY"] == f"http://histarium:{TOKEN}@{ca_server.url.removeprefix('http://')}"
    assert "control-plane" in env["NO_PROXY"]
    for name in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS", "CODEX_HOME",
                 "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN"):  # fmt: skip
        assert name not in env
    bundle = Path(env["SSL_CERT_FILE"])
    assert bundle == ca_bundle_path(paths)
    assert bundle.read_bytes() == fake_certificate("system-root") + ca_server.certificate  # system roots + Histarium CA
    assert ca_server.requests == [{"path": "/histarium/userinfo-ca.pem", "authorization": f"Bearer {TOKEN}"}]
    await term.send("argv")
    assert json.loads((await term.expect(r"ARGV:(\[.*\])")).group(1)) == []


async def test_resume_continues_the_last_conversation(agy_runner: Runner) -> None:
    await _start(agy_runner, resume=True)
    term = await agy_runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("argv")
    assert json.loads((await term.expect(r"ARGV:(\[.*\])")).group(1)) == ["--continue"]


@pytest.mark.parametrize("answer", [(503, b"busy"), (200, b"not a certificate"), (200, b"x" * 20000)])
async def test_no_userinfo_ca_means_no_session(agy_runner: Runner, ca_server: CaServer,
                                               answer: tuple[int, bytes]) -> None:  # fmt: skip
    ca_server.answer = answer
    status, reply = await agy_runner.command({"type": "start_session", "session_id": SESSION, "harness": "antigravity",
                                              "session_token": TOKEN, "cols": 100, "rows": 30})  # fmt: skip
    assert (status, reply["error"]) == (503, "launch_failed")  # agy would fail every prompt without it
    assert not (agy_runner.config.sessions_root / SESSION).exists()


async def test_hooks_map_agy_events_and_ask_keeps_its_permission_dialog(agy_runner: Runner) -> None:
    events = await agy_runner.ws("/events")
    paths = await _start(agy_runner)
    hooks_file = paths.home / ".gemini" / "config" / "hooks.json"
    assert stat.S_IMODE(hooks_file.stat().st_mode) == 0o444
    hooks = json.loads(hooks_file.read_text())["histarium"]
    assert sorted(hooks) == ["PreInvocation", "PreToolUse", "SessionStart", "Stop"]  # no SessionEnd: never ends it
    relay = f"{agy_runner.layout.hook_helper} --socket {paths.hook_socket} antigravity"
    assert hooks["Stop"] == [{"type": "command", "command": relay}]
    term = await agy_runner.terminal(SESSION)
    await term.expect("READY")
    # PreToolUse answers "ask" ({} would deny every tool): agy shows its own permission dialog.
    await term.send("hook PreToolUse")
    await term.expect(r'HOOKED:0:\{"decision":"ask"\}\|')
    sub = {"conversationId": "c-sub", "rootConversationId": "c-root"}
    prompt = {"invocationNum": 0, "lastUserInput": "fix the \x1b[31mflaky\x1b[0m test"}
    steps: list[tuple[str, dict[str, Any], str | None]] = [
        ("SessionStart", {"lastUserInput": "fix it"}, "session_started"),
        ("PreInvocation", prompt, "prompt_submitted"),
        ("PreInvocation", {"invocationNum": 1, "lastUserInput": "fix it"}, None),  # a later model call of the turn
        ("SessionStart", sub, "subagent_started"),
        ("PreInvocation", {**sub, "invocationNum": 0}, None),  # a subagent's prompt is not the session's
        ("Stop", sub, "subagent_finished"),
        ("Stop", {"terminationReason": "NO_TOOL_CALL"}, "turn_finished"),
        ("Stop", {"terminationReason": "ERROR", "error": "transport error"}, "turn_failed"),
    ]
    for event, fields, kind in steps:
        await term.send(f"hook {event} {json.dumps(fields)}")
        await term.expect(r"HOOKED:0:\|")  # the relay prints nothing, which agy accepts
        term.output.clear()
        if kind is None:
            continue
        message = await events.receive(timeout=5)
        assert message.type is aiohttp.WSMsgType.TEXT
        report = json.loads(message.data)
        assert (report["session_id"], report["kind"]) == (SESSION, kind), (event, fields)
        if kind == "prompt_submitted":
            assert report["payload"]["prompt"] == "fix the flaky test"
        if kind.startswith("subagent_"):
            assert report["harness_agent_id"] == "c-sub"
    with pytest.raises(TimeoutError):  # the skipped events sent nothing
        await events.receive(timeout=0.3)
    session = agy_runner.manager.get(SESSION)
    assert session is not None and session.state.value == "running"  # no hook ends the session


async def test_osc_7501_states_report_what_the_hooks_do_not(agy_runner: Runner) -> None:
    events = await agy_runner.ws("/events")
    await _start(agy_runner)
    term = await agy_runner.terminal(SESSION)
    await term.expect("READY")
    steps: list[tuple[str, str | None]] = [
        ("state=blocked:kind=auth", None),  # flashes at start
        ("state=idle", None),
        ("state=working", None),  # the prompt comes from the PreInvocation hook
        ("state=blocked:kind=permission", "waiting_for_permission"),
        ("!state=working", "working"),  # split across two writes
        ("state=done", None),  # the Stop hook reports it
        ("state=idle", None),
        ("state=working", None),
        ("state=idle", "waiting_for_input"),  # Esc: interrupted, no Stop
        ("state=blocked:kind=question", "waiting_for_input"),
        ("state=working", "working"),
        ("state=error", "turn_failed"),
        ("state=idle", None),
    ]
    for osc, kind in steps:
        await term.send(f"osc {osc}")
        await term.expect("OSC-SENT")
        term.output.clear()
        if kind is None:
            continue
        report = json.loads((await events.receive(timeout=5)).data)
        assert (report["session_id"], report["kind"]) == (SESSION, kind), osc
        assert report["payload"]["hook_event_name"].startswith("OSC 7501 ")
    with pytest.raises(TimeoutError):
        await events.receive(timeout=0.3)


async def test_osc_from_another_harness_is_ignored(runner: Runner) -> None:
    events = await runner.ws("/events")
    await runner.start(SESSION)  # Claude Code: its status comes from hooks only
    term = await runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("osc state=blocked:kind=permission")
    await term.expect("OSC-SENT")
    with pytest.raises(TimeoutError):
        await events.receive(timeout=0.3)


async def test_interrupt_types_esc(agy_runner: Runner) -> None:
    await _start(agy_runner)
    term = await agy_runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("raw")
    await term.expect("RAW")
    status, reply = await agy_runner.command({"type": "interrupt", "session_id": SESSION})
    assert status == 200 and reply["ok"]
    await term.expect("BYTE:1b")
    assert b"GOT:SIGINT" not in term.output


async def test_tcp_bind_stays_unrestricted_for_the_language_server(agy_runner: Runner) -> None:
    """agy's in-process language server binds two random loopback ports at every start (harness notes 3.4)."""
    await _start(agy_runner)
    [record] = agy_runner.layout.records()
    assert record["restrict_tcp_bind"] is False and record["allowed_bind_ports"] == []
    term = await agy_runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("bind 0")
    await term.expect("BIND:OK")


async def test_conversations_persist_in_harness_state_and_config_does_not(agy_runner: Runner) -> None:
    state = agy_runner.config.harness_state
    state.mkdir()
    paths = await _start(agy_runner)
    persisted = state / "antigravity"
    for name in ("conversations", "brain", "conversation_summaries.db"):
        link = _cli(paths) / name
        assert link.is_symlink() and link.resolve() == (persisted / name).resolve(), name
    assert (persisted / "conversations").is_dir() and (persisted / "conversation_summaries.db").is_file()
    [record] = agy_runner.layout.records()
    assert record["rw"][-1] == str(persisted)
    (_cli(paths) / "conversations" / "c-root.db").write_text("conversation")
    term = await agy_runner.terminal(SESSION)
    await term.expect("READY")
    await term.send("exit 0")
    await term.until_closed()
    assert sorted(p.name for p in persisted.iterdir()) == ["brain", "conversation_summaries.db", "conversations"]
    second = await _start(agy_runner, OTHER)
    assert (_cli(second) / "conversations" / "c-root.db").read_text() == "conversation"
    assert json.loads((_cli(second) / "antigravity-oauth-token").read_text())["token"]["access_token"] == TOKEN


@pytest.mark.parametrize("planted", ["brain", "conversation_summaries.db"])
async def test_a_planted_link_turns_all_persistence_off(agy_runner: Runner, planted: str) -> None:
    persisted = agy_runner.config.harness_state / "antigravity"
    persisted.mkdir(parents=True)
    (persisted / planted).symlink_to(agy_runner.layout.outside, target_is_directory=planted == "brain")
    paths = await _start(agy_runner)
    assert not any((_cli(paths) / name).exists() for name in ("conversations", "brain", "conversation_summaries.db"))
    assert list(agy_runner.layout.outside.iterdir()) == [agy_runner.layout.outside / "secret.txt"]


def test_mcp_tools_and_a_custom_base_url(tmp_path: Path) -> None:
    adapter = AntigravityAdapter(base_url="http://cp.internal:8080/proxy/google/")
    lint = SandboxMcpTool.model_validate_json('{"kind": "sandbox", "name": "lint", "command": ["/usr/bin/lint", "-q"]}')
    paths = SessionPaths.under(tmp_path, SESSION)
    paths.root.mkdir()
    paths.home.mkdir()
    adapter.write_config(paths, hook_helper=Path("/usr/local/bin/histarium-hook"), workspace=Path("/workspace"),
                         mcp_tools=[lint], session_token=TOKEN)  # fmt: skip
    mcp = json.loads((paths.home / ".gemini" / "config" / "mcp_config.json").read_text())
    assert mcp == {"mcpServers": {"lint": {"command": "/usr/bin/lint", "args": ["-q"], "disabled": False}}}
    assert adapter.environment(session_token=TOKEN, paths=paths)["CLOUD_CODE_URL"] == "http://cp.internal:8080/proxy/google"


def test_build_adapters_registers_antigravity() -> None:
    adapters = build_adapters(anthropic_base_url="http://control-plane:8080/proxy/anthropic")
    adapter = adapters[Harness.ANTIGRAVITY]
    assert isinstance(adapter, AntigravityAdapter) and adapter.interrupt_key == b"\x1b"
    assert adapter.reads_osc7501 and adapter.trusts_userinfo_ca
    assert str(adapter.install.executable) == "/opt/histarium/antigravity/bin/agy"
    assert not adapters[Harness.CODEX].reads_osc7501 and not adapters[Harness.CLAUDE_CODE].trusts_userinfo_ca
