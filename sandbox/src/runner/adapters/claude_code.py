"""Claude Code adapter: launch line, environment and per-session config.

Checked against the pinned CLI (``docs/harness-notes.md``, section 1): Claude Code runs under whole-process
Landlock with a per-session HOME, ``ANTHROPIC_BASE_URL`` pointing at the control plane's proxy
and the opaque session token in ``CLAUDE_CODE_OAUTH_TOKEN`` (the proxy swaps in
the real credential). It keeps its state under ``$HOME/.claude`` and
``$HOME/.claude.json`` and puts sockets under ``$TMPDIR``.

Config written into the session HOME:
  ``.claude/settings.json`` (mode 0444): hook registrations that run
      ``histarium-hook`` for the status events below, plus ``FIXED_SETTINGS``. Read-only to discourage
      edits, but the harness owns HOME and can change it; hooks are a
      convenience and their reports carry no authority.
  ``.claude.json``: onboarding marked complete (skips the theme picker) and
      the sandbox's in-cage MCP servers (``SandboxMcpTool``), if any, and the
      workspace trust prompt pre-accepted for the workspace (the cage, not that
      prompt, is the boundary).
  ``.claude/projects`` -> ``<state_dir>/projects`` (a symlink), when the runner
      has persistent harness state (``/harness-state/claude-code``): the
      conversation transcripts (and Claude Code's auto-memory notes, which live
      beside them), so ``claude --continue``, ``--resume`` and ``/resume`` find
      earlier sessions after a shut down and start. Nothing else persists:
      settings, hooks, MCP config and ``.claude.json`` are written fresh into
      the per-session HOME every time, so a planted file in the state cannot
      register a hook or an MCP server. Verified with Claude Code 2.1.325:
      ``--continue`` in a fresh HOME restores the conversation through the link.
"""

from __future__ import annotations

import json
import os
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path

from shared_data.common import Harness
from shared_data.definitions import SandboxMcpTool
from shared_data.sessions import HookEventKind

from .base import HarnessInstall, SessionPaths, ensure_private_dir

DEFAULT_INSTALL_DIR = Path("/opt/histarium/claude-code")
DEFAULT_INSTALL = HarnessInstall(
    executable=DEFAULT_INSTALL_DIR / "bin" / "claude",
    read_only_paths=(DEFAULT_INSTALL_DIR,),
    bin_dirs=(DEFAULT_INSTALL_DIR / "bin",),
)
DEFAULT_BASE_URL = "http://control-plane:8080/proxy/anthropic"

HOOK_TIMEOUT_SECONDS = 5

# Fixed switches (never caller-controlled). Each was checked against Claude Code 2.1.325 (the binary and a
# probe run behind a logging CONNECT proxy; docs/harness-notes.md, section 1.3):
#   DISABLE_AUTOUPDATER: no self-update into the read-only install dir (downloads.claude.ai releases).
#   CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "essential traffic" mode: no telemetry, error reporting,
#       feature flags, bootstrap or release-notes fetches. It does NOT stop the marketplace auto-install.
#   CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL: no install of the official plugin marketplace at
#       start-up: a fetch from downloads.claude.ai/claude-code-releases/plugins/..., then a `git clone` from
#       github.com as the fallback (retried with every fresh HOME, so in every session).
#   DISABLE_TELEMETRY, DISABLE_ERROR_REPORTING: implied by the essential-traffic mode; set anyway so a
#       future change to that mode cannot silently re-enable them.
FIXED_ENV: Mapping[str, str] = {
    "DISABLE_AUTOUPDATER": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
}

# Fixed user settings besides the hooks. skipWebFetchPreflight: WebFetch otherwise first asks
# https://api.anthropic.com/api/web/domain_info (a fixed host; ANTHROPIC_BASE_URL does not move it), which the
# forward proxy denies, so every fetch failed with "Unable to verify if domain ... is safe to fetch". The
# sandbox's domain policy is the control plane's extra_domains, not that check.
FIXED_SETTINGS: Mapping[str, object] = {
    "skipWebFetchPreflight": True,
}

# Claude Code hook event (and Notification matcher) -> Histarium status kind. No SessionEnd: Claude Code also sends it
# on /resume and /clear while the process keeps running; a real exit is observed from the process (runner).
_HOOKS: tuple[tuple[str, str | None, HookEventKind], ...] = (
    ("SessionStart", None, HookEventKind.SESSION_STARTED),
    ("UserPromptSubmit", None, HookEventKind.PROMPT_SUBMITTED),
    ("Notification", "permission_prompt", HookEventKind.WAITING_FOR_PERMISSION),
    ("Notification", "idle_prompt", HookEventKind.WAITING_FOR_INPUT),
    ("Stop", None, HookEventKind.TURN_FINISHED),
    ("SubagentStart", None, HookEventKind.SUBAGENT_STARTED),
    ("SubagentStop", None, HookEventKind.SUBAGENT_FINISHED),
)


# Esc is Claude Code's "stop what you're doing" key: it cancels the running turn and keeps the session.
# Ctrl-C would be read as a byte too (raw mode), but a second one within a moment quits Claude Code, and a
# real SIGINT (the old Interrupt) ends it at once.
INTERRUPT_KEY = b"\x1b"


class ClaudeCodeAdapter:
    harness = Harness.CLAUDE_CODE
    has_status_hooks = True
    interrupt_key: bytes | None = INTERRUPT_KEY
    reads_osc7501 = False
    trusts_userinfo_ca = False

    def __init__(self, *, base_url: str = DEFAULT_BASE_URL, install: HarnessInstall = DEFAULT_INSTALL) -> None:
        self.base_url = base_url
        self.install = install

    def argv(self, *, resume: bool = False) -> list[str]:
        # --continue: the most recent conversation in the workspace (from the persisted transcripts); with
        # none, Claude Code prints "No conversation found to continue" and exits.
        return [str(self.install.executable), "--continue"] if resume else [str(self.install.executable)]

    def environment(self, *, session_token: str, paths: SessionPaths) -> Mapping[str, str]:
        return {
            **FIXED_ENV,
            "ANTHROPIC_BASE_URL": self.base_url,
            "CLAUDE_CODE_OAUTH_TOKEN": session_token,
        }

    def hook_settings(self, hook_helper: Path, hook_socket: Path) -> dict[str, object]:
        hooks: dict[str, list[dict[str, object]]] = {}
        for event, matcher, kind in _HOOKS:
            command = f"{shlex.quote(str(hook_helper))} --socket {shlex.quote(str(hook_socket))} {kind.value}"
            entry: dict[str, object] = {
                "hooks": [{"type": "command", "command": command, "timeout": HOOK_TIMEOUT_SECONDS}]
            }
            if matcher is not None:
                entry["matcher"] = matcher
            hooks.setdefault(event, []).append(entry)
        return {**FIXED_SETTINGS, "hooks": hooks}

    def write_config(
        self,
        paths: SessionPaths,
        *,
        hook_helper: Path,
        workspace: Path,
        mcp_tools: Sequence[SandboxMcpTool],
        state_dir: Path | None = None,
        session_token: str,
    ) -> None:
        claude_dir = paths.home / ".claude"
        claude_dir.mkdir(mode=0o700)
        if state_dir is not None and (projects := ensure_private_dir(state_dir, "projects")) is not None:
            (claude_dir / "projects").symlink_to(projects, target_is_directory=True)
        settings = claude_dir / "settings.json"
        _write_json(settings, self.hook_settings(hook_helper, paths.hook_socket))
        settings.chmod(0o444)

        state: dict[str, object] = {
            "hasCompletedOnboarding": True,
            "projects": {str(workspace): {"hasTrustDialogAccepted": True}},
        }
        if mcp_tools:
            state["mcpServers"] = {
                tool.name: {"type": "stdio", "command": tool.command[0], "args": list(tool.command[1:]), "env": {}}
                for tool in mcp_tools
            }
        _write_json(paths.home / ".claude.json", state)


def _write_json(path: Path, data: object) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
