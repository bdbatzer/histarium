"""Codex adapter: launch line, environment and per-session config (Codex CLI 0.169.0).

Everything here was checked against the pinned CLI behind a logging fake model API and CONNECT proxy, with no
credentials (``docs/harness-notes.md``, section 2).

Credential model. Codex holds no OpenAI credential, only its session token, as the API key of a
stand-in API-key login (``auth.json``: ``auth_mode = "apikey"``), and talks to the control plane's
proxy through a custom model provider (``requires_openai_auth``, so it sends that key as
``Authorization: Bearer``). The proxy swaps in the real credential: an OpenAI API key, or the control
plane's own ChatGPT login (access token and ``ChatGPT-Account-Id``; it refreshes that login itself).
A ChatGPT-mode stand-in (``auth_mode = "chatgpt"`` with placeholder tokens) was tried and rejected:

- Codex's TUI then insists on "workspace routing discovery" (``GET <chatgpt_base_url>/wham/accounts/check``)
  and refuses to start unless that names an HTTPS backend origin for the account, so it cannot be
  routed through ``http://control-plane:8080`` with a fake account;
- it also sends plugin, connector, account-settings and analytics calls to the ChatGPT backend, and
  refreshes its (placeholder) tokens on a schedule.

With the API-key stand-in Codex sends only ``POST <base_url>/responses`` (compaction too), never tries a
token refresh (an API key has none) and needs no account metadata. ``CODEX_REFRESH_TOKEN_URL_OVERRIDE``
still points any refresh at the proxy, which refuses it (it is not an allowed endpoint), so nothing
about a refresh can reach OpenAI from a sandbox.

Config written into the session's ``CODEX_HOME`` (``$HOME/.codex``):
  ``config.toml`` (0444): the provider, Codex's own sandbox off (``danger-full-access``: the Histarium
      cage is the boundary, and Codex's Linux sandbox needs namespaces the container does not allow)
      with ``approval_policy = "on-request"`` (Codex's own default; with no inner sandbox it asks only
      when it decides to, the operator can change it with ``/approvals``), background traffic off
      (``FIXED_CONFIG``), the hooks below, the workspace marked trusted, and the sandbox's in-cage MCP
      servers. Read-only to discourage edits, but the harness owns HOME: hooks are a convenience.
  ``auth.json`` (0600): the stand-in login above.
  ``sessions`` -> ``<state_dir>/sessions`` (a symlink), when the runner has persistent harness state
      (``/harness-state/codex``): the conversation rollouts, from which Codex rebuilds its thread index
      in a fresh ``CODEX_HOME``, so ``codex resume --last`` and ``/resume`` find earlier conversations
      after a shut down and start (verified with 0.169.0). Nothing else persists.

Hooks: Codex's hook events have Claude Code's shape (JSON on stdin with ``hook_event_name``, and
``prompt`` for ``UserPromptSubmit``), so ``histarium-hook`` relays them unchanged. Codex runs a hook
only once its definition is "trusted"; the trust record is a hash Codex computes, so the runner passes
``--dangerously-bypass-hook-trust`` instead (Histarium writes these hooks itself; a hook planted in the
workspace runs in the same cage as everything the agent runs). The legacy ``notify`` program is not
used: it reports only ``agent-turn-complete``, also for Codex's hidden title-generation turns.
"""

from __future__ import annotations

import json
import os
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import urlsplit

from shared_data.common import Harness
from shared_data.definitions import SandboxMcpTool
from shared_data.sessions import HookEventKind

from .base import HarnessInstall, SessionPaths, ensure_private_dir

CODEX_VERSION = "0.169.0"  # sandbox/Dockerfile CODEX_VERSION
DEFAULT_INSTALL_DIR = Path("/opt/histarium/codex")
DEFAULT_INSTALL = HarnessInstall(
    executable=DEFAULT_INSTALL_DIR / "bin" / "codex",
    read_only_paths=(DEFAULT_INSTALL_DIR,),
    bin_dirs=(DEFAULT_INSTALL_DIR / "bin",),
)
DEFAULT_BASE_URL = "http://control-plane:8080/proxy/openai/v1"
PROVIDER_ID = "histarium"
HOOK_TIMEOUT_SECONDS = 3  # Codex clamps Interrupt hooks to 3 s (and warns); histarium-hook needs 2 s

# Fixed settings (never caller-controlled), each checked against 0.169.0 with the probe:
#   check_for_update_on_startup = false: no release check (api.github.com, npm registry).
#   analytics/feedback/otel off: no analytics events, no feedback uploads, no OTLP metrics (ab.chatgpt.com).
#   features.enable_request_compression = false: request bodies stay plain JSON (zstd otherwise), which
#       the proxy must read to scan them.
#   features.apps/plugins/remote_plugin/tool_suggest = false: no connector MCP, plugin catalog or
#       suggestion calls to the ChatGPT backend.
#   features.daemon_auto_start/in_app_updates = false: no shared background app server, no updater.
#   tui.show_tooltips = false, notice.*: no tip, full-access or world-writable dialogs in the way.
#   web_search = "disabled": no web search tool. Under sandbox_mode = "danger-full-access" Codex 0.169.0 always
#       declares live search (external_web_access: true, which can open pages the model names), whatever
#       web_search = "cached" or web_search_mode say (docs/harness-notes.md, 2.5); the proxy refuses live search
#       (control_plane/src/provider_features.py), so it is turned off here instead of every request being refused.
# Still seen and harmless: one CONNECT to raw.githubusercontent.com at start-up (the TUI's announcement
# tip; no setting turns it off in 0.169.0), which the forward proxy denies.
FIXED_TOP_LEVEL: Mapping[str, object] = {
    "model_provider": PROVIDER_ID,
    "sandbox_mode": "danger-full-access",
    "approval_policy": "on-request",
    "check_for_update_on_startup": False,
    "cli_auth_credentials_store": "file",
    "web_search": "disabled",
}
FIXED_TABLES: Mapping[str, Mapping[str, object]] = {
    "analytics": {"enabled": False},
    "feedback": {"enabled": False},
    "otel": {"exporter": "none", "metrics_exporter": "none", "trace_exporter": "none"},
    "tui": {"show_tooltips": False},
    "notice": {"hide_full_access_warning": True, "hide_world_writable_warning": True},
    "features": {
        "enable_request_compression": False,
        "apps": False,
        "plugins": False,
        "remote_plugin": False,
        "tool_suggest": False,
        "daemon_auto_start": False,
        "in_app_updates": False,
    },
}

# Codex hook event -> Histarium status kind. Interrupt (Esc during a turn) leaves Codex waiting for input. No
# SessionEnd: a real exit is observed from the process (runner), not reported by the harness.
_HOOKS: tuple[tuple[str, HookEventKind], ...] = (
    ("SessionStart", HookEventKind.SESSION_STARTED),
    ("UserPromptSubmit", HookEventKind.PROMPT_SUBMITTED),
    ("PermissionRequest", HookEventKind.WAITING_FOR_PERMISSION),
    ("Stop", HookEventKind.TURN_FINISHED),
    ("Interrupt", HookEventKind.WAITING_FOR_INPUT),
    ("SubagentStop", HookEventKind.SUBAGENT_FINISHED),
)

# Esc is Codex's "stop the running turn" key: the TUI shows "Conversation interrupted" and keeps the
# session (verified with 0.169.0; the Interrupt hook fires). Ctrl-C twice quits Codex.
INTERRUPT_KEY = b"\x1b"


def _toml_key(key: str) -> str:
    return key if key.replace("_", "").replace("-", "").isalnum() and key.isascii() else json.dumps(key)


def _toml_value(value: object) -> str:
    """A TOML value. JSON string escapes (ASCII only, \\uXXXX) are valid TOML basic strings."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    raise TypeError(f"unsupported TOML value {type(value).__name__}")


def _table(lines: list[str], header: str, values: Mapping[str, object]) -> None:
    lines.append("")
    lines.append(header)
    lines.extend(f"{_toml_key(k)} = {_toml_value(v)}" for k, v in values.items())


class CodexAdapter:
    harness = Harness.CODEX
    has_status_hooks = True
    interrupt_key: bytes | None = INTERRUPT_KEY
    reads_osc7501 = False
    trusts_userinfo_ca = False

    def __init__(self, *, base_url: str = DEFAULT_BASE_URL, install: HarnessInstall = DEFAULT_INSTALL) -> None:
        self.base_url = base_url.rstrip("/")
        self.install = install
        parts = urlsplit(self.base_url)
        # The proxy's OpenAI prefix (".../proxy/openai"): refresh attempts are pointed at it, and refused there.
        prefix = parts.path.rsplit("/v1", 1)[0] if parts.path.endswith("/v1") else parts.path
        self.refresh_url = f"{parts.scheme}://{parts.netloc}{prefix}/oauth/token"
        self.chatgpt_base_url = f"{parts.scheme}://{parts.netloc}{prefix}/backend-api/"

    def argv(self, *, resume: bool = False) -> list[str]:
        # resume --last: the most recent conversation in this workspace (from the persisted rollouts); with
        # none, Codex starts a new one.
        argv = [str(self.install.executable), "--dangerously-bypass-hook-trust"]
        return [*argv, "resume", "--last"] if resume else argv

    def environment(self, *, session_token: str, paths: SessionPaths) -> Mapping[str, str]:
        return {
            "CODEX_HOME": str(codex_home(paths)),
            "CODEX_REFRESH_TOKEN_URL_OVERRIDE": self.refresh_url,
        }

    def config_toml(self, *, hook_helper: Path, hook_socket: Path, workspace: Path,
                    mcp_tools: Sequence[SandboxMcpTool]) -> str:  # fmt: skip
        lines = ["# Written by the Histarium session runner for this session only (runner/adapters/codex.py)."]
        lines.extend(f"{k} = {_toml_value(v)}" for k, v in FIXED_TOP_LEVEL.items())
        # ChatGPT-backend calls (none are expected with the API-key stand-in) go to the proxy, never to chatgpt.com.
        lines.append(f"chatgpt_base_url = {_toml_value(self.chatgpt_base_url)}")
        for name, values in FIXED_TABLES.items():
            _table(lines, f"[{name}]", values)
        _table(lines, f"[model_providers.{PROVIDER_ID}]", {
            "name": "OpenAI (through Histarium)",
            "base_url": self.base_url,
            "wire_api": "responses",
            "requires_openai_auth": True,
            "supports_websockets": False,
        })  # fmt: skip
        _table(lines, f"[projects.{_toml_value(str(workspace))}]", {"trust_level": "trusted"})
        for event, kind in _HOOKS:
            command = f"{shlex.quote(str(hook_helper))} --socket {shlex.quote(str(hook_socket))} {kind.value}"
            lines += ["", f"[[hooks.{event}]]", f"[[hooks.{event}.hooks]]"]
            lines += ['type = "command"', f"command = {_toml_value(command)}", f"timeout = {HOOK_TIMEOUT_SECONDS}"]
        for tool in mcp_tools:
            _table(lines, f"[mcp_servers.{_toml_key(tool.name)}]",
                   {"command": tool.command[0], "args": list(tool.command[1:])})  # fmt: skip
        return "\n".join(lines) + "\n"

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
        home = codex_home(paths)
        home.mkdir(mode=0o700)
        if state_dir is not None and (sessions := ensure_private_dir(state_dir, "sessions")) is not None:
            (home / "sessions").symlink_to(sessions, target_is_directory=True)
        config = home / "config.toml"
        _write(config, self.config_toml(hook_helper=hook_helper, hook_socket=paths.hook_socket, workspace=workspace,
                                        mcp_tools=mcp_tools))  # fmt: skip
        config.chmod(0o444)
        # The stand-in login: an API-key login whose key is the session token (no OpenAI credential).
        _write(home / "auth.json", json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": session_token}))


def codex_home(paths: SessionPaths) -> Path:
    return paths.home / ".codex"


def _write(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
        if not text.endswith("\n"):
            handle.write("\n")
