"""Antigravity CLI adapter: launch line, environment and per-session config (agy 1.5.23).

Everything here was checked against the pinned CLI in the Lima VM (``docs/harness-notes.md``, section 3, and the
fake-endpoint captures of this adapter's settings described in ``docs/security-overview.md``).

Credential model. agy holds no Google credential. Its token file is a stand-in: the opaque session token as the
access token, a placeholder refresh token and an expiry far in the future, so agy never tries a refresh (it does
not validate the token locally). ``CLOUD_CODE_URL`` moves every Code Assist call to the control plane's proxy over
plain HTTP (``/proxy/google``), which checks the session token, swaps in the control plane's own Google sign-in
and never answers 401 (agy refreshes and then signs out on a 401). agy also validates its token with
``GET https://www.googleapis.com/oauth2/v2/userinfo``, which the override does not move: the forward proxy answers
exactly that request for agy sessions with a synthetic profile, under a certificate from the control plane's CA,
which agy trusts through ``SSL_CERT_FILE`` (the system roots plus that CA, written by the runner).

Files written into the session HOME at every start (nothing of it persists):
  ``.gemini/antigravity-cli/antigravity-oauth-token`` (0600): the stand-in token.
  ``.gemini/antigravity-cli/cache/onboarding.json``, ``cache/default_project_id.txt``: onboarding done, the
      default CLI project (no onboarding calls, no ``setUserSettings``).
  ``.gemini/antigravity-cli/settings.json``: the colour scheme, ``/workspace`` trusted, no tips or feedback
      survey, and agy's own terminal sandbox off (it needs user namespaces; the Histarium cage is the boundary).
  ``.gemini/config/projects/default-cli-project.json``: the project a conversation belongs to (without it a
      continued conversation is "no longer valid").
  ``.gemini/config/hooks.json`` (0444): the hooks below.
  ``.gemini/config/mcp_config.json``: the sandbox's in-cage MCP servers (``agy mcp add``'s format).
  ``.gemini/antigravity-cli/{conversations,brain,conversation_summaries.db}`` -> ``<state_dir>/...`` (links),
      when the runner has persistent harness state (``/harness-state/antigravity``): the conversations, their
      artifacts and their summaries, so ``agy --continue`` finds the last conversation after a shut down and start.
      All three or none: a session whose state cannot be linked whole is not persisted.

Hooks. agy runs each hook command through a shell with the event as JSON on stdin (``hookEventName``,
``conversationId``, ``rootConversationId``, ``lastUserInput``, ``invocationNum``, ``terminationReason``).
``histarium-hook ... antigravity`` maps them (``hook_helper.antigravity_kind``): the root conversation's
``SessionStart`` is session started, its ``PreInvocation`` with ``invocationNum`` 0 is a submitted prompt, its
``Stop`` a finished turn (or a failed one when ``terminationReason`` is ``ERROR``); a subagent's (its
``conversationId`` is not the root's) ``SessionStart`` and ``Stop`` are subagent started and finished. The helper
prints nothing, which agy accepts. ``PreToolUse`` is not the helper: it answers ``{"decision":"ask"}``, which keeps
agy's own permission dialog (an empty answer would deny every tool). agy 1.5.23 runs hooks only when the
``enable-customization-kind-hooks`` experiment is on, which Google's ``listExperiments`` answer turns on.

Status agy's hooks do not report (waiting for permission or input, an interrupted turn, an error) comes from its
OSC 7501 status sequences, which the runner reads from the PTY output (``runner/osc7501.py``);
``AGY_CLI_OSC7501_MESSAGES=brief`` keeps commands and replies out of them.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path

from shared_data.common import Harness
from shared_data.definitions import SandboxMcpTool

from .base import HarnessInstall, SessionPaths, ensure_private_dir, ensure_private_file

logger = logging.getLogger(__name__)

AGY_VERSION = "1.5.23"  # sandbox/Dockerfile AGY_VERSION
DEFAULT_INSTALL_DIR = Path("/opt/histarium/antigravity")
DEFAULT_INSTALL = HarnessInstall(
    executable=DEFAULT_INSTALL_DIR / "bin" / "agy",
    read_only_paths=(DEFAULT_INSTALL_DIR,),
    bin_dirs=(DEFAULT_INSTALL_DIR / "bin",),
)
DEFAULT_BASE_URL = "http://control-plane:8080/proxy/google"
SYSTEM_CA_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")
PROJECT_ID = "default-cli-project"
PROJECT_NAME = "CLI Project"
PLACEHOLDER_REFRESH_TOKEN = "histarium-placeholder"
STAND_IN_EXPIRY = "2099-01-01T00:00:00Z"
STAND_IN_EMAIL = "agent@histarium.invalid"  # the forward proxy's synthetic userinfo profile says the same
HOOK_NAME = "histarium"
ASK_ANSWER = '{"decision":"ask"}'
PERSISTED_DIRS = ("conversations", "brain")
PERSISTED_FILES = ("conversation_summaries.db",)

FIXED_ENV: Mapping[str, str] = {
    "AGY_CLI_OSC7501": "on",  # status sequences on the PTY (runner/osc7501.py)
    "AGY_CLI_OSC7501_MESSAGES": "brief",  # no command or reply text in them
}
FIXED_SETTINGS: Mapping[str, object] = {
    "colorScheme": "dark",
    "showTips": False,
    "showFeedbackSurvey": False,
    "enableTerminalSandbox": False,
}

# Esc stops agy's running turn and keeps the session (docs/harness-notes.md, section 3.9).
INTERRUPT_KEY = b"\x1b"


class AntigravityAdapter:
    harness = Harness.ANTIGRAVITY
    has_status_hooks = True
    interrupt_key: bytes | None = INTERRUPT_KEY
    reads_osc7501 = True
    trusts_userinfo_ca = True

    def __init__(self, *, base_url: str = DEFAULT_BASE_URL, install: HarnessInstall = DEFAULT_INSTALL) -> None:
        self.base_url = base_url.rstrip("/")
        self.install = install

    def argv(self, *, resume: bool = False) -> list[str]:
        # --continue: the most recent conversation (from the persisted conversations); with none, a new one.
        executable = str(self.install.executable)
        return [executable, "--continue"] if resume else [executable]

    def environment(self, *, session_token: str, paths: SessionPaths) -> Mapping[str, str]:
        return {**FIXED_ENV, "CLOUD_CODE_URL": self.base_url, "SSL_CERT_FILE": str(ca_bundle_path(paths))}

    def hooks(self, hook_helper: Path, hook_socket: Path) -> dict[str, object]:
        command = f"{shlex.quote(str(hook_helper))} --socket {shlex.quote(str(hook_socket))} antigravity"
        relay = [{"type": "command", "command": command}]
        ask = [{"type": "command", "command": f"printf '%s\\n' {shlex.quote(ASK_ANSWER)}"}]
        return {HOOK_NAME: {
            "SessionStart": relay,
            "PreInvocation": relay,
            "Stop": relay,
            "PreToolUse": [{"matcher": "*", "hooks": ask}],
        }}  # fmt: skip

    def settings(self, workspace: Path) -> dict[str, object]:
        return {**FIXED_SETTINGS, "trustedWorkspaces": [str(workspace)]}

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
        gemini = paths.home / ".gemini"
        cli = gemini / "antigravity-cli"
        config = gemini / "config"
        for directory in (gemini, cli, cli / "cache", config, config / "projects"):
            directory.mkdir(mode=0o700)
        if state_dir is not None:
            _link_state(cli, state_dir)
        _write(cli / "antigravity-oauth-token", json.dumps({
            "token": {"access_token": session_token, "token_type": "Bearer",
                      "refresh_token": PLACEHOLDER_REFRESH_TOKEN, "expiry": STAND_IN_EXPIRY, "expires_in": 3599},
            "auth_method": "consumer",
            "id_token_email": STAND_IN_EMAIL,
        }))  # fmt: skip
        _write(cli / "cache" / "onboarding.json", json.dumps(
            {"consumerOnboardingComplete": True, "enterpriseOnboardingComplete": False, "onboardingComplete": True}
        ))  # fmt: skip
        _write(cli / "cache" / "default_project_id.txt", PROJECT_ID)
        _write(cli / "settings.json", json.dumps(self.settings(workspace), indent=2))
        _write(config / "projects" / f"{PROJECT_ID}.json",
               json.dumps({"id": PROJECT_ID, "name": PROJECT_NAME, "projectResources": {}}))  # fmt: skip
        _write(config / "mcp_config.json", json.dumps({"mcpServers": {
            tool.name: {"command": tool.command[0], "args": list(tool.command[1:]), "disabled": False}
            for tool in mcp_tools
        }}, indent=2))  # fmt: skip
        hooks = config / "hooks.json"
        _write(hooks, json.dumps(self.hooks(hook_helper, paths.hook_socket), indent=2))
        hooks.chmod(0o444)


def ca_bundle_path(paths: SessionPaths) -> Path:
    """Where the runner writes the system roots plus the control plane's userinfo CA (``SSL_CERT_FILE``)."""
    return paths.home / ".gemini" / "histarium-ca-bundle.pem"


def _link_state(cli: Path, state_dir: Path) -> None:
    """Link the conversations, their artifacts and summaries into the persisted state: all three, or none."""
    targets = [ensure_private_dir(state_dir, name) for name in PERSISTED_DIRS]
    targets += [ensure_private_file(state_dir, name) for name in PERSISTED_FILES]
    if any(target is None for target in targets):
        logger.warning("antigravity state in %s is not usable whole; this session is not persisted", state_dir)
        return
    for name, target in zip((*PERSISTED_DIRS, *PERSISTED_FILES), targets, strict=True):
        assert target is not None
        (cli / name).symlink_to(target, target_is_directory=name in PERSISTED_DIRS)


def _write(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
        if not text.endswith("\n"):
            handle.write("\n")
