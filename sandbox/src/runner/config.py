"""Runner configuration: fixed defaults for the image, a few overrides from the launcher's environment.

The runner's own environment is set by the trusted launcher; the harness never
sees it (each harness environment is built from scratch). Overrides:

``HISTARIUM_RUNNER_PORT``           listen port (default 7000)
``HISTARIUM_RUNNER_SESSIONS_ROOT``  per-session dirs (default /home/agent/sessions)
``HISTARIUM_RUNNER_WORKSPACE``      the project workspace (default /workspace)
``HISTARIUM_RUNNER_ATTACHMENTS``    read-only attachments (default /attachments)
``HISTARIUM_RUNNER_HARNESS_STATE``  persistent per-sandbox harness state (default /harness-state;
                                  the launcher mounts it rw; if it is missing, nothing persists)
``HISTARIUM_ANTHROPIC_BASE_URL``    Claude Code's proxy base URL
                                  (default http://control-plane:8080/proxy/anthropic)
``HISTARIUM_OPENAI_BASE_URL``       Codex's proxy base URL
                                  (default http://control-plane:8080/proxy/openai/v1)
``HISTARIUM_GOOGLE_BASE_URL``       Antigravity CLI's Code Assist URL (``CLOUD_CODE_URL``)
                                  (default http://control-plane:8080/proxy/google)
``HISTARIUM_FORWARD_PROXY_URL``     the control plane's CONNECT proxy for harnesses
                                  (default http://control-plane:8080; Antigravity sessions also fetch the
                                  proxy's userinfo CA from it, ``runner/userinfo_ca.py``)
``HISTARIUM_RUNNER_MCP_TOOLS``      optional JSON file: a list of ``SandboxMcpTool``
                                  objects written into each session's harness config
``HISTARIUM_RUNNER_GIT_IDENTITY``   optional JSON ``GitIdentity`` (the definition's ``git_identity``, set by the
                                  launcher): GIT_AUTHOR_* and GIT_COMMITTER_* in every harness session
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import TypeAdapter
from shared_data.common import Harness
from shared_data.definitions import GitIdentity, SandboxMcpTool
from shared_data.runner_auth import NONCE_TTL_SECONDS, RUNNER_SECRET_MIN_LENGTH

from .adapters.antigravity import DEFAULT_BASE_URL as DEFAULT_GOOGLE_BASE_URL
from .adapters.antigravity import SYSTEM_CA_BUNDLE
from .adapters.base import HarnessInstall
from .adapters.claude_code import DEFAULT_BASE_URL
from .adapters.codex import DEFAULT_BASE_URL as DEFAULT_OPENAI_BASE_URL

CAGE_SCRIPT = Path(__file__).resolve().parent / "cage.py"
SECRET_ENV = "HISTARIUM_RUNNER_SECRET"
SECRET_MIN_LENGTH = RUNNER_SECRET_MIN_LENGTH

_MCP_TOOLS_ADAPTER: TypeAdapter[tuple[SandboxMcpTool, ...]] = TypeAdapter(tuple[SandboxMcpTool, ...])


def default_cage_command() -> tuple[str, ...]:
    """Run the cage as a fresh, isolated interpreter (ignores PYTHON* variables and user site-packages)."""
    return (sys.executable, "-I", str(CAGE_SCRIPT))


@dataclass(frozen=True)
class RunnerConfig:
    host: str = "0.0.0.0"
    port: int = 7000
    sessions_root: Path = Path("/home/agent/sessions")
    workspace: Path = Path("/workspace")
    attachments: Path = Path("/attachments")
    harness_state: Path = Path("/harness-state")
    anthropic_base_url: str = DEFAULT_BASE_URL
    openai_base_url: str = DEFAULT_OPENAI_BASE_URL
    google_base_url: str = DEFAULT_GOOGLE_BASE_URL
    forward_proxy_url: str = "http://control-plane:8080"
    system_ca_bundle: Path = SYSTEM_CA_BUNDLE
    hook_helper: Path = Path("/usr/local/bin/histarium-hook")
    mcp_tools: tuple[SandboxMcpTool, ...] = ()
    git_identity: GitIdentity | None = None
    harness_installs: Mapping[Harness, HarnessInstall] = field(default_factory=dict)  # overrides adapter defaults
    cage_command: tuple[str, ...] = field(default_factory=default_cage_command)

    terminal_term: str = "xterm-256color"
    default_lang: str = "C.UTF-8"
    stop_grace_seconds: float = 5.0
    launch_timeout_seconds: float = 15.0
    exit_drain_seconds: float = 1.0
    max_running_sessions: int = 16
    max_retained_exited: int = 32
    scrollback_bytes: int = 256 * 1024
    terminal_client_buffer_bytes: int = 1024 * 1024
    event_backlog: int = 256
    event_subscriber_buffer: int = 1024
    auth_nonce_ttl_seconds: float = NONCE_TTL_SECONDS
    auth_nonces_per_peer: int = 16
    auth_nonces_total: int = 1024

    def __post_init__(self) -> None:
        for path in (self.sessions_root, self.workspace, self.attachments, self.harness_state, self.hook_helper):
            if not path.is_absolute():
                raise ValueError(f"runner paths must be absolute: {path}")
        for name, url in (("Anthropic", self.anthropic_base_url), ("OpenAI", self.openai_base_url),
                          ("Google", self.google_base_url)):
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.query or parts.fragment:
                raise ValueError(f"the {name} base URL must be an http(s) URL without query or fragment")
        proxy = urlsplit(self.forward_proxy_url)
        if proxy.scheme != "http" or not proxy.hostname or proxy.path not in ("", "/") or proxy.username:
            raise ValueError("the forward proxy URL must be http://host[:port] without credentials or path")
        if self.max_running_sessions + self.max_retained_exited > 64:
            raise ValueError("at most 64 sessions may be listed")

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> RunnerConfig:
        kwargs: dict[str, object] = {}
        if "HISTARIUM_RUNNER_PORT" in env:
            kwargs["port"] = int(env["HISTARIUM_RUNNER_PORT"])
        for name, key in (
            ("HISTARIUM_RUNNER_SESSIONS_ROOT", "sessions_root"),
            ("HISTARIUM_RUNNER_WORKSPACE", "workspace"),
            ("HISTARIUM_RUNNER_ATTACHMENTS", "attachments"),
            ("HISTARIUM_RUNNER_HARNESS_STATE", "harness_state"),
        ):
            if name in env:
                kwargs[key] = Path(env[name])
        if "HISTARIUM_ANTHROPIC_BASE_URL" in env:
            kwargs["anthropic_base_url"] = env["HISTARIUM_ANTHROPIC_BASE_URL"]
        if "HISTARIUM_OPENAI_BASE_URL" in env:
            kwargs["openai_base_url"] = env["HISTARIUM_OPENAI_BASE_URL"]
        if "HISTARIUM_GOOGLE_BASE_URL" in env:
            kwargs["google_base_url"] = env["HISTARIUM_GOOGLE_BASE_URL"]
        if "HISTARIUM_FORWARD_PROXY_URL" in env:
            kwargs["forward_proxy_url"] = env["HISTARIUM_FORWARD_PROXY_URL"]
        if env.get("HISTARIUM_RUNNER_GIT_IDENTITY"):
            kwargs["git_identity"] = GitIdentity.model_validate_json(env["HISTARIUM_RUNNER_GIT_IDENTITY"])
        if env.get("HISTARIUM_RUNNER_MCP_TOOLS"):
            kwargs["mcp_tools"] = load_mcp_tools(Path(env["HISTARIUM_RUNNER_MCP_TOOLS"]))
        return cls(**kwargs)  # type: ignore[arg-type]


def load_mcp_tools(path: Path) -> tuple[SandboxMcpTool, ...]:
    """Load the sandbox's in-cage MCP servers (strictly validated; a bad file stops the runner)."""
    raw = path.read_bytes()
    if len(raw) > 64 * 1024:
        raise ValueError("MCP tools file too large")
    tools = _MCP_TOOLS_ADAPTER.validate_json(raw)
    if len({tool.name for tool in tools}) != len(tools):
        raise ValueError("MCP tool names must be unique")
    return tools
