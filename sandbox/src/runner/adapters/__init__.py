"""Per-harness adapters: how to launch each CLI harness and write its per-session config.

Claude Code, Codex and Antigravity CLI have adapters; a harness that is not installed in the
image gets ``harness_unavailable``. Add one by implementing ``base.HarnessAdapter``
in a sibling module and registering it in ``build_adapters``.
"""

from __future__ import annotations

from collections.abc import Mapping

from shared_data.common import Harness

from .antigravity import DEFAULT_BASE_URL as DEFAULT_GOOGLE_BASE_URL
from .antigravity import AntigravityAdapter
from .base import HarnessAdapter, HarnessInstall, SessionPaths
from .claude_code import ClaudeCodeAdapter
from .codex import CodexAdapter

__all__ = ["AntigravityAdapter", "ClaudeCodeAdapter", "CodexAdapter", "HarnessAdapter", "HarnessInstall",
           "SessionPaths", "build_adapters"]


def build_adapters(
    *,
    anthropic_base_url: str,
    openai_base_url: str = "http://control-plane:8080/proxy/openai/v1",
    google_base_url: str = DEFAULT_GOOGLE_BASE_URL,
    installs: Mapping[Harness, HarnessInstall] | None = None,
) -> dict[Harness, HarnessAdapter]:
    installs = installs or {}
    claude_kwargs = {"install": installs[Harness.CLAUDE_CODE]} if Harness.CLAUDE_CODE in installs else {}
    codex_kwargs = {"install": installs[Harness.CODEX]} if Harness.CODEX in installs else {}
    agy_kwargs = {"install": installs[Harness.ANTIGRAVITY]} if Harness.ANTIGRAVITY in installs else {}
    return {
        Harness.CLAUDE_CODE: ClaudeCodeAdapter(base_url=anthropic_base_url, **claude_kwargs),
        Harness.CODEX: CodexAdapter(base_url=openai_base_url, **codex_kwargs),
        Harness.ANTIGRAVITY: AntigravityAdapter(base_url=google_base_url, **agy_kwargs),
    }
