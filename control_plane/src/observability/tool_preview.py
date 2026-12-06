"""Tool invocation formatting for human-readable previews.

Everything here is computed from proxied model traffic, which the sandbox
steers, so it must never touch the filesystem (a tool's ``file_path`` names a
path inside the sandbox; opening it here would read the control plane's own
files, block on a FIFO or read ``/dev/zero``) and must stay cheap: ``Edit``
strings are capped before diffing, so the diff is bounded.
"""

from __future__ import annotations

import difflib
import json
from typing import Any

_MAX_DIFF_LINES = 100
EDIT_INPUT_MAX_CHARS = 4096  # per side, before diffing
EDIT_INPUT_MAX_LINES = 200


def format_tool_preview(tool_name: str, tool_input: dict[str, Any]) -> str:
    """Generate a human-readable preview for a tool invocation.

    Returns the full formatted output without truncation. Callers are
    responsible for applying any length limits appropriate to their context
    (e.g. truncate_preview() for activity logs, a tighter limit for chat messages).
    """
    if not tool_input:
        return "(no input)"

    if tool_name.lower() == "edit":
        file_path = str(tool_input.get("file_path", "unknown"))[:1024]
        old_lines = _bounded_lines(tool_input.get("old_string", ""))
        new_lines = _bounded_lines(tool_input.get("new_string", ""))
        diff_lines = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{file_path}",
                tofile=f"b/{file_path}",
            )
        )
        if diff_lines:
            return _truncate_diff(diff_lines)
        return f"Edit {file_path}: (content identical - no diff)"

    if tool_name.lower() == "write":
        # Path and size only: the file named here is the sandbox's, and is never opened.
        file_path = str(tool_input.get("file_path", "unknown"))[:1024]
        content = tool_input.get("content", "")
        text = content if isinstance(content, str) else ""
        lines = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
        return f"Write {file_path}: {lines} line(s), {len(text)} character(s)"

    if tool_name.lower() == "bash":
        command = str(tool_input.get("command", tool_input))
        return f"$ {command}"

    if tool_name.lower() == "read":
        file_path = str(tool_input.get("file_path", tool_input))
        return f"Read: {file_path}"

    return json.dumps(tool_input, indent=2, default=str)


def format_tool_preview_value(tool_name: str, tool_input: object) -> str:
    """Best-effort tool preview when the raw input may be dicts or JSON strings."""
    if isinstance(tool_input, dict):
        return format_tool_preview(tool_name, tool_input)
    if isinstance(tool_input, str):
        stripped = tool_input.strip()
        if not stripped:
            return tool_input
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return tool_input
        if isinstance(parsed, dict):
            return format_tool_preview(tool_name, parsed)
        return json.dumps(parsed, indent=2, default=str)
    return str(tool_input)


def truncate_preview(text: str, limit: int = 500) -> str:
    """Truncate a preview string to at most *limit* characters."""
    if len(text) <= limit:
        return text
    return text[:limit] + "..."


def _bounded_lines(value: object) -> list[str]:
    text = value[:EDIT_INPUT_MAX_CHARS] if isinstance(value, str) else str(value)[:EDIT_INPUT_MAX_CHARS]
    return text.splitlines(keepends=True)[:EDIT_INPUT_MAX_LINES]


def _truncate_diff(diff_lines: list[str]) -> str:
    if len(diff_lines) <= _MAX_DIFF_LINES:
        return "".join(diff_lines)
    remaining = len(diff_lines) - _MAX_DIFF_LINES
    body = "".join(diff_lines[:_MAX_DIFF_LINES])
    return body + f"\n... {remaining} more lines (see full file in workspace)"
