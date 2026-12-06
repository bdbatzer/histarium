"""What a tool call says, read from its (redacted) input: the files an edit names, a shell command, a spawned agent's
prompt and label, a handback report (roadmap step 4c, review N1).

These run in the proxy, which parses model traffic: it sends their results to the operator as bounded fields of
``record_exchange`` (``sandbox_facing/recording.py``), so the operator never parses tool-input JSON from the
proxy. The operator re-checks what it can (a path must be a workspace path) and records them
(``runs/traffic.py``).
"""

from __future__ import annotations

import json
import posixpath
import re
from typing import Any

from shared_data.operator_api import validate_workspace_path

SPAWN_TOOLS: dict[str, tuple[str, ...]] = {
    "Task": ("prompt",),
    "Agent": ("prompt",),
    "spawn_agent": ("message", "prompt", "task", "input"),
    "invoke_subagent": ("Prompt",),  # Antigravity CLI 1.5.23
}
SPAWN_LABEL_FIELDS = ("task_name", "subagent_type", "agent_type", "TypeName", "description")
HANDBACK_TOOL = "SubagentHandback"  # Claude Code: a background subagent's last call; its input is the report
HANDBACK_FIELDS = ("message", "report", "result", "content")
SHELL_TOOLS = frozenset({"Bash", "shell", "shell_command", "exec_command", "local_shell", "container.exec",
                         "run_command"})  # run_command: Antigravity's, its command in CommandLine
CODE_MODE_TOOL = "exec"  # Codex code mode: the input is JavaScript calling the tools as tools.<name>(...)
EDIT_TOOLS: dict[str, tuple[str, ...]] = {
    "Write": ("file_path",),
    "Edit": ("file_path",),
    "MultiEdit": ("file_path",),
    "NotebookEdit": ("notebook_path",),
    "write_file": ("Path",),  # Antigravity CLI: absolute paths under /workspace
    "edit_file": ("Path",),
}
WORKSPACE_MOUNT = "/workspace/"
_PATCH_PATH = re.compile(r"^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$")


def workspace_path(raw: object) -> str | None:
    """A tool's path as a workspace-relative path (``/workspace/a/b`` or ``a/b``), or None."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    path = raw.strip()
    if path.startswith(WORKSPACE_MOUNT):
        path = path[len(WORKSPACE_MOUNT) :]
    elif path.startswith("/"):
        return None
    path = posixpath.normpath(path)
    try:
        return validate_workspace_path(path)
    except ValueError:
        return None


_JS_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_JS_NESTED_CALL = re.compile(r"\btools\.([A-Za-z_$][\w$]*)\s*\(")
_JS_QUOTES = "\"'`"
_JS_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": ""}


def _js_skip_space(text: str, i: int) -> int:
    while i < len(text) and text[i].isspace():
        i += 1
    return i


def _js_string(text: str, start: int) -> tuple[str, int] | None:
    """The JavaScript string literal at ``text[start]`` (', " or `), decoded, and the index after it.

    A template literal's ``${...}`` parts are kept as written (they cannot be evaluated here).
    """
    quote, i = text[start], start + 1
    out: list[str] = []
    while i < len(text):
        char = text[i]
        if char == quote:
            return "".join(out), i + 1
        if char == "\\" and i + 1 < len(text):
            escaped = text[i + 1]
            digits = {"u": 4, "x": 2}.get(escaped, 0)
            code = text[i + 2 : i + 2 + digits]
            if digits and len(code) == digits and all(c in "0123456789abcdefABCDEF" for c in code):
                out.append(chr(int(code, 16)))
                i += 2 + digits
            else:
                out.append(_JS_ESCAPES.get(escaped, escaped))
                i += 2
            continue
        out.append(char)
        i += 1
    return None


def _js_skip_value(text: str, i: int) -> int:
    """The index of the ``,`` or closing bracket that ends the JavaScript value starting at ``text[i]``."""
    depth = 0
    while i < len(text):
        char = text[i]
        if char in _JS_QUOTES:
            parsed = _js_string(text, i)
            if parsed is None:
                return len(text)
            i = parsed[1]
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif char == "," and depth == 0:
            return i
        i += 1
    return i


def _js_object(text: str, start: int) -> dict[str, str] | None:
    """The string-valued fields of the JavaScript object literal at ``text[start]`` (``{``); other values skipped."""
    fields: dict[str, str] = {}
    i = start + 1
    while (i := _js_skip_space(text, i)) < len(text):
        char = text[i]
        if char == "}":
            return fields
        if char == ",":
            i += 1
            continue
        if char in _JS_QUOTES:
            parsed = _js_string(text, i)
            if parsed is None:
                return None
            key, i = parsed
        elif (match := _JS_IDENT.match(text, i)) is not None:
            key, i = match.group(), match.end()
        else:
            return None
        i = _js_skip_space(text, i)
        if i >= len(text) or text[i] != ":":
            continue  # a shorthand property: its value is a variable
        i = _js_skip_space(text, i + 1)
        if i < len(text) and text[i] in _JS_QUOTES:
            parsed = _js_string(text, i)
            if parsed is None:
                return None
            fields[key], i = parsed
        else:
            i = _js_skip_value(text, i)
    return None


def nested_calls(script: str) -> list[tuple[str, str | dict[str, str] | None]]:
    """Each ``tools.<name>(argument)`` in a Codex code-mode script, with the argument when it is a string literal
    (decoded) or an object literal (its string-valued fields), else None."""
    calls: list[tuple[str, str | dict[str, str] | None]] = []
    for match in _JS_NESTED_CALL.finditer(script):
        i = _js_skip_space(script, match.end())
        argument: str | dict[str, str] | None = None
        if i < len(script) and script[i] in _JS_QUOTES:
            parsed = _js_string(script, i)
            argument = parsed[0] if parsed is not None else None
        elif i < len(script) and script[i] == "{":
            argument = _js_object(script, i)
        calls.append((match.group(1), argument))
    return calls


def _patch_paths(patch: object) -> list[str]:
    found: list[str] = []
    if isinstance(patch, str):
        for line in patch.splitlines():
            match = _PATCH_PATH.match(line.strip())
            if match and (p := workspace_path(match.group(1))) is not None:
                found.append(p)
    return found


def edit_paths(name: str, tool_input: Any) -> tuple[str, ...]:
    """Workspace files an edit tool call names: Claude Code's Write/Edit, Codex's apply_patch (also in code mode)."""
    found: list[str] = []
    if name in EDIT_TOOLS and isinstance(tool_input, dict):
        found = [p for field in EDIT_TOOLS[name] if (p := workspace_path(tool_input.get(field))) is not None]
    if name == "apply_patch":
        found += _patch_paths(tool_input.get("input") or tool_input.get("patch")
                              if isinstance(tool_input, dict) else tool_input)  # fmt: skip
    elif name == CODE_MODE_TOOL and isinstance(tool_input, str):
        for nested, argument in nested_calls(tool_input):
            if nested == "apply_patch":
                found += _patch_paths(argument.get("input") or argument.get("patch")
                                      if isinstance(argument, dict) else argument)  # fmt: skip
    elif isinstance(tool_input, dict) and isinstance(tool_input.get("command"), list):
        command = tool_input["command"]
        if len(command) >= 2 and command[0] == "apply_patch":  # Codex's shell form of apply_patch
            found += _patch_paths(command[1])
    return tuple(dict.fromkeys(found))


def shell_command(name: str, tool_input: Any) -> str | None:
    """The command text of a shell tool call (Claude Code's Bash, Codex's shell/exec_command), or None.

    A Codex code-mode ``exec`` script gives the commands of the shell tools it calls, one per line; one it cannot
    read (a computed command) gives the whole script.
    """
    if name == CODE_MODE_TOOL and isinstance(tool_input, str):
        commands = [
            command if (command := shell_command(nested, argument)) is not None else tool_input
            for nested, argument in nested_calls(tool_input) if nested in SHELL_TOOLS
        ]  # fmt: skip
        return "\n".join(dict.fromkeys(commands)) if commands else None
    if name not in SHELL_TOOLS:
        return None
    value = tool_input
    if isinstance(tool_input, dict):
        value = tool_input.get("command", tool_input.get("cmd", tool_input.get("CommandLine")))
    if isinstance(value, list):
        return " ".join(str(part) for part in value)
    return value if isinstance(value, str) else None


def handback_text(tool_input: Any) -> str:
    if isinstance(tool_input, str):
        return tool_input
    if isinstance(tool_input, dict):
        for field in HANDBACK_FIELDS:
            value = tool_input.get(field)
            if isinstance(value, str):
                return value
    return json.dumps(tool_input, ensure_ascii=False, default=str)


def spawn_prompt(tool_input: Any, fields: tuple[str, ...]) -> str | None:
    if not isinstance(tool_input, dict):
        return None
    for field in fields:
        value = tool_input.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def spawn_label(tool_input: Any) -> str | None:
    if isinstance(tool_input, dict):
        for field in SPAWN_LABEL_FIELDS:
            value = tool_input.get(field)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return None
