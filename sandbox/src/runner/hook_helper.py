#!/usr/local/bin/python3 -I
"""histarium-hook: relay one harness hook event to the session runner.

Installed in the image as ``/usr/local/bin/histarium-hook`` (standard library
only, so it runs under the cage with nothing but the system read-only grants).
The per-session harness config registers it for each status event, for example::

    /usr/local/bin/histarium-hook --socket /home/agent/sessions/<id>/hook.sock turn_finished

It reads the harness's hook JSON from stdin (bounded), keeps a few small
display fields (and, for ``prompt_submitted``, the start of the submitted
prompt: control characters removed, at most ``MAX_PROMPT_CHARS``), sends
one JSON line to the runner's per-session Unix socket and waits briefly
for an acknowledgement.

Antigravity CLI registers it with the kind ``antigravity`` for all its relayed
events: the helper then decides the kind from agy's own fields
(``antigravity_kind``) and sends nothing for an event that reports no status
(a later invocation of a turn, a subagent's prompt). It never writes to stdout and always exits 0, so a
missing or slow runner can never block or steer the harness.
The runner validates everything again and binds the event to the session that
owns the socket; nothing here is trusted.
"""

from __future__ import annotations

import json
import os
import re
import select
import socket
import sys
import unicodedata

MAX_STDIN_BYTES = 256 * 1024
MAX_FIELD_CHARS = 1024
MAX_PROMPT_CHARS = 500  # shared_data.sessions.HOOK_PROMPT_MAX_CHARS (this helper imports nothing from Histarium)
TIMEOUT_SECONDS = 2.0

# Harness hook-input fields copied into the report (all optional, all display-only).
_STRING_FIELDS = ("hook_event_name", "notification_type", "message", "agent_id", "agent_type")
_PROMPT_KIND = "prompt_submitted"
ANTIGRAVITY = "antigravity"  # the kind argument that asks the helper to map an Antigravity CLI event itself
_SPACE = re.compile(r"\s+")
_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|.)?", re.DOTALL)
_DROPPED = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def clean_prompt(value: str) -> str:
    """One display line: escape sequences and control characters removed, at most ``MAX_PROMPT_CHARS``."""
    value = _SPACE.sub(" ", _ESCAPE.sub("", value[: MAX_STDIN_BYTES]))
    value = "".join(ch for ch in value if unicodedata.category(ch) not in _DROPPED)
    return _SPACE.sub(" ", value).strip()[:MAX_PROMPT_CHARS].rstrip()


def _read_stdin() -> dict[str, object]:
    if sys.stdin is None or sys.stdin.isatty():
        return {}
    fd = sys.stdin.fileno()
    chunks: list[bytes] = []
    size = 0
    while size <= MAX_STDIN_BYTES:
        ready, _, _ = select.select([fd], [], [], TIMEOUT_SECONDS)
        if not ready:
            break
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    if size > MAX_STDIN_BYTES:
        return {}
    try:
        data = json.loads(b"".join(chunks) or b"{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def antigravity_kind(hook_input: dict[str, object]) -> tuple[str, dict[str, object]] | None:
    """The status kind of an Antigravity CLI 1.5.23 hook event and the fields to send, or None for none.

    agy's events (``hookEventName``) carry ``conversationId`` and ``rootConversationId``; a subagent's differ. The
    root conversation: ``SessionStart`` (at its first prompt) -> session started; ``PreInvocation`` with
    ``invocationNum`` 0 (a turn's first model call) -> prompt submitted, its prompt from ``lastUserInput``; ``Stop``
    -> turn finished, or failed when ``terminationReason`` is ``ERROR``. A subagent: ``SessionStart`` and ``Stop``
    -> subagent started and finished, its id the subagent's ``conversationId``. Everything else: no status.
    """
    event = hook_input.get("hookEventName")
    conversation = hook_input.get("conversationId")
    root = hook_input.get("rootConversationId")
    subagent = isinstance(conversation, str) and isinstance(root, str) and bool(root) and conversation != root
    fields: dict[str, object] = {"hook_event_name": event} if isinstance(event, str) else {}
    if subagent:
        fields["agent_id"] = conversation
        if event == "SessionStart":
            return "subagent_started", fields
        if event == "Stop":
            return "subagent_finished", fields
        return None
    if event == "SessionStart":
        return "session_started", fields
    if event == "PreInvocation" and hook_input.get("invocationNum") == 0:
        prompt = hook_input.get("lastUserInput")
        if isinstance(prompt, str):
            fields["prompt"] = prompt
        return _PROMPT_KIND, fields
    if event == "Stop":
        return ("turn_failed" if hook_input.get("terminationReason") == "ERROR" else "turn_finished"), fields
    return None


def build_message(kind: str, hook_input: dict[str, object]) -> bytes | None:
    """The message for the runner, or None when the event reports no status (Antigravity)."""
    if kind == ANTIGRAVITY:
        mapped = antigravity_kind(hook_input)
        if mapped is None:
            return None
        kind, hook_input = mapped
    message: dict[str, object] = {"kind": kind}
    for field in _STRING_FIELDS:
        value = hook_input.get(field)
        if isinstance(value, str):
            message[field] = value[:MAX_FIELD_CHARS]
    prompt = hook_input.get("prompt")  # Claude Code's UserPromptSubmit input field (Antigravity: lastUserInput)
    if kind == _PROMPT_KIND and isinstance(prompt, str):
        cleaned = clean_prompt(prompt)
        if cleaned:
            message["prompt"] = cleaned
    return json.dumps(message, separators=(",", ":")).encode() + b"\n"


def send(socket_path: str, payload: bytes) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT_SECONDS)
        sock.connect(socket_path)
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        sock.recv(16)


def main(argv: list[str]) -> int:
    try:
        if len(argv) != 3 or argv[0] != "--socket":
            return 0
        socket_path, kind = argv[1], argv[2]
        message = build_message(kind, _read_stdin())
        if message is not None:
            send(socket_path, message)
    except Exception:  # noqa: BLE001 - a hook must never fail the harness
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
