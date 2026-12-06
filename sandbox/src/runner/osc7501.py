"""Antigravity CLI's OSC 7501 status sequences, read from the PTY output and turned into status reports.

With ``AGY_CLI_OSC7501=on`` agy 1.5.23 writes ``ESC ] 7501 ; state=<s>[:kind=<k>]:app=antigravity[:msg=<base64>]
BEL`` whenever its own status changes (``docs/harness-notes.md``, section 3.6): ``idle``, ``working``,
``blocked`` with ``kind`` ``permission``, ``question`` or ``auth``, ``done`` and ``error``. It is the harness's own,
explicit status signal for what its hooks do not report, so the runner reads it the way it relays hooks: as
sandbox-reported display data, bound to the session whose PTY it came from. Any process in the session can write
these bytes (``cat`` of a file holding them), exactly as any process in the session can call the hook helper; a
report carries no authority either way. The sequence stays in the output (xterm ignores an OSC it does not know).

What each state reports (the hooks give session started, prompt submitted and turn finished):

- ``blocked:kind=permission`` -> waiting for permission; ``blocked:kind=question`` -> waiting for input.
  ``blocked:kind=auth`` reports nothing: agy flashes it at start before it has read its (stand-in) token.
- ``working`` after a wait -> working again.
- ``idle`` after ``working`` or a wait, with no ``done`` or ``error`` in between: the turn was interrupted (Esc),
  agy waits for input.
- ``error`` -> the turn failed.
- ``done`` reports nothing: agy's ``Stop`` hook reports the finished turn.

A sequence split across reads is reassembled (at most ``MAX_SEQUENCE`` bytes are held); a longer one, or one
that never ends, is dropped. ``msg`` (base64, brief with ``AGY_CLI_OSC7501_MESSAGES=brief``) is never decoded.
"""

from __future__ import annotations

import json

PREFIX = b"\x1b]7501;"
MAX_SEQUENCE = 1024
_TERMINATORS = (b"\x07", b"\x1b\\")
_WAITS = frozenset({"permission", "question"})  # a blocked kind the operator must answer


def _fields(body: bytes) -> dict[str, str]:
    fields: dict[str, str] = {}
    for part in body.decode("ascii", errors="replace").split(":"):
        key, sep, value = part.partition("=")
        if sep and key not in fields:
            fields[key] = value
    return fields


class Osc7501Parser:
    """Feed it PTY output; it returns the hook messages (``hooks.parse_hook_message`` JSON) the states report."""

    def __init__(self) -> None:
        self._carry = b""
        self._state: str | None = None
        self._waiting = False  # the last state was a wait for the operator (blocked on permission or a question)

    def feed(self, data: bytes) -> list[bytes]:
        buffer = self._carry + data
        self._carry = b""
        messages: list[bytes] = []
        start = 0
        while True:
            at = buffer.find(PREFIX, start)
            if at < 0:
                self._carry = _partial_prefix(buffer[max(start, len(buffer) - len(PREFIX) + 1):])
                return messages
            body_start = at + len(PREFIX)
            end, size = _terminator(buffer, body_start)
            if end < 0:
                if len(buffer) - at <= MAX_SEQUENCE:
                    self._carry = buffer[at:]
                return messages  # a longer unterminated sequence is dropped
            if end - at <= MAX_SEQUENCE:
                message = self._transition(_fields(buffer[body_start:end]))
                if message is not None:
                    messages.append(message)
            start = end + size

    def _transition(self, fields: dict[str, str]) -> bytes | None:
        if fields.get("app") != "antigravity":
            return None
        state, kind = fields.get("state", ""), fields.get("kind")
        previous, self._state = self._state, state
        waited, self._waiting = self._waiting, state == "blocked" and kind in _WAITS
        label = f"OSC 7501 {state}" + (f" {kind}" if kind else "")
        if state == "blocked" and kind == "permission":
            return _message("waiting_for_permission", label)
        if state == "blocked" and kind == "question":
            return _message("waiting_for_input", label)
        if state == "working" and waited:
            return _message("working", label)
        if state == "idle" and (previous == "working" or waited):
            return _message("waiting_for_input", label)
        if state == "error":
            return _message("turn_failed", label)
        return None


def _terminator(buffer: bytes, start: int) -> tuple[int, int]:
    found = [(i, len(t)) for t in _TERMINATORS if (i := buffer.find(t, start)) >= 0]
    return min(found) if found else (-1, 0)


def _partial_prefix(tail: bytes) -> bytes:
    """The end of *tail* that could be the start of a sequence split across reads."""
    for size in range(min(len(tail), len(PREFIX) - 1), 0, -1):
        if PREFIX.startswith(tail[-size:]):
            return tail[-size:]
    return b""


def _message(kind: str, label: str) -> bytes:
    return json.dumps({"kind": kind, "hook_event_name": label}).encode() + b"\n"
