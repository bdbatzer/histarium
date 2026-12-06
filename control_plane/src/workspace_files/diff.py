"""Bounded unified diffs and line counts between two stored file versions (a run's blobs).

Inputs are recorded workspace content: untrusted and possibly hostile. Diffs
are bounded in time: after the common prefix and suffix are set aside, a
problem of at most ``INPROCESS_DIFF_CELLS`` (old lines times new lines) is
diffed in-process; anything larger runs in ``diff_worker.py``, a separate
process with memory and CPU limits, killed after ``DIFF_TIMEOUT`` seconds, in
which case the diff is reported ``truncated`` with no hunks (and no counts).
Content over ``diff_input_max_bytes`` or ``diff_input_max_lines`` is not diffed.
"""

from __future__ import annotations

import difflib
import json
import subprocess
import sys
from pathlib import Path

from shared_data.operator_api import DIFF_LINE_MAX_CHARS, DIFF_MAX_HUNKS, DIFF_MAX_LINES, DiffHunk, DiffLine, DiffLineOp

from ..config import FileSettings
from .walk import decode_text, looks_binary

DIFF_CONTEXT = 3
INPROCESS_DIFF_CELLS = 250_000
DIFF_TIMEOUT = 5.0
DIFF_WORKER = Path(__file__).with_name("diff_worker.py")
DIFF_WORKER_MEMORY_MIB = 512
Opcode = tuple[str, int, int, int, int]


def _line_pair(old: bytes | None, new: bytes | None, limits: FileSettings) -> tuple[list[str], list[str]] | str:
    """Both sides as lines (None: that side does not exist), or why there is no text diff: ``"binary"`` or
    ``"too_large"``."""
    texts: list[str] = []
    for side in (old, new):
        data = side or b""
        if len(data) > limits.diff_input_max_bytes:
            return "too_large"
        text = None if looks_binary(data, truncated=False) else decode_text(data, truncated=False)
        if text is None:
            return "binary"
        texts.append(text)
    old_lines, new_lines = _lines(texts[0]), _lines(texts[1])
    if max(len(old_lines), len(new_lines)) > limits.diff_input_max_lines:
        return "too_large"
    return old_lines, new_lines


def _lines(text: str) -> list[str]:
    if not text:
        return []
    lines = text.split("\n")
    if text.endswith("\n"):
        lines.pop()
    return lines


def _grouped_opcodes(old: list[str], new: list[str], *, timeout: float | None = None) -> list[list[Opcode]] | None:
    """``SequenceMatcher.get_grouped_opcodes`` within a time bound; None if it could not finish in time."""
    timeout = DIFF_TIMEOUT if timeout is None else timeout
    head = 0
    while head < len(old) and head < len(new) and old[head] == new[head]:
        head += 1
    tail = 0
    while tail < len(old) - head and tail < len(new) - head and old[-1 - tail] == new[-1 - tail]:
        tail += 1
    middle = (len(old) - head - tail) * (len(new) - head - tail)
    if middle <= INPROCESS_DIFF_CELLS:
        matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
        return [list(group) for group in matcher.get_grouped_opcodes(DIFF_CONTEXT)]
    cpu = max(1, int(timeout))
    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(DIFF_WORKER), str(DIFF_WORKER_MEMORY_MIB), str(cpu)],
            input=json.dumps({"old": old, "new": new}).encode(), capture_output=True, timeout=timeout,
            env={"PATH": "/usr/bin:/bin"}, check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        return None
    try:
        raw = json.loads(proc.stdout[: 16 * 1024 * 1024] or b"{}")["groups"]
        return [[(str(t), int(a1), int(a2), int(b1), int(b2)) for t, a1, a2, b1, b2 in group] for group in raw]
    except (ValueError, KeyError, TypeError):
        return None


def _hunks(old: list[str], new: list[str]) -> tuple[tuple[DiffHunk, ...], bool]:
    truncated = False
    total = 0
    hunks: list[DiffHunk] = []
    groups = _grouped_opcodes(old, new)
    if groups is None:
        return (), True
    for group in groups:
        lines: list[DiffLine] = []
        for tag, a1, a2, b1, b2 in group:
            if tag == "equal":
                lines.extend(_line(DiffLineOp.CONTEXT, text) for text in old[a1:a2])
            if tag in ("replace", "delete"):
                lines.extend(_line(DiffLineOp.REMOVE, text) for text in old[a1:a2])
            if tag in ("replace", "insert"):
                lines.extend(_line(DiffLineOp.ADD, text) for text in new[b1:b2])
        if len(hunks) >= DIFF_MAX_HUNKS or total + len(lines) > DIFF_MAX_LINES:
            return tuple(hunks), True
        truncated = truncated or any(len(text) > DIFF_LINE_MAX_CHARS for text in _raw(group, old, new))
        total += len(lines)
        old_lines = sum(line.op is not DiffLineOp.ADD for line in lines)
        new_lines = sum(line.op is not DiffLineOp.REMOVE for line in lines)
        a_start, b_start = group[0][1], group[0][3]
        hunks.append(
            DiffHunk(
                old_start=a_start + 1 if old_lines else a_start,
                old_lines=old_lines,
                new_start=b_start + 1 if new_lines else b_start,
                new_lines=new_lines,
                lines=tuple(lines),
            )
        )
    return tuple(hunks), truncated


def _raw(group: list[Opcode], old: list[str], new: list[str]) -> list[str]:
    texts: list[str] = []
    for _tag, a1, a2, b1, b2 in group:
        texts.extend(old[a1:a2])
        texts.extend(new[b1:b2])
    return texts


def _line(op: DiffLineOp, text: str) -> DiffLine:
    return DiffLine(op=op, text=text[:DIFF_LINE_MAX_CHARS])


def diff_contents(
    old: bytes | None, new: bytes | None, *, limits: FileSettings
) -> tuple[bool, tuple[DiffHunk, ...], bool]:
    """Diff two versions (None: that side does not exist): ``(binary, hunks, truncated)``."""
    pair = _line_pair(old, new, limits)
    if pair == "binary":
        return True, (), False
    if not isinstance(pair, tuple):
        return False, (), True
    hunks, truncated = _hunks(*pair)
    return False, hunks, truncated


def count_lines(old: bytes | None, new: bytes | None, *, limits: FileSettings) -> tuple[int, int] | None:
    """``(added, removed)`` line counts between two versions, from the same bounded code; None without a text diff."""
    pair = _line_pair(old, new, limits)
    if not isinstance(pair, tuple):
        return None
    groups = _grouped_opcodes(*pair)
    if groups is None:
        return None
    added = removed = 0
    for group in groups:
        for tag, a1, a2, b1, b2 in group:
            if tag in ("replace", "delete"):
                removed += a2 - a1
            if tag in ("replace", "insert"):
                added += b2 - b1
    return added, removed
