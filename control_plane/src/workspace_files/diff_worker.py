"""Diff worker: ``python -I diff_worker.py <memory MiB> <cpu seconds>``, JSON ``{"old": [...], "new": [...]}`` on stdin.

``difflib.SequenceMatcher`` can take cubic time on adversarial input (lines a
sandbox chose), so diffs too large for the in-process budget run here, in a
process with address-space and CPU limits that the parent also kills after a
wall-clock timeout (``changes.py``). Prints ``{"groups": [...]}``: the grouped
opcodes, each ``[tag, a1, a2, b1, b2]``. Imports only the standard library.
"""

from __future__ import annotations

import difflib
import json
import sys

CONTEXT = 3


def _limit(memory_mib: int, cpu_seconds: int) -> None:
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (memory_mib * 1024 * 1024, memory_mib * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    except (ImportError, ValueError, OSError):  # RLIMIT_AS is not enforceable everywhere (macOS)
        pass


def main(argv: list[str]) -> int:
    _limit(int(argv[1]), int(argv[2]))
    data = json.loads(sys.stdin.buffer.read())
    old, new = data["old"], data["new"]
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
    groups = [[list(op) for op in group] for group in matcher.get_grouped_opcodes(CONTEXT)]
    sys.stdout.write(json.dumps({"groups": groups}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
