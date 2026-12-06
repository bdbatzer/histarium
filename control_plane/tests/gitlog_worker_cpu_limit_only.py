"""Test only: the commit-log worker where the kernel cannot limit an address space (macOS ``RLIMIT_AS``).

The real worker refuses to read anything without both limits; production code has no switch for it, so the tests
on such a host run the worker through this wrapper (``conftest.gitlog_worker``), which keeps the CPU limit.
"""

from __future__ import annotations

import resource
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "workspace_files"))
import gitlog_worker  # noqa: E402


def _cpu_only(memory_mib: int, cpu_seconds: int) -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))


gitlog_worker._limit = _cpu_only
sys.exit(gitlog_worker.main(sys.argv))
