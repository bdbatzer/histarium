"""The sandbox seccomp profile (shared with the launcher, which pins its sha256)."""

from __future__ import annotations

import json
from pathlib import Path

PROFILE = Path(__file__).resolve().parents[1] / "seccomp.json"


def _allowed() -> set[str]:
    profile = json.loads(PROFILE.read_text())
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    return {name for rule in profile["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW" for name in rule["names"]}


def test_go_programs_can_wait_for_and_signal_their_children() -> None:
    # Go (agy) waits for a child with pidfd_open then waitid(P_PIDFD) and signals it with pidfd_send_signal: without
    # them agy's hook commands fail with EPERM and its PreToolUse hook denies every tool call.
    assert {"pidfd_open", "waitid", "pidfd_send_signal", "wait4", "kill"} <= _allowed()


def test_agy_can_sync_its_sqlite_stores() -> None:
    assert "fdatasync" in _allowed()


def test_no_namespace_or_io_uring_escape_hatches() -> None:
    allowed = _allowed()
    for name in ("unshare", "setns", "mount", "pivot_root", "io_uring_setup", "ptrace", "bpf", "pidfd_getfd"):
        assert name not in allowed, name
