"""Operator audit log: ``<state_dir>/activity/operator-audit.jsonl``, one JSON object per line.

Records authentication (enrollment, login, step-up, failures, devices) and every
state-changing operator action (start, stop, security stop, resume, session
open/stop, approval decisions, hold toggles, uploads). Values are short
identifiers and outcomes, never secrets, cookie values or file contents.
Written through a ``BoundedLog`` (rotated; nothing is written when the disk is
nearly full, so the state store keeps its headroom).
"""

from __future__ import annotations

import json
from pathlib import Path

from ..clock import to_text, utc_now
from ..observability.logfile import BoundedLog, LogLimits

# The operator's own actions are not sandbox-driven: no practical quota, more history kept.
AUDIT_LIMITS = LogLimits(max_file_bytes=16 * 1024 * 1024, keep=8, quota_bytes=1024 * 1024 * 1024)


class OperatorAudit:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._log = BoundedLog(path, AUDIT_LIMITS)

    def record(self, action: str, **fields: object) -> None:
        entry = {"at": to_text(utc_now()), "action": action, **{k: v for k, v in fields.items() if v is not None}}
        self._log.append([json.dumps(entry, default=str, separators=(",", ":"))])
