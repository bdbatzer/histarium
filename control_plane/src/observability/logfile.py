"""``BoundedLog``: an append-only JSONL file that a sandbox cannot use to fill the state disk.

Every JSONL log under ``<state_dir>/activity/`` is written through one of
these. Three bounds apply to each append:

- **Rotation.** When the file would grow past ``max_file_bytes`` it is renamed
  to ``<name>.1`` (older copies shift to ``.2`` ... ``.<keep>``; the oldest is
  deleted), so one log never holds more than ``max_file_bytes * (keep + 1)``.
- **Per-key quota.** Callers pass the sandbox as ``key``; each key may write at
  most ``quota_bytes`` per ``quota_window_seconds``. Lines over the quota are
  dropped and counted; one ``log_quota_exceeded`` line per key and window
  says how many were dropped.
- **Disk headroom.** Nothing is written while the file system has less than
  ``reserve_free_bytes`` free, which keeps room for the state store (and the
  security stop that must write to it).

Dropped lines are counted (``dropped``) and reported once per window in the
service log, never raised: losing an activity line must not fail a request.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..clock import to_text, utc_now

logger = logging.getLogger(__name__)

NO_KEY = "-"


@dataclass(frozen=True)
class LogLimits:
    max_file_bytes: int = 32 * 1024 * 1024
    keep: int = 4  # rotated copies kept
    quota_bytes: int = 16 * 1024 * 1024  # per key (sandbox) per window
    quota_window_seconds: float = 3600.0
    reserve_free_bytes: int = 256 * 1024 * 1024
    free_check_interval_seconds: float = 2.0


def free_bytes(path: Path) -> int:
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


class BoundedLog:
    def __init__(
        self,
        path: Path,
        limits: LogLimits | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        free: Callable[[Path], int] = free_bytes,
    ) -> None:
        self.path = path
        self.limits = limits or LogLimits()
        self._clock = clock
        self._free = free
        self._lock = threading.Lock()
        self._used: dict[str, tuple[float, int, int]] = {}  # key -> (window start, bytes, dropped)
        self._free_checked_at: float | None = None
        self._free_ok = True
        self._size: int | None = None
        self.dropped = 0
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    def append(self, lines: Sequence[str], *, key: str | None = None) -> int:
        """Append *lines* (without newlines); returns how many were written. Never raises ``OSError``."""
        if not lines:
            return 0
        payload = [line.replace("\n", " ") + "\n" for line in lines]
        with self._lock:
            try:
                return self._append(payload, key or NO_KEY)
            except OSError as exc:
                self.dropped += len(payload)
                logger.error("cannot append to %s: %s", self.path.name, exc.strerror)
                return 0

    def _append(self, payload: list[str], key: str) -> int:
        now = self._clock()
        if not self._has_headroom(now):
            self.dropped += len(payload)
            return 0
        start, used, dropped = self._used.get(key, (now, 0, 0))
        if now - start >= self.limits.quota_window_seconds:
            if dropped:
                logger.warning("%s: dropped %d line(s) for %s over its quota", self.path.name, dropped, key)
            start, used, dropped = now, 0, 0
        accepted: list[str] = []
        newly_dropped = 0
        for line in payload:
            size = len(line.encode("utf-8"))
            if used + size > self.limits.quota_bytes:
                newly_dropped += 1
                continue
            used += size
            accepted.append(line)
        if newly_dropped and not dropped:
            # The first drop for this key in this window leaves one marker line (outside the quota).
            marker = {"timestamp": to_text(utc_now()), "type": "log_quota_exceeded", "sandbox": key}
            accepted.append(json.dumps(marker) + "\n")
        dropped += newly_dropped
        self.dropped += newly_dropped
        self._used = self._trimmed(now)
        self._used[key] = (start, used, dropped)
        if not accepted:
            return 0
        data = "".join(accepted).encode("utf-8")
        self._rotate_if_needed(len(data))
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
        self._size = (self._size or 0) + len(data)
        return len(accepted)

    def _trimmed(self, now: float) -> dict[str, tuple[float, int, int]]:
        if len(self._used) < 4096:
            return self._used
        window = self.limits.quota_window_seconds
        return {k: v for k, v in self._used.items() if now - v[0] < window}

    def _has_headroom(self, now: float) -> bool:
        checked = self._free_checked_at
        if checked is None or now - checked >= self.limits.free_check_interval_seconds:
            self._free_checked_at = now
            try:
                ok = self._free(self.path.parent) >= self.limits.reserve_free_bytes
            except OSError:
                ok = True
            if not ok and self._free_ok:
                logger.error("%s: free disk space below the reserve; not writing logs", self.path.name)
            self._free_ok = ok
        return self._free_ok

    def _rotate_if_needed(self, incoming: int) -> None:
        if self._size is None:
            try:
                self._size = self.path.stat().st_size
            except FileNotFoundError:
                self._size = 0
        if self._size + incoming <= self.limits.max_file_bytes or self._size == 0:
            return
        keep = self.limits.keep
        for index in range(keep, 0, -1):
            older = self.path.with_name(f"{self.path.name}.{index}")
            if index == keep:
                older.unlink(missing_ok=True)
                continue
            if older.exists():
                older.rename(self.path.with_name(f"{self.path.name}.{index + 1}"))
        if keep > 0:
            self.path.rename(self.path.with_name(f"{self.path.name}.1"))
        else:
            self.path.unlink(missing_ok=True)
        self._size = 0

    def rotated_paths(self) -> list[Path]:
        return [self.path.with_name(f"{self.path.name}.{i}") for i in range(1, self.limits.keep + 1)]
