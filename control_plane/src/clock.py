"""One clock for the control plane: timezone-aware UTC, and the fixed text form the store uses.

Stored timestamps are ISO 8601 in UTC with microseconds (``2026-11-13T09:30:00.000000+00:00``),
always the same width, so SQLite can compare them as text.
"""

from __future__ import annotations

from datetime import datetime, timezone


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_text(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def from_text(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("stored timestamp has no timezone")
    return parsed
