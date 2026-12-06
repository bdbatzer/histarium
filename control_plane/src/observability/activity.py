"""Append-only activity log for observed model traffic, plus a credential-free security audit log.

Files under ``<state_dir>/activity/``:

``activity.jsonl``        message and tool previews parsed from proxied requests and responses,
                          scoped to (sandbox, session). Previews are truncated (500 chars) and
                          every text field is passed through the caller's redactor first, so a
                          secret that matched a ``warn`` rule (and was forwarded) is not logged.
``security-audit.jsonl``  one line per proxy decision (accepted, rejected and why); never
                          credentials, bodies or tokens.

Security events (the operator feed) live in the store and ``security-events.jsonl``
(``src/events.py``), not here.

Bounds (the traffic is steered by the sandbox):

- Parsing and writing never run on the event loop: they run on one dedicated
  worker thread, with at most ``MAX_QUEUED_JOBS`` waiting (more are dropped and
  counted in ``skipped``) and a ``PARSE_TIMEOUT`` after which the caller stops
  waiting. The parsers never open a file (``tool_preview.py``).
- At most ``MAX_ENTRIES_PER_RECORD`` entries per request or response; one
  ``truncated`` entry says how many more there were.
- Both files are ``BoundedLog``s: rotated, a byte quota per sandbox, and no
  writes when the disk is nearly full (``logfile.py``).
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypeVar

from .logfile import BoundedLog, LogLimits
from .proxy_activity import TEXT, TOOL_CALL, TOOL_RESULT, Item, parse_request, parse_response, tool_result_text
from .tool_preview import format_tool_preview_value, truncate_preview

logger = logging.getLogger(__name__)

Redact = Callable[[str], str]
T = TypeVar("T")
MAX_PENDING_TOOLS = 4096
MAX_COMPLETED_TOOLS = 16384
MAX_ENTRIES_PER_RECORD = 32
MAX_QUEUED_JOBS = 8  # parse jobs waiting for the parser thread
MAX_QUEUED_WRITES = 512  # append jobs waiting for the writer thread
PARSE_TIMEOUT = 5.0


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def _identity(text: str) -> str:
    return text


@dataclass
class ActivityEntry:
    timestamp: str
    type: str
    details: str
    sandbox: str | None = None
    session_id: str | None = None
    provider: str = ""
    model: str = ""
    tool_name: str | None = None
    tool_use_id: str | None = None
    tool_input: str | None = None
    # This is a preview of the tool output; tool_success records whether it achieved its goal.
    tool_result: str | None = None
    tool_success: bool | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def redacted(self, redact: Redact) -> ActivityEntry:
        changes = {
            f.name: redact(value)
            for f in fields(self)
            if isinstance(value := getattr(self, f.name), str) and f.name not in ("timestamp", "type")
        }
        return replace(self, **changes)  # type: ignore[arg-type]

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=str)


class _Worker:
    """One thread; at most *max_queued* jobs waiting; callers wait at most ``PARSE_TIMEOUT``."""

    def __init__(self, name: str, max_queued: int) -> None:
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix=name)
        self._max = max_queued
        self._queued = 0
        self.skipped = 0

    async def run(self, fn: Callable[[], T]) -> T | None:
        if self._queued >= self._max:
            self.skipped += 1
            return None
        self._queued += 1
        future = asyncio.get_running_loop().run_in_executor(self._executor, fn)

        def done(_future: asyncio.Future[T]) -> None:
            self._queued -= 1

        future.add_done_callback(done)
        try:
            return await asyncio.wait_for(asyncio.shield(future), PARSE_TIMEOUT)
        except TimeoutError:
            self.skipped += 1
            logger.warning("activity work took longer than %.0f s; entry skipped", PARSE_TIMEOUT)
        except Exception:
            self.skipped += 1
            logger.exception("activity work failed; entry skipped")
        return None

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)


class ActivityLogger:
    def __init__(self, log_dir: Path, *, limits: LogLimits | None = None) -> None:
        self.log_dir = log_dir
        self.log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._activity = BoundedLog(log_dir / "activity.jsonl", limits)
        self._audit = BoundedLog(log_dir / "security-audit.jsonl", limits)
        self._pending_tools: OrderedDict[tuple[str | None, str], Item] = OrderedDict()
        self._models: dict[tuple[str | None, str], str] = {}
        self._completed_tools: OrderedDict[tuple[str | None, str], None] = OrderedDict()
        self._parser = _Worker("histarium-activity-parse", MAX_QUEUED_JOBS)
        self._writer = _Worker("histarium-activity-write", MAX_QUEUED_WRITES)

    @property
    def log_path(self) -> Path:
        return self._activity.path

    @property
    def security_audit_path(self) -> Path:
        return self._audit.path

    @property
    def skipped(self) -> int:
        """Jobs dropped: queue full, timed out or failed."""
        return self._parser.skipped + self._writer.skipped

    def close(self) -> None:
        self._parser.close()
        self._writer.close()

    async def write_many(
        self, entries: list[ActivityEntry], *, redact: Redact = _identity, sandbox: str | None = None
    ) -> None:
        if not entries:
            return
        first = entries[0]
        if len(entries) > MAX_ENTRIES_PER_RECORD:
            extra = len(entries) - MAX_ENTRIES_PER_RECORD
            entries = entries[:MAX_ENTRIES_PER_RECORD] + [
                ActivityEntry(timestamp=utc_timestamp(), type="truncated", details=f"{extra} more entries not logged",
                              sandbox=first.sandbox, session_id=first.session_id, provider=first.provider)
            ]  # fmt: skip
        key = sandbox or first.sandbox

        def write() -> int:
            return self._activity.append([entry.redacted(redact).to_json() for entry in entries], key=key)

        await self._writer.run(write)

    async def read_recent(self, *, limit: int = 50, session_id: str | None = None) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        entries: list[dict[str, Any]] = []
        try:
            with self.log_path.open(encoding="utf-8") as handle:
                for raw_line in handle:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if session_id is not None and entry.get("session_id") != session_id:
                        continue
                    entries.append(entry)
        except OSError as exc:
            logger.error("Failed to read activity entries: %s", exc.strerror)
            return []
        return entries[-limit:]

    async def record_security_audit(
        self,
        *,
        event: str,
        outcome: str,
        client: str,
        sandbox: str | None = None,
        session_id: str | None = None,
        provider: str = "",
        metadata: dict[str, Any] | None = None,
        redact: Redact = _identity,
    ) -> None:
        """Write a credential-free audit line. String metadata values are redacted."""
        entry = {
            "timestamp": utc_timestamp(),
            "event": event,
            "outcome": outcome,
            "client": client,
            "sandbox": sandbox,
            "session_id": session_id,
            "provider": provider,
            "metadata": {k: redact(v[:1024]) if isinstance(v, str) else v for k, v in (metadata or {}).items()},
        }
        line = json.dumps(entry, default=str)
        await self._writer.run(lambda: self._audit.append([line], key=sandbox))

    def _remember_completed(self, key: tuple[str | None, str]) -> None:
        self._completed_tools[key] = None
        while len(self._completed_tools) > MAX_COMPLETED_TOOLS:
            self._completed_tools.popitem(last=False)

    async def record_proxy_request(
        self,
        *,
        sandbox: str | None,
        session_id: str | None,
        provider: str,
        body: bytes,
        redact: Redact = _identity,
    ) -> None:
        def results() -> list[Item]:
            parsed = parse_request(provider, body)
            return [i for i in parsed.items if i.kind == TOOL_RESULT] if parsed is not None else []

        entries: list[ActivityEntry] = []
        for result in await self._parser.run(results) or []:
            tool_key = (session_id, result.tool_use_id[:256])
            if tool_key in self._completed_tools:
                continue
            pending = self._pending_tools.pop(tool_key, None)
            preview = truncate_preview(tool_result_text(result.content))
            outcome = "error" if result.is_error else "ok"
            entries.append(
                ActivityEntry(
                    timestamp=utc_timestamp(),
                    type="tool",
                    details=f"{pending.name}: {outcome}" if pending else f"tool result: {outcome}",
                    sandbox=sandbox,
                    session_id=session_id,
                    provider=provider,
                    model=self._models.get(tool_key, ""),
                    tool_name=pending.name if pending else None,
                    tool_use_id=result.tool_use_id,
                    tool_input=_tool_preview(pending) if pending else None,
                    tool_result=preview,
                    tool_success=not result.is_error,
                )
            )
            self._remember_completed(tool_key)
        await self.write_many(entries, redact=redact, sandbox=sandbox)

    async def record_proxy_response(
        self,
        *,
        sandbox: str | None,
        session_id: str | None,
        provider: str,
        content_type: str | None,
        body: bytes,
        redact: Redact = _identity,
    ) -> None:
        parsed = await self._parser.run(lambda: parse_response(provider, content_type, body))
        if parsed is None:
            return
        text = "".join(i.text for i in parsed.items if i.kind == TEXT)
        entries = []
        if text.strip():
            entries.append(
                ActivityEntry(timestamp=utc_timestamp(), type="message", details=truncate_preview(text),
                              sandbox=sandbox, session_id=session_id, provider=provider, model=parsed.model)
            )  # fmt: skip
        for tool in (i for i in parsed.items if i.kind == TOOL_CALL):
            if tool.tool_use_id:
                key = (session_id, tool.tool_use_id[:256])
                self._pending_tools[key] = tool
                self._models[key] = parsed.model
                while len(self._pending_tools) > MAX_PENDING_TOOLS:
                    old, _ = self._pending_tools.popitem(last=False)
                    self._models.pop(old, None)
            else:
                entries.append(
                    ActivityEntry(timestamp=utc_timestamp(), type="tool", details=tool.name, sandbox=sandbox,
                                  session_id=session_id, provider=provider, model=parsed.model, tool_name=tool.name,
                                  tool_input=_tool_preview(tool))
                )  # fmt: skip
        await self.write_many(entries, redact=redact, sandbox=sandbox)


def _tool_preview(tool: Item) -> str:
    return truncate_preview(format_tool_preview_value(tool.name, tool.input))
