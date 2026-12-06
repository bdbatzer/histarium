"""Session and hook entries in a run: Histarium's own decisions (observed) and harness hooks (reported).

A Histarium session is a top-level agent whose id is the session id. Opening it
writes ``session_opened`` and ``agent_started`` (link ``observed``: Histarium made
it); ending it, however that happens (Close, the harness exiting, a stop),
writes ``agent_ended`` and ``session_closed`` once. Claude Code's
SubagentStart/SubagentStop hooks become ``reported`` ``agent_started`` /
``agent_ended`` entries on the session's agent; ``manager.agents`` matches them to
the subagents inferred from traffic. Antigravity CLI's subagent hooks name the
subagent's cascade and go to the agent its traffic is recorded under
(``traffic.report_cascade_agent``).
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable
from datetime import datetime

from shared_data.common import Harness
from shared_data.runs import (
    AgentEndedPayload,
    AgentRole,
    AgentStartedPayload,
    HookEventPayload,
    LinkProvenance,
    Provenance,
    SessionClosedPayload,
    SessionOpenedPayload,
)
from shared_data.sessions import HookEventKind, RecordedHookEvent

from ..clock import to_text, utc_now
from ..store import AsyncStore
from .recorder import Job, RunRecorder
from .rundb import RunDb
from .traffic import derived_agent_id, report_cascade_agent

logger = logging.getLogger(__name__)


async def session_opened(recorder: RunRecorder, sandbox: str, session_id: str, harness: Harness, *,
                         resume: bool) -> None:  # fmt: skip
    run_id = await recorder.live_run(sandbox)
    if run_id is None:
        return
    at = utc_now()
    stamp = to_text(at)

    def job(db: RunDb) -> None:
        with db.write() as cur:
            cur.execute(
                "INSERT OR IGNORE INTO agents (agent_id, session_id, role, link, label, harness, started_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (session_id, session_id, AgentRole.SESSION.value, LinkProvenance.OBSERVED.value, harness.value,
                 harness.value, stamp),
            )  # fmt: skip
            cur.execute("UPDATE agents SET label = ? WHERE agent_id = ?", (harness.value, session_id))
            observed = Provenance.OBSERVED.value
            RunDb.append(cur, at=stamp, agent_id=session_id, provenance=observed,
                         payload=SessionOpenedPayload(session_id=session_id, harness=harness, resume=resume))
            RunDb.append(cur, at=stamp, agent_id=session_id, provenance=observed, payload=AgentStartedPayload(
                agent_id=session_id, session_id=session_id, role=AgentRole.SESSION, link=LinkProvenance.OBSERVED,
                label=harness.value, harness=harness,
            ))  # fmt: skip

    recorder.submit(sandbox, run_id, job)


def _close_job(session_id: str, reason: str, exit_code: int | None, stamp: str) -> Job:
    def job(db: RunDb) -> None:
        with db.write() as cur:
            close_session(cur, session_id, reason=reason, exit_code=exit_code, stamp=stamp)

    return job


def close_session(cur: sqlite3.Cursor, session_id: str, *, reason: str, exit_code: int | None, stamp: str) -> bool:
    """Write the session's ``agent_ended`` and ``session_closed`` once; False if it was already closed."""
    cur.execute("UPDATE agents SET ended_at = ? WHERE agent_id = ? AND ended_at IS NULL", (stamp, session_id))
    if cur.rowcount != 1:
        return False
    observed = Provenance.OBSERVED.value
    RunDb.append(cur, at=stamp, agent_id=session_id, provenance=observed, payload=AgentEndedPayload(
        agent_id=session_id, session_id=session_id, link=LinkProvenance.OBSERVED, reason=reason,
    ))  # fmt: skip
    RunDb.append(cur, at=stamp, agent_id=session_id, provenance=observed,
                 payload=SessionClosedPayload(session_id=session_id, reason=reason, exit_code=exit_code))
    return True


async def end_session_recorded(
    store: AsyncStore,
    recorder: RunRecorder | None,
    session_id: str,
    *,
    reason: str,
    at: datetime | None = None,
    exit_code: int | None = None,
) -> None:
    """End the session in the store and, if this call ended it, record that in the sandbox's live run."""
    when = at or utc_now()
    before, _revoked = await store.run(
        lambda s: (s.get_session(session_id), s.end_session(session_id, at=when, reason=reason, exit_code=exit_code))
    )
    if recorder is None or before is None or not before.live:
        return
    run_id = await recorder.live_run(before.sandbox)
    if run_id is not None:
        recorder.submit(before.sandbox, run_id, _close_job(session_id, reason, exit_code, to_text(when)))


async def hook_event(recorder: RunRecorder, recorded: RecordedHookEvent, redact: Callable[[str], str], *,
                     harness: Harness) -> None:  # fmt: skip
    """Every hook event as a ``reported`` ``hook_event`` entry (nothing is dropped; its values redacted), and a
    subagent's start or finish also as a ``reported`` entry for the subagent the harness named.

    Antigravity CLI names the subagent's cascade, which its traffic is recorded under too: the hook goes to that
    same agent (``traffic.report_cascade_agent``). For Claude Code the agent id is derived from the session and the
    harness's own agent id, the entry's parent is the session, and ``manager.agents`` folds it into the matching
    inferred subagent when there is one.
    """
    report = recorded.report
    values = {key: redact(value) if isinstance(value, str) else value for key, value in report.payload.items()}
    redacted = report.model_copy(update={"payload": values})
    await recorder.note(recorded.sandbox, HookEventPayload(report=redacted), agent_id=report.session_id,
                        provenance=Provenance.REPORTED, at=recorded.received_at)  # fmt: skip
    if report.kind not in (HookEventKind.SUBAGENT_STARTED, HookEventKind.SUBAGENT_FINISHED):
        return
    if harness is Harness.ANTIGRAVITY:
        await _cascade_hook(recorder, recorded, redact)
        return
    agent_type = report.payload.get("agent_type")
    label = redact(agent_type) if isinstance(agent_type, str) and agent_type else None
    session = report.session_id
    agent = derived_agent_id(session, f"reported:{report.harness_agent_id or label or report.seq}")
    payload: AgentStartedPayload | AgentEndedPayload
    if report.kind is HookEventKind.SUBAGENT_STARTED:
        payload = AgentStartedPayload(agent_id=agent, session_id=session, role=AgentRole.SUBAGENT,
                                      parent_agent_id=session, link=LinkProvenance.REPORTED, label=label,
                                      reported_agent_id=report.harness_agent_id)  # fmt: skip
    else:
        payload = AgentEndedPayload(agent_id=agent, session_id=session, link=LinkProvenance.REPORTED,
                                    reason=label, reported_agent_id=report.harness_agent_id)  # fmt: skip
    await recorder.note(recorded.sandbox, payload, agent_id=agent, provenance=Provenance.REPORTED,
                        at=recorded.received_at)  # fmt: skip


async def _cascade_hook(recorder: RunRecorder, recorded: RecordedHookEvent, redact: Callable[[str], str]) -> None:
    """An Antigravity subagent's SessionStart or Stop, on the agent of its cascade (``traffic.report_cascade_agent``).
    agy's subagent hooks always name the cascade (``sandbox/src/runner/hook_helper.py``); one that does not is logged
    and kept only as its ``hook_event`` entry."""
    report = recorded.report
    if report.harness_agent_id is None:
        logger.warning("an Antigravity %s hook of session %s names no cascade", report.kind.value, report.session_id)
        return
    run_id = await recorder.live_run(recorded.sandbox)
    if run_id is None:
        return
    cascade_id = redact(report.harness_agent_id)
    started = report.kind is HookEventKind.SUBAGENT_STARTED

    def job(db: RunDb) -> None:
        with db.write() as cur:
            report_cascade_agent(cur, session_id=report.session_id, cascade_id=cascade_id, started=started,
                                 at=recorded.received_at)  # fmt: skip

    recorder.submit(recorded.sandbox, run_id, job)
