"""Runs end to end through the operator API: lifecycle, sealing, delete with step-up, the read routes, live SSE."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import datetime, timedelta

import aiohttp
import pytest
from conftest import OPERATOR_ORIGIN, PROJECT_YAML, OperatorEnv, serve, write_project
from shared_data.common import EventSource
from shared_data.operator_api import EgressOperation, FileChange, SecurityEvent, SecurityEventKind, Severity
from shared_data.runs import (
    AgentEndedPayload,
    AgentList,
    AgentRole,
    AgentStartedPayload,
    CommitPayload,
    EntryKind,
    FileVersionPayload,
    LinkProvenance,
    MessagePayload,
    MessageRole,
    RunBlob,
    RunCommitList,
    RunFileHistory,
    RunFileList,
    RunGraph,
    RunList,
    RunStatus,
    SecurityEventPayload,
    TimelinePage,
    VersionDiff,
)
from shared_data.sessions import HookEventKind, HookEventReport

from src import approvals
from src.clock import to_text, utc_now
from src.operator_app.auth import SESSION_COOKIE
from src.runs.rundb import RunDb, run_dir
from src.runs.traffic import cascade_agent_id


@pytest.fixture
async def env(operator_env: OperatorEnv) -> OperatorEnv:
    await operator_env.enroll()
    return operator_env


async def _runs(env: OperatorEnv) -> RunList:
    response = await env.client.get("/api/sandboxes/alpha/runs")
    assert response.status_code == 200, response.text
    return RunList.model_validate_json(response.text)


async def _page(env: OperatorEnv, run_id: str, query: str = "") -> TimelinePage:
    response = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/entries{query}")
    assert response.status_code == 200, response.text
    return TimelinePage.model_validate_json(response.text)


async def _settle(env: OperatorEnv) -> None:
    for watcher in list(env.supervisor.runs.watchers.values()):
        before = watcher.scans
        while watcher.scans < before + 2:
            await asyncio.sleep(0.02)
    await env.supervisor.recorder.flush()


async def test_run_lifecycle_and_sealing(env: OperatorEnv) -> None:
    (env.workspace / "notes.txt").write_text("v1\n")
    assert (await _runs(env)).runs == ()
    await env.start_alpha()
    live = (await _runs(env)).runs
    assert len(live) == 1 and live[0].status is RunStatus.LIVE and live[0].seal_digest is None
    run_id = live[0].run_id
    opened = await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})
    session_id = opened.json()["session_id"]
    await _settle(env)
    (env.workspace / "notes.txt").write_text("v2\n")
    await _settle(env)
    stopped = await env.client.post("/api/sandboxes/alpha/stop")
    assert stopped.status_code == 200

    ended = (await _runs(env)).runs[0]
    assert ended.status is RunStatus.ENDED and ended.end_reason.value == "shut_down"  # type: ignore[union-attr]
    db = RunDb.open(run_dir(env.config.runs_dir, "alpha", run_id))
    try:
        assert ended.seal_digest == db.digest() and db.sealed
    finally:
        db.close()
    kinds = [e.kind for e in (await _page(env, run_id)).entries]
    assert kinds[:2] == [EntryKind.SESSION_OPENED, EntryKind.AGENT_STARTED]
    assert EntryKind.FILE_VERSION in kinds and EntryKind.SECURITY_EVENT in kinds  # the launcher state changes
    assert kinds.count(EntryKind.SESSION_CLOSED) == 1 and kinds.count(EntryKind.AGENT_ENDED) == 1
    assert ended.entry_counts[EntryKind.FILE_VERSION] == 1 and ended.agent_count == 1
    agents = AgentList.model_validate_json((await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/agents")).text)
    assert [(a.agent_id, a.role.value, a.link.value) for a in agents.agents] == [(session_id, "session", "observed")]
    assert agents.agents[0].ended_at is not None


async def test_freeze_then_shut_down_ends_the_run_and_runs_are_listed_newest_first(env: OperatorEnv) -> None:
    await env.start_alpha()
    await env.client.post("/api/sandboxes/alpha/stop")
    await env.start_alpha()
    await env.client.post("/api/sandboxes/alpha/security-stop", json={"detail": "looks wrong"})
    assert (await _runs(env)).runs[0].status is RunStatus.LIVE  # a freeze alone does not end the run
    stopped = await env.confirmed("POST", "/api/sandboxes/alpha/stop")
    assert stopped.status_code == 200
    runs = (await _runs(env)).runs
    assert [r.end_reason.value for r in runs] == ["frozen_then_shut_down", "shut_down"]  # type: ignore[union-attr]
    assert runs[0].started_at > runs[1].started_at
    cut = [e for e in (await _page(env, runs[0].run_id, "?kind=security_event")).entries]
    assert any(e.payload.event.kind.value == "access_cut_off" for e in cut)  # type: ignore[union-attr]


async def test_delete_needs_a_step_up_and_never_takes_the_live_run(env: OperatorEnv) -> None:
    await env.start_alpha()
    live_id = (await _runs(env)).runs[0].run_id
    refused = await env.confirmed("DELETE", f"/api/sandboxes/alpha/runs/{live_id}")
    assert refused.status_code == 409 and refused.json()["error"] == "run_live"
    await env.client.post("/api/sandboxes/alpha/stop")
    first = await env.client.delete(f"/api/sandboxes/alpha/runs/{live_id}")
    assert first.status_code == 403 and first.json()["error"] == "step_up_required"
    assert live_id in first.json()["step_up"]["action"] or "alpha" in first.json()["step_up"]["action"]
    deleted = await env.confirmed("DELETE", f"/api/sandboxes/alpha/runs/{live_id}")
    assert deleted.status_code == 200 and deleted.json() == {"sandbox": "alpha", "run_id": live_id}
    assert (await _runs(env)).runs == ()
    assert not run_dir(env.config.runs_dir, "alpha", live_id).exists()
    gone = await env.client.get(f"/api/sandboxes/alpha/runs/{live_id}")
    assert gone.status_code == 404 and gone.json()["error"] == "unknown_run"


async def test_read_routes_paging_filters_blobs_and_diff(env: OperatorEnv) -> None:
    (env.workspace / "a.txt").write_text("one\n")
    await env.start_alpha()
    run_id = (await _runs(env)).runs[0].run_id
    await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})
    await _settle(env)
    (env.workspace / "a.txt").write_text("one\ntwo\n")
    await _settle(env)
    page = await _page(env, run_id, "?kind=file_version")
    version = page.entries[0].payload
    assert version.kind is EntryKind.FILE_VERSION
    blob = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/blobs/{version.content_hash}")
    assert RunBlob.model_validate_json(blob.text).text == "one\ntwo\n"
    diff = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/diff",
                                params={"old": version.previous_hash, "new": version.content_hash})  # fmt: skip
    hunks = VersionDiff.model_validate_json(diff.text).hunks
    assert [(line.op.value, line.text) for line in hunks[0].lines] == [("context", "one"), ("add", "two")]
    # A content larger than a view holds is refused by the view (it stays stored whole), never loaded.
    from src.runs import manager as manager_module

    env.supervisor.runs.config = replace(env.config, files=replace(env.config.files, diff_input_max_bytes=4))
    big = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/diff",
                               params={"old": version.previous_hash, "new": version.content_hash})  # fmt: skip
    assert VersionDiff.model_validate_json(big.text).truncated and not VersionDiff.model_validate_json(big.text).hunks
    env.supervisor.runs.config = env.config
    manager_module.BLOB_VIEW_MAX_BYTES, saved = 4, manager_module.BLOB_VIEW_MAX_BYTES
    try:
        refused = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/blobs/{version.content_hash}")
    finally:
        manager_module.BLOB_VIEW_MAX_BYTES = saved
    assert refused.status_code == 413 and refused.json()["error"] == "blob_too_large"
    added = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/diff", params={"new": version.content_hash})
    assert len(VersionDiff.model_validate_json(added.text).hunks[0].lines) == 2

    everything = await _page(env, run_id)
    first = await _page(env, run_id, "?limit=1")
    assert first.has_more and first.entries[0].seq == everything.entries[0].seq
    rest = await _page(env, run_id, f"?after={first.entries[0].seq}&limit=1000")
    assert [e.seq for e in rest.entries] == [e.seq for e in everything.entries[1:]]
    back = await _page(env, run_id, f"?before={everything.entries[-1].seq}&limit=1")
    assert [e.seq for e in back.entries] == [everything.entries[-2].seq]
    future = await _page(env, run_id, f"?since={to_text(utc_now())}".replace("+", "%2B"))
    assert future.entries == ()
    nobody = await _page(env, run_id, f"?agent={'b' * 32}")
    assert nobody.entries == ()

    for url, status in [
        (f"/api/sandboxes/alpha/runs/{'0' * 32}", 404), ("/api/sandboxes/alpha/runs/BAD", 404),
        (f"/api/sandboxes/alpha/runs/{run_id}/blobs/xyz", 422),
        (f"/api/sandboxes/alpha/runs/{run_id}/blobs/{'0' * 64}", 404),
        (f"/api/sandboxes/alpha/runs/{run_id}/entries?kind=nope", 422), ("/api/sandboxes/nope/runs", 404),
        (f"/api/sandboxes/alpha/runs/{run_id}/entries?since=yesterday", 422),
    ]:  # fmt: skip
        assert (await env.client.get(url)).status_code == status, url
    env.sign_out()
    assert (await env.client.get("/api/sandboxes/alpha/runs")).status_code == 401


async def test_live_stream_replays_then_ends_when_sealed(env: OperatorEnv) -> None:
    await env.start_alpha()
    run_id = (await _runs(env)).runs[0].run_id
    await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})
    await env.supervisor.recorder.flush()
    seqs: list[int] = []
    headers = {"Host": "localhost:8090", "Origin": OPERATOR_ORIGIN, "Cookie": f"{SESSION_COOKIE}={env.token}"}

    async def read(port: int) -> bool:
        async with aiohttp.ClientSession() as http:
            url = f"http://127.0.0.1:{port}/api/sandboxes/alpha/runs/{run_id}/live"
            async with http.get(url, headers=headers) as response:
                assert response.status == 200
                async for raw in response.content:
                    line = raw.decode().rstrip("\n")
                    if line.startswith("data: ") and '"entry"' in line:
                        seqs.append(json.loads(line[6:])["entry"]["seq"])
                    if line == "event: sealed":
                        return True
        return False

    async with serve(env.app) as port:
        reader = asyncio.create_task(read(port))
        for _ in range(100):
            if seqs:
                break
            await asyncio.sleep(0.05)
        assert seqs  # the entries so far, before the run ends
        await env.client.post("/api/sandboxes/alpha/stop")
        assert await asyncio.wait_for(reader, 10)
    assert seqs == sorted(set(seqs)) and seqs == [e.seq for e in (await _page(env, run_id)).entries]


async def test_approvals_and_reported_subagents_are_recorded(env: OperatorEnv) -> None:
    await env.start_alpha()
    run_id = (await _runs(env)).runs[0].run_id
    opened = await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})
    session_id = opened.json()["session_id"]
    outcome, _request = await approvals.hold_for_decision(
        store=env.store, events=env.supervisor.events, registry=env.supervisor.registry, sandbox="alpha",
        session_id=session_id, token_hash=None, operation=EgressOperation(kind="egress", host="example.com", port=443),
        ttl_seconds=0.2, poll_interval=0.02,
    )  # fmt: skip
    assert outcome.value == "expired"
    for seq, kind in ((0, HookEventKind.SUBAGENT_STARTED), (1, HookEventKind.SUBAGENT_FINISHED)):
        report = HookEventReport(type="hook_event", session_id=session_id, seq=seq, kind=kind, reported_at=utc_now(),
                                 harness_agent_id="agent-7", payload={"agent_type": "Explore"})  # fmt: skip
        await env.supervisor._record_hook("alpha", report)  # noqa: SLF001
    await env.supervisor.recorder.flush()
    states = [e.payload.request.state.value for e in (await _page(env, run_id, "?kind=approval")).entries]  # type: ignore[union-attr]
    assert states == ["pending", "expired"]
    reported = (await _page(env, run_id, "?kind=agent_started&kind=agent_ended")).entries
    assert [(e.kind, e.provenance.value) for e in reported][-2:] == [
        (EntryKind.AGENT_STARTED, "reported"), (EntryKind.AGENT_ENDED, "reported")]
    agents = AgentList.model_validate_json((await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/agents")).text)
    sub = [a for a in agents.agents if a.role.value == "subagent"]
    assert len(sub) == 1 and sub[0].link.value == "reported" and sub[0].reported_agent_id == "agent-7"
    assert sub[0].parent_agent_id == session_id and sub[0].ended_at is not None
    assert EventSource.SANDBOX_REPORTED  # hook entries are sandbox reports


async def test_reported_subagent_is_folded_into_the_inferred_one(env: OperatorEnv) -> None:
    await env.start_alpha()
    run_id = (await _runs(env)).runs[0].run_id
    opened = await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})
    session_id = opened.json()["session_id"]
    await env.supervisor.recorder.flush()
    db = RunDb.open(run_dir(env.config.runs_dir, "alpha", run_id))
    try:
        with db.write() as cur:  # what traffic.py writes for a Task-spawned stream
            cur.execute(
                "INSERT INTO agents (agent_id, session_id, role, parent_agent_id, parent_tool_use_id, link, label, "
                "harness, started_at) VALUES (?, ?, 'subagent', ?, 'toolu_t', 'inferred', 'Explore', 'claude-code', ?)",
                ("c" * 32, session_id, session_id, to_text(utc_now())),
            )
    finally:
        db.close()
    report = HookEventReport(
        type="hook_event", session_id=session_id, seq=0, kind=HookEventKind.SUBAGENT_STARTED, reported_at=utc_now(),
        harness_agent_id="agent-9", payload={"agent_type": "Explore"},
    )
    await env.supervisor._record_hook("alpha", report)  # noqa: SLF001
    await env.supervisor.recorder.flush()
    agents = AgentList.model_validate_json((await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/agents")).text)
    subs = [a for a in agents.agents if a.role.value == "subagent"]
    assert len(subs) == 1
    assert subs[0].agent_id == "c" * 32 and subs[0].link.value == "inferred"
    assert subs[0].reported_agent_id == "agent-9" and subs[0].reported_type == "Explore"


async def test_antigravity_subagent_hooks_go_to_the_agent_of_its_cascade(env: OperatorEnv) -> None:
    """agy's subagent hooks name the subagent's cascade: they make (or mark) the agent its traffic is recorded under
    (``traffic.cascade_agent_id``), never a second one, and its Stop ends it."""
    write_project(env.workspace.parent.parent, "alpha",
                  PROJECT_YAML.format(name="alpha").replace("[claude-code]", "[claude-code, antigravity]"))
    await env.start_alpha()
    run_id = (await _runs(env)).runs[0].run_id
    opened = await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "antigravity"})
    assert opened.status_code == 201, opened.text
    session_id = opened.json()["session_id"]
    cascade = "cefcf08b-5d33-4cd6-b95b-0195e27cbb09"
    for seq, kind, name in ((0, HookEventKind.SUBAGENT_STARTED, "SessionStart"),
                            (1, HookEventKind.SUBAGENT_FINISHED, "Stop")):  # fmt: skip
        report = HookEventReport(type="hook_event", session_id=session_id, seq=seq, kind=kind, reported_at=utc_now(),
                                 harness_agent_id=cascade, payload={"hook_event_name": name})  # fmt: skip
        await env.supervisor._record_hook("alpha", report)  # noqa: SLF001
    await env.supervisor.recorder.flush()
    agents = AgentList.model_validate_json((await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/agents")).text)
    subs = [a for a in agents.agents if a.role.value == "subagent"]
    assert len(subs) == 1
    assert subs[0].agent_id == cascade_agent_id(session_id, cascade)
    assert (subs[0].link.value, subs[0].parent_agent_id, subs[0].reported_agent_id) == ("reported", session_id,
                                                                                        cascade)
    assert subs[0].ended_at is not None
    reported = (await _page(env, run_id, "?kind=agent_started&kind=agent_ended")).entries
    assert {e.agent_id for e in reported if e.provenance.value == "reported"} == {subs[0].agent_id}


def _version(path: str, change: FileChange, content: str | None, previous: str | None,
             who: str | None = None) -> FileVersionPayload:  # fmt: skip
    return FileVersionPayload(path=path, change=change, size=None if content is None else 4, content_hash=content,
                              previous_hash=previous, binary=False, agent_id=who,
                              attribution=LinkProvenance.INFERRED if who else None)  # fmt: skip


async def test_file_changes_and_commits_at_a_time(env: OperatorEnv) -> None:
    """The player's views: state at t from the entries' `at`, counts against the run's start, history, commits."""
    await env.start_alpha()
    run_id = (await _runs(env)).runs[0].run_id
    await _settle(env)
    base = utc_now() + timedelta(hours=1)  # after anything the watcher writes
    agent = "d" * 32
    db = RunDb.open(run_dir(env.config.runs_dir, "alpha", run_id))
    try:
        start, v1, v2, new = (db.put_blob(t) for t in (b"one\n", b"one\ntwo\n", b"three\n", b"added\n"))
        rows: list[tuple[int, str | None, object]] = [  # written out of time order: the player follows `at`
            (20, None, _version("a.txt", FileChange.MODIFIED, v2, v1)),
            (10, agent, _version("a.txt", FileChange.MODIFIED, v1, start, agent)),
            (15, None, _version("new.txt", FileChange.ADDED, new, None)),
            (30, None, _version("big.bin", FileChange.MODIFIED, None, None)),
            (40, None, _version("new.txt", FileChange.DELETED, None, new)),
            (12, agent, CommitPayload(commit_id="a" * 40, claimed_at=base - timedelta(days=9), author="A",
                                      message="first", agent_id=agent, tool_use_id="t1",
                                      attribution=LinkProvenance.INFERRED)),
            (35, None, CommitPayload(commit_id="b" * 40, claimed_at=base, author="A", message="second")),
        ]  # fmt: skip
        with db.write() as cur:
            for seconds, who, payload in rows:
                RunDb.append(cur, at=to_text(base + timedelta(seconds=seconds)), agent_id=who, provenance="observed",
                             payload=payload)  # type: ignore[arg-type]  # fmt: skip
    finally:
        db.close()

    async def files(at: datetime | None) -> RunFileList:
        params = {"at": at.isoformat()} if at else {}
        response = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/files", params=params)
        assert response.status_code == 200, response.text
        return RunFileList.model_validate_json(response.text)

    early = await files(base + timedelta(seconds=12))
    assert [(f.path, f.change.value, f.added, f.removed, f.versions) for f in early.files] == [
        ("a.txt", "modified", 1, 0, 1)]
    assert early.files[0].last_agent_id == agent and early.files[0].start_hash == start
    assert early.next_change_at == base + timedelta(seconds=15)
    later = {f.path: f for f in (await files(base + timedelta(seconds=32))).files}
    assert (later["a.txt"].added, later["a.txt"].removed, later["a.txt"].versions) == (1, 1, 2)  # one -> three
    assert later["new.txt"].change.value == "added" and (later["new.txt"].added, later["new.txt"].removed) == (1, 0)
    assert later["big.bin"].added is None  # no content on either side to count
    final = {f.path: f for f in (await files(None)).files}
    assert final["new.txt"].change.value == "deleted" and not final["new.txt"].start_present  # added, then deleted
    assert (await files(None)).next_change_at is None and (await files(base)).files == ()

    history = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/files/history",
                                   params={"path": "a.txt", "at": (base + timedelta(seconds=25)).isoformat()})
    parsed = RunFileHistory.model_validate_json(history.text)
    assert parsed.start_hash == start and parsed.start_present
    assert [e.payload.content_hash for e in parsed.versions] == [v1, v2]  # type: ignore[union-attr]
    assert parsed.versions[0].agent_id == agent
    bad = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/files/history", params={"path": "../x"})
    assert bad.status_code == 422

    commits = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/commits",
                                   params={"at": (base + timedelta(seconds=20)).isoformat()})
    listed = RunCommitList.model_validate_json(commits.text)
    assert [e.payload.commit_id[0] for e in listed.commits] == ["a"]  # type: ignore[union-attr]
    assert listed.commits[0].agent_id == agent and listed.next_at == base + timedelta(seconds=35)
    summary = (await _runs(env)).runs[0]
    assert summary.last_seq == max(e.seq for e in (await _page(env, run_id, "?limit=1000")).entries)


async def test_agent_graph_at_a_time(env: OperatorEnv) -> None:
    """The agent graph at t: who had started (and ended) by then, their last prompts and credited counts."""
    await env.start_alpha()
    run_id = (await _runs(env)).runs[0].run_id
    opened = await env.client.post("/api/sandboxes/alpha/sessions", json={"harness": "claude-code"})
    session = opened.json()["session_id"]
    await _settle(env)
    base = utc_now() + timedelta(hours=1)  # after anything recorded so far
    sub, utility = "c" * 32, "e" * 32
    at = {n: to_text(base + timedelta(seconds=n)) for n in range(0, 60, 5)}
    db = RunDb.open(run_dir(env.config.runs_dir, "alpha", run_id))
    try:
        with db.write() as cur:  # what traffic.py writes for a Task-spawned stream and the side requests
            cur.execute(
                "INSERT INTO agents (agent_id, session_id, role, parent_agent_id, parent_tool_use_id, link, label, "
                "harness, started_at, ended_at) VALUES (?, ?, 'subagent', ?, 'toolu_t', 'inferred', 'Explore', "
                "'claude-code', ?, ?)", (sub, session, session, at[10], at[30]),
            )  # fmt: skip
            cur.execute(
                "INSERT INTO agents (agent_id, session_id, role, parent_agent_id, link, label, harness, started_at) "
                "VALUES (?, ?, 'utility', ?, 'inferred', 'side requests', 'claude-code', ?)",
                (utility, session, session, at[5]),
            )
            event = SecurityEvent(event_id="event-0001", sandbox="alpha", session_id=session,
                                  source=EventSource.PROXY, kind=SecurityEventKind.EGRESS_DENIED,
                                  severity=Severity.WARNING, occurred_at=base + timedelta(seconds=25),
                                  summary="refused")  # fmt: skip
            rows: list[tuple[int, str, object]] = [
                (0, session, MessagePayload(role=MessageRole.USER, text="first prompt")),
                (5, utility, MessagePayload(role=MessageRole.USER, text="write a title")),
                (10, sub, AgentStartedPayload(agent_id=sub, session_id=session, role=AgentRole.SUBAGENT,
                                              parent_agent_id=session, link=LinkProvenance.INFERRED, label="Explore")),
                (10, sub, MessagePayload(role=MessageRole.USER, text="explore the repo")),
                (15, sub, _version("a.txt", FileChange.ADDED, db.put_blob(b"a\n"), None, sub)),
                (20, session, CommitPayload(commit_id="a" * 40, claimed_at=base, author="A", message="m",
                                            agent_id=session, attribution=LinkProvenance.INFERRED)),
                (25, session, SecurityEventPayload(event=event)),
                (30, sub, AgentEndedPayload(agent_id=sub, session_id=session, link=LinkProvenance.INFERRED)),
                (35, session, MessagePayload(role=MessageRole.USER, text="report", from_agent_id=sub)),
                (40, session, MessagePayload(role=MessageRole.USER, text="second prompt")),
                (40, session, MessagePayload(role=MessageRole.USER, text='[input_image] {"image_url": "data:"}',
                                             opaque=True)),  # an opaque item is never a prompt (final review)
            ]  # fmt: skip
            for seconds, who, payload in rows:
                RunDb.append(cur, at=at[seconds], agent_id=who, provenance="observed", payload=payload)  # type: ignore[arg-type]
    finally:
        db.close()

    async def graph(seconds: int | None) -> RunGraph:
        params = {"at": (base + timedelta(seconds=seconds)).isoformat()} if seconds is not None else {}
        response = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/graph", params=params)
        assert response.status_code == 200, response.text
        return RunGraph.model_validate_json(response.text)

    early = await graph(2)
    assert [(n.agent.agent_id, n.last_prompt, n.side_agent_id) for n in early.agents] == [
        (session, "first prompt", None)]
    assert early.next_change_at == base + timedelta(seconds=5)
    during = {n.agent.agent_id: n for n in (await graph(27)).agents}
    assert set(during) == {session, sub}  # the utility agent is never a node
    assert during[sub].agent.ended_at is None  # it ends later
    assert (during[sub].file_versions, during[sub].last_prompt) == (1, "explore the repo")
    node = during[session]
    assert (node.commits, node.security_events, node.side_agent_id) == (1, 1, utility)
    assert node.last_active_at == base + timedelta(seconds=25)
    after = {n.agent.agent_id: n for n in (await graph(37)).agents}
    assert after[sub].agent.ended_at == base + timedelta(seconds=30)
    assert after[session].last_prompt == "first prompt"  # a delivered report is not a prompt
    final = await graph(None)
    assert final.next_change_at is None and final.last_change_at == base + timedelta(seconds=40)
    assert {n.agent.agent_id: n.last_prompt for n in final.agents}[session] == "second prompt"
    bad = await env.client.get(f"/api/sandboxes/alpha/runs/{run_id}/graph", params={"at": "noon"})
    assert bad.status_code == 422
