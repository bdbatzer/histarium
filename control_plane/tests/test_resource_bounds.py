"""A sandbox must not be able to read control-plane files through observability, fill the disk, or flood the
event feed (review findings H2 and H3).

Covers: tool previews never open traffic-derived paths and stay cheap; activity parsing runs off the event loop
with a time budget; per-record entry caps; log rotation, per-sandbox quotas and disk headroom; event coalescing;
refused requests counted by the rate limits; hook-event and approval bounds; the store's disk reserve; best-effort
operator session touches.
"""

from __future__ import annotations

import asyncio
import builtins
import io
import json
import os
import pathlib
import sqlite3
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import make_definition, seed_session
from shared_data.common import EventSource, new_opaque_id
from shared_data.definitions import SecretRuleAction
from shared_data.operator_api import (
    ApprovalRequest,
    ApprovalState,
    EgressOperation,
    SecurityEventKind,
    approval_operation_digest,
)
from shared_data.sessions import HookEventKind, HookEventReport, RecordedHookEvent

from src.clock import to_text, utc_now
from src.events import EVENTS_PER_KEY, SecurityEventPipeline
from src.observability import activity as activity_module
from src.observability.activity import MAX_ENTRIES_PER_RECORD, ActivityLogger
from src.observability.logfile import BoundedLog, LogLimits
from src.observability.proxy_activity import parse_request, parse_response
from src.observability.tool_preview import format_tool_preview
from src.store import AsyncStore, Store, StoreError, ensure_reserve
from src.store import store as store_module


def _tool_response(name: str, tool_input: dict[str, Any], tool_id: str = "") -> bytes:
    return json.dumps({
        "type": "message", "model": "claude-x", "role": "assistant",
        "content": [{"type": "tool_use", "id": tool_id, "name": name, "input": tool_input}],
    }).encode()  # fmt: skip


# -- H2: no filesystem access, bounded work ----------------------------------------------------------


async def test_write_preview_never_reads_the_named_file(tmp_path: Path) -> None:
    other = tmp_path / "runner-secrets" / "beta"
    other.parent.mkdir()
    other.write_text("BETA-RUNNER-SECRET-0123456789abcdef\n")
    log = ActivityLogger(tmp_path / "activity")
    await log.record_proxy_response(sandbox="alpha", session_id="s1", provider="anthropic",
                                    content_type="application/json",
                                    body=_tool_response("Write", {"file_path": str(other), "content": "x\n"}))
    text = log.log_path.read_text()
    assert "BETA-RUNNER-SECRET" not in text
    assert f"Write {other}: 1 line(s), 2 character(s)" in text


@pytest.mark.parametrize("special", ["fifo", "/dev/zero"])
def test_write_preview_of_special_files_returns_at_once(tmp_path: Path, special: str) -> None:
    path = "/dev/zero"
    if special == "fifo":
        path = str(tmp_path / "workspace-fifo")
        os.mkfifo(path)
    done = threading.Event()

    def run() -> None:
        log = ActivityLogger(tmp_path / "activity")
        asyncio.run(log.record_proxy_response(sandbox="alpha", session_id="s1", provider="anthropic",
                                              content_type="application/json",
                                              body=_tool_response("Write", {"file_path": path, "content": ""})))
        done.set()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert done.wait(5.0), "the preview blocked on (or read) a file named by model traffic"
    thread.join(5)


def _forbid_file_access(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    opened: list[str] = []

    def refuse(*args: Any, **_kwargs: Any) -> Any:
        opened.append(str(args[0]) if args else "?")
        raise AssertionError(f"observability opened {args[:1]!r}")

    for target, name in ((builtins, "open"), (io, "open"), (os, "open"), (pathlib.Path, "open"),
                         (pathlib.Path, "read_text"), (pathlib.Path, "read_bytes"), (os, "stat"), (os, "scandir")):
        monkeypatch.setattr(target, name, refuse)  # fmt: skip
    return opened


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_parsers_never_touch_the_filesystem(monkeypatch: pytest.MonkeyPatch, provider: str) -> None:
    inputs = [
        ("Write", {"file_path": "/etc/passwd", "content": "x"}),
        ("Edit", {"file_path": "/etc/passwd", "old_string": "a\nb\n", "new_string": "a\nc\n"}),
        ("Read", {"file_path": "/etc/shadow"}),
        ("Bash", {"command": "cat /etc/passwd"}),
        ("Other", {"path": "/etc/hosts"}),
    ]
    bodies: list[tuple[str, bytes]] = []
    for name, tool_input in inputs:
        bodies.append(("application/json", _tool_response(name, tool_input, "t1")))
        call = {"type": "function_call", "call_id": "c1", "name": name, "arguments": json.dumps(tool_input)}
        bodies.append(("application/json", json.dumps({"model": "m", "output": [call]}).encode()))
        done = json.dumps({"type": "response.output_item.done", "item": call})
        bodies.append(("text/event-stream", f"data: {done}\n\n".encode()))
        bodies.append(("application/json", json.dumps({"model": "m", "input": [call, {"type": "function_call_output",
                                                       "call_id": "c1", "output": "x"}]}).encode()))
        sse = [
            {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t", "name": name}},
            {"type": "content_block_delta", "index": 0,
             "delta": {"type": "input_json_delta", "partial_json": json.dumps(tool_input)}},
        ]  # fmt: skip
        bodies.append(("text/event-stream", "".join(f"data: {json.dumps(e)}\n\n" for e in sse).encode()))
    opened = _forbid_file_access(monkeypatch)
    for content_type, body in bodies:
        parse_response(provider, content_type, body)
        parse_request(provider, body)
    assert opened == []


def test_edit_preview_is_bounded() -> None:
    old = "\n".join(("x", f"u{i}")[i % 2] for i in range(200_000))
    new = "\n".join(("x", f"v{i}")[i % 2] for i in range(200_000))
    started = time.perf_counter()
    preview = format_tool_preview("Edit", {"file_path": "f", "old_string": old, "new_string": new})
    assert time.perf_counter() - started < 2.0
    assert len(preview) < 64 * 1024


async def test_slow_parsing_does_not_block_the_event_loop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()

    def slow(*_args: Any) -> Any:
        release.wait(10)
        return None

    monkeypatch.setattr(activity_module, "parse_response", slow)
    monkeypatch.setattr(activity_module, "PARSE_TIMEOUT", 0.2)
    log = ActivityLogger(tmp_path / "activity")
    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0.01)

    task = asyncio.create_task(ticker())
    started = time.perf_counter()
    await log.record_proxy_response(sandbox="alpha", session_id="s1", provider="anthropic",
                                    content_type="application/json", body=b"{}")  # fmt: skip
    elapsed = time.perf_counter() - started
    task.cancel()
    release.set()
    assert elapsed < 1.0 and ticks >= 5 and log.skipped == 1
    log.close()


# -- H3: disk -------------------------------------------------------------------------------------


async def test_one_request_adds_a_bounded_number_of_entries(tmp_path: Path) -> None:
    blocks = [{"type": "tool_result", "tool_use_id": f"t{i:06d}", "content": "x" * 500} for i in range(1800)]
    body = json.dumps({"model": "m", "messages": [{"role": "user", "content": blocks}]}).encode()
    log = ActivityLogger(tmp_path / "activity")
    await log.record_proxy_request(sandbox="alpha", session_id="s1", provider="anthropic", body=body)
    lines = log.log_path.read_text().splitlines()
    assert len(lines) == MAX_ENTRIES_PER_RECORD + 1
    assert json.loads(lines[-1])["type"] == "truncated"
    assert log.log_path.stat().st_size < len(body) // 10


def test_bounded_log_rotates(tmp_path: Path) -> None:
    log = BoundedLog(tmp_path / "x.jsonl", LogLimits(max_file_bytes=1000, keep=2, quota_bytes=10**9),
                     free=lambda _p: 10**12)  # fmt: skip
    for _ in range(100):
        log.append(["y" * 99])
    files = [tmp_path / "x.jsonl", *log.rotated_paths()]
    assert all(f.exists() for f in files) and not (tmp_path / "x.jsonl.3").exists()
    assert sum(f.stat().st_size for f in files) <= 3 * 1000


def test_bounded_log_quota_per_sandbox(tmp_path: Path) -> None:
    now = {"t": 0.0}
    log = BoundedLog(tmp_path / "x.jsonl", LogLimits(quota_bytes=1000, quota_window_seconds=60),
                     clock=lambda: now["t"], free=lambda _p: 10**12)  # fmt: skip
    for _ in range(50):
        log.append(["a" * 99], key="alpha")
    log.append(["b" * 99], key="beta")
    lines = (tmp_path / "x.jsonl").read_text().splitlines()
    assert sum(line.startswith("a") for line in lines) == 10
    assert sum('"log_quota_exceeded"' in line for line in lines) == 1 and log.dropped == 40
    assert any(line.startswith("b") for line in lines)  # another sandbox is unaffected
    now["t"] = 61.0
    assert log.append(["a" * 99], key="alpha") == 1


def test_bounded_log_keeps_disk_headroom(tmp_path: Path) -> None:
    free = {"bytes": 10**12}
    log = BoundedLog(tmp_path / "x.jsonl", LogLimits(reserve_free_bytes=10**6, free_check_interval_seconds=0),
                     free=lambda _p: free["bytes"])  # fmt: skip
    assert log.append(["one"]) == 1
    free["bytes"] = 10**5
    assert log.append(["two"]) == 0
    assert (tmp_path / "x.jsonl").read_text() == "one\n"


async def test_event_floods_are_coalesced(store: AsyncStore, tmp_path: Path) -> None:
    now = {"t": 0.0}
    events = SecurityEventPipeline(store, tmp_path / "events.jsonl", clock=lambda: now["t"])
    for _ in range(100):
        await events.emit(sandbox="alpha", kind=SecurityEventKind.PROVIDER_DENIED, summary="refused",
                          source=EventSource.PROXY)
    await events.emit(sandbox="alpha", kind=SecurityEventKind.ACCESS_CUT_OFF, summary="never coalesced")
    for _ in range(3):
        await events.emit(sandbox="alpha", kind=SecurityEventKind.SECRET_RULE_MATCH, summary="stop",
                          source=EventSource.PROXY, rule_name="cp-credential-anthropic",
                          rule_action=SecretRuleAction.STOP_SANDBOX)  # fmt: skip
    stored = [e for _, e in await store.run(lambda s: s.security_events_after(0))]
    assert sum(e.kind is SecurityEventKind.PROVIDER_DENIED for e in stored) == EVENTS_PER_KEY
    assert sum(e.kind is SecurityEventKind.SECRET_RULE_MATCH for e in stored) == 3
    assert any(e.kind is SecurityEventKind.ACCESS_CUT_OFF for e in stored)
    now["t"] = 61.0
    await events.emit(sandbox="alpha", kind=SecurityEventKind.EGRESS_DENIED, summary="later", source=EventSource.PROXY)
    stored = [e for _, e in await store.run(lambda s: s.security_events_after(0))]
    summary = [e for e in stored if "suppressed" in e.summary]
    assert len(summary) == 1 and summary[0].summary.startswith(f"{100 - EVENTS_PER_KEY} more provider_denied")


async def test_every_hook_event_is_recorded_while_status_updates_are_coalesced(
    tmp_path: Path, store: AsyncStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.supervisor import supervisor as supervisor_module

    monkeypatch.setattr(supervisor_module, "HOOK_STATUS_UPDATES_PER_MINUTE", 5)
    from conftest import make_config
    from fakes import FakeLauncher
    from shared_data.runs import EntryKind

    from src.clients.launcher import LauncherClient
    from src.clients.runner import new_runner_http_session
    from src.runs.rundb import RunDb, create_run, run_dir

    launcher = await FakeLauncher().start()
    config = make_config(tmp_path)
    sup = supervisor_module.SessionSupervisor(
        config, store=store, launcher=LauncherClient(launcher.socket_path),
        events=SecurityEventPipeline(store, tmp_path / "e.jsonl"), http=new_runner_http_session(),
    )  # fmt: skip
    run_id = "r" * 32
    create_run(config.runs_dir, "alpha", run_id)
    await store.run(lambda s: s.record_sandbox_started("alpha", make_definition(), definition_sha256="0" * 64,
                                                       state=_running(), at=utc_now(), run_id=run_id))  # fmt: skip
    await seed_session(store, make_definition(), started=False)
    for seq in range(20):
        await sup._record_hook("alpha", _hook(seq))  # noqa: SLF001
    await sup.recorder.flush()
    db = RunDb.open(run_dir(config.runs_dir, "alpha", run_id))
    try:  # the run has every one of them
        seqs = [r["payload_json"] for r in db.all("SELECT payload_json FROM entries WHERE kind = ?",
                                                  (EntryKind.HOOK_EVENT.value,))]  # fmt: skip
    finally:
        db.close()
    assert len(seqs) == 20
    # The live status was updated 5 times; the rest is coalesced to the session's latest, applied later.
    assert len(await store.run(lambda s: s.hook_events_after(0, limit=100))) == 5
    monkeypatch.setattr(sup._hook_limiter, "_limit", 100)  # noqa: SLF001 - the next window
    await sup.flush_held_hooks()
    stored = await store.run(lambda s: s.hook_events_after(0, limit=100))
    assert len(stored) == 6 and stored[-1][1].report.seq == 19  # the latest, not every one
    await sup.aclose(close_store=False)
    await launcher.close()


def test_hook_events_are_pruned_per_sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store_module, "HOOK_EVENTS_KEPT_PER_SANDBOX", 50)
    monkeypatch.setattr(store_module, "PRUNE_EVERY", 16)
    db = Store(tmp_path / "state.db")
    db.record_sandbox_started("alpha", make_definition(), definition_sha256="0" * 64, state=_running(), at=utc_now())
    db.create_session("session-0001", "alpha", _harness(), has_hooks=True, at=utc_now())
    for seq in range(200):
        report = _hook(seq)
        db.record_hook_event(RecordedHookEvent(sandbox="alpha", source=EventSource.SANDBOX_REPORTED,
                                               received_at=utc_now(), report=report))  # fmt: skip
    kept = db.hook_events_after(0, limit=1000)
    assert len(kept) <= 50 + 16 and kept[-1][1].report.seq == 199
    db.close()


def test_pending_approvals_are_capped_and_old_ones_pruned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store_module, "MAX_PENDING_APPROVALS_PER_SANDBOX", 3)
    monkeypatch.setattr(store_module, "FINISHED_APPROVALS_KEPT_PER_SANDBOX", 5)
    db = Store(tmp_path / "state.db")
    db.record_sandbox_started("alpha", make_definition(), definition_sha256="0" * 64, state=_running(), at=utc_now())

    def request() -> ApprovalRequest:
        now = utc_now()
        operation = EgressOperation(kind="egress", host="example.com", port=443)
        return ApprovalRequest(request_id=new_opaque_id(), sandbox="alpha", session_id="session-0001",
                               operation=operation, operation_digest=approval_operation_digest(operation),
                               created_at=now, expires_at=now + timedelta(minutes=5),
                               state=ApprovalState.PENDING)  # fmt: skip

    for _ in range(3):
        db.create_approval(request())
    with pytest.raises(StoreError):
        db.create_approval(request())
    for _ in range(20):
        r = request()
        db.cancel_open_approvals(kind="egress", at=utc_now())
        db.create_approval(r)
    total = db._one("SELECT COUNT(*) AS n FROM approvals")["n"]  # noqa: SLF001
    assert total <= 5 + 3
    db.close()


async def test_store_releases_its_reserve_when_the_disk_is_full(tmp_path: Path) -> None:
    store = await AsyncStore.open(tmp_path / "state.db")
    assert ensure_reserve(tmp_path, size=1024)
    calls = {"n": 0}

    def write(s: Store) -> str:
        calls["n"] += 1
        if calls["n"] == 1:
            raise sqlite3.OperationalError("database or disk is full")
        return "recorded"

    assert await store.run(write) == "recorded"
    assert not (tmp_path / "reserve.bin").exists()
    calls["n"] = 0
    with pytest.raises(sqlite3.OperationalError):  # no reserve left: the error is raised
        await store.run(write)
    await store.close()


async def test_a_failing_session_touch_does_not_lock_the_operator_out(operator_env) -> None:
    env = operator_env
    await env.enroll()
    stale = to_text(utc_now() - timedelta(seconds=90))  # due for a touch, far from idle expiry
    await env.store.run(lambda s: s._conn.execute("UPDATE operator_sessions SET last_seen_at = ?", (stale,)))  # noqa: SLF001

    def full(*_a: Any, **_k: Any) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    env.store._store.touch_operator_session = full  # type: ignore[method-assign]  # noqa: SLF001
    env.store._store.delete_operator_session = full  # type: ignore[method-assign]  # noqa: SLF001
    response = await env.client.get("/api/sandboxes")
    assert response.status_code == 200, response.text


def _running() -> Any:
    from shared_data.launcher import SandboxState

    return SandboxState.RUNNING


def _harness() -> Any:
    from shared_data.common import Harness

    return Harness.CLAUDE_CODE


def _hook(seq: int) -> HookEventReport:
    return HookEventReport(
        type="hook_event", session_id="session-0001", seq=seq, kind=HookEventKind.TURN_FINISHED, reported_at=utc_now()
    )
