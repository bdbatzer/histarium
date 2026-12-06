"""Revocation and security stop under failure (review findings M4, H3 part 1 and L4).

- ``AccessWatcher`` keeps a revocation it could not apply and retries it; it
  acknowledges only cutoffs it read before closing, and never for a sandbox
  whose closer failed.
- A security stop always reaches the launcher, even when the store cannot record the cutoff.
- ``StopResult`` reports ``completed`` only once both processes confirmed.
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from conftest import make_definition, running_watcher, seed_session
from fakes import FakeLauncher
from shared_data.launcher import LauncherAction, SandboxState
from shared_data.operator_api import FreezeTrigger, SecurityEventKind, StopReason

from src.clients.launcher import LauncherClient
from src.clock import utc_now
from src.connections import AccessWatcher, ConnectionKind, ConnectionRegistry, StoreAccess
from src.events import SecurityEventPipeline
from src.security_stop import SecurityStopper
from src.store import AsyncStore, CutoffRecord, Store
from src.tokens import hash_token


def _intercept(store: AsyncStore, hook: Callable[[int], Awaitable[None]]) -> Callable[[], None]:
    """Run *hook(n)* before the n-th ``store.run`` call; returns a function restoring the original."""
    real = store.run
    calls = {"n": 0}

    async def run(fn: Callable[[Store], Any]) -> Any:
        calls["n"] += 1
        await hook(calls["n"])
        return await real(fn)

    store.run = run  # type: ignore[method-assign]

    def restore() -> None:
        store.run = real  # type: ignore[method-assign]

    return restore


def _suspend(s: Store) -> CutoffRecord:
    return s.suspend_sandbox("alpha", trigger=FreezeTrigger.OPERATOR, reason="test", at=utc_now())


async def test_a_failed_check_is_retried(store: AsyncStore) -> None:
    token = await seed_session(store, make_definition())
    registry = ConnectionRegistry()
    closed: list[int] = []
    registry.register(ConnectionKind.TUNNEL, "alpha", lambda: closed.append(1), token_hash=hash_token(token))
    watcher = AccessWatcher(StoreAccess(store, "sandbox_facing"), registry)
    await watcher.tick()  # learns the current epoch
    await store.run(_suspend)

    async def fail_second(n: int) -> None:
        if n == 2:  # the first read inside check(), after the epoch read: "database is locked"
            raise sqlite3.OperationalError("database is locked")

    restore = _intercept(store, fail_second)
    with pytest.raises(sqlite3.OperationalError):
        await watcher.tick()
    restore()
    await watcher.tick()
    assert closed == [1] and registry.count(sandbox="alpha") == 0
    assert await store.run(lambda s: s.unacked_cutoffs("sandbox_facing")) == []


@pytest.mark.parametrize("at_call", [1, 2])  # before the cutoffs read, before the access view (check()'s two reads)
async def test_a_cutoff_committed_during_a_check_is_not_acknowledged_before_its_close(
    store: AsyncStore, at_call: int
) -> None:
    token = await seed_session(store, make_definition())
    registry = ConnectionRegistry()
    closed: list[int] = []
    registry.register(ConnectionKind.TUNNEL, "alpha", lambda: closed.append(1), token_hash=hash_token(token))
    watcher = AccessWatcher(StoreAccess(store, "sandbox_facing"), registry)
    cutoff: dict[str, Any] = {}

    async def cut_mid_check(n: int) -> None:
        if n == at_call and "row" not in cutoff:  # a cutoff committing between any two of check()'s reads
            cutoff["row"] = await store_run(_suspend)

    store_run = store.run
    restore = _intercept(store, cut_mid_check)
    await watcher.check()
    restore()
    row = await store.run(lambda s: s.get_cutoff(cutoff["row"].cutoff_id))
    # Never "acknowledged but still open": either this check closed it, or the ack waits for the next one.
    assert row.ack_at is None or closed
    await watcher.tick()
    row = await store.run(lambda s: s.get_cutoff(cutoff["row"].cutoff_id))
    assert closed == [1] and row.ack_at is not None


async def test_a_raising_closer_is_not_counted_and_blocks_the_ack(store: AsyncStore) -> None:
    await seed_session(store, make_definition())
    registry = ConnectionRegistry()
    attempts: list[int] = []

    def broken() -> None:
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("transport already gone")

    registry.register(ConnectionKind.TUNNEL, "alpha", broken)
    watcher = AccessWatcher(StoreAccess(store, "sandbox_facing"), registry)
    cutoff = await store.run(_suspend)
    assert await watcher.check() == {}
    assert registry.count(sandbox="alpha") == 1  # kept for a retry
    assert (await store.run(lambda s: s.get_cutoff(cutoff.cutoff_id))).ack_at is None
    await watcher.tick()  # retried because the last close failed
    row = await store.run(lambda s: s.get_cutoff(cutoff.cutoff_id))
    assert len(attempts) == 2 and registry.count() == 0 and row.ack_at is not None and row.streams_closed == 1


async def test_a_periodic_check_runs_without_an_epoch_change(store: AsyncStore) -> None:
    token = await seed_session(store, make_definition())
    registry = ConnectionRegistry()
    now = {"t": 0.0}
    watcher = AccessWatcher(StoreAccess(store, "operator"), registry, full_check_interval=5.0,
                            clock=lambda: now["t"])
    await watcher.tick()
    closed: list[int] = []
    # A connection registered with a token that is not live (no epoch change will announce it).
    registry.register(ConnectionKind.TERMINAL, "alpha", lambda: closed.append(1), token_hash=hash_token(token + "x"))
    now["t"] = 1.0
    await watcher.tick()
    assert closed == []
    now["t"] = 6.0
    await watcher.tick()
    assert closed == [1]


# -- security stop ------------------------------------------------------------------------------------


def _stopper(store: AsyncStore, launcher: FakeLauncher, tmp_path: Any, *,
             registry: ConnectionRegistry | None = None) -> SecurityStopper:  # fmt: skip
    return SecurityStopper(
        store=store, launcher=LauncherClient(launcher.socket_path),
        events=SecurityEventPipeline(store, tmp_path / "events.jsonl"), registry=registry or ConnectionRegistry(),
        ack_timeout=0.5, ack_poll_interval=0.02,
    )  # fmt: skip


async def test_security_stop_freezes_when_the_store_cannot_cut_off(store, launcher, tmp_path) -> None:
    await seed_session(store, make_definition())
    registry = ConnectionRegistry()
    closed: list[int] = []
    registry.register(ConnectionKind.TERMINAL, "alpha", lambda: closed.append(1))
    stopper = _stopper(store, launcher, tmp_path, registry=registry)

    def full(*_a: Any, **_k: Any) -> Any:
        raise sqlite3.OperationalError("database or disk is full")

    store._store.suspend_sandbox = full  # type: ignore[method-assign]  # noqa: SLF001
    result = await stopper.security_stop("alpha", reason=StopReason.OPERATOR, trigger=FreezeTrigger.OPERATOR)
    assert [a for a, _ in launcher.calls] == [LauncherAction.FREEZE]
    assert closed == [1]  # this process's connections are closed regardless
    assert not result.access_cutoff.completed
    assert result.process_stop is not None and result.process_stop.action is LauncherAction.FREEZE


async def test_security_stop_survives_a_store_that_fails_every_write(store, launcher, tmp_path) -> None:
    await seed_session(store, make_definition())
    stopper = _stopper(store, launcher, tmp_path)

    async def disk_full(_n: int) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    restore = _intercept(store, disk_full)
    try:
        result = await stopper.security_stop("alpha", reason=StopReason.OPERATOR, trigger=FreezeTrigger.OPERATOR)
    finally:
        restore()
    assert [a for a, _ in launcher.calls] == [LauncherAction.FREEZE]
    assert not result.access_cutoff.completed and result.process_stop is not None
    assert "disk is full" not in (tmp_path / "events.jsonl").read_text()
    assert "could not be recorded" in (tmp_path / "events.jsonl").read_text()


async def test_failed_freeze_is_not_reported(store, launcher, tmp_path) -> None:
    await seed_session(store, make_definition())
    launcher.garble.add(LauncherAction.FREEZE)
    async with running_watcher(store, "sandbox_facing"):
        stopper = _stopper(store, launcher, tmp_path)
        result = await stopper.security_stop("alpha", reason=StopReason.OPERATOR, trigger=FreezeTrigger.OPERATOR)
    assert result.access_cutoff.completed
    assert result.process_stop is None  # the freeze could not be done: nothing is claimed


async def test_a_cutoff_is_complete_only_with_the_proxys_acknowledgement(store, launcher, tmp_path) -> None:
    await seed_session(store, make_definition())
    stopper = _stopper(store, launcher, tmp_path)
    alone = await stopper.security_stop("alpha", reason=StopReason.SECRET_RULE, trigger=FreezeTrigger.OPERATOR)
    assert not alone.access_cutoff.completed  # no proxy acknowledged
    kinds = [e.kind for _, e in await store.run(lambda s: s.security_events_after(0))]
    assert kinds.count(SecurityEventKind.ACCESS_CUT_OFF) == 2  # the cutoff, then "incomplete"
    await store.run(lambda s: s.record_sandbox_state("alpha", SandboxState.RUNNING, utc_now()))  # as after a thaw
    latest = await store.run(lambda s: s.latest_cutoff("alpha"))
    assert latest is not None
    await store.run(lambda s: s.lift_suspension("alpha", expected_cutoff=latest, at=utc_now()))
    await seed_session(store, make_definition(), session_id="session-0002", started=False)
    async with running_watcher(store, "sandbox_facing") as proxy_registry:
        tunnel = asyncio.Event()
        proxy_registry.register(ConnectionKind.TUNNEL, "alpha", tunnel.set)
        together = await stopper.security_stop("alpha", reason=StopReason.SECRET_RULE, trigger=FreezeTrigger.OPERATOR)
    assert together.access_cutoff.completed and tunnel.is_set()
    assert together.access_cutoff.streams_closed >= 1


async def test_security_stop_route_freezes_when_the_store_cannot_cut_off(operator_env) -> None:
    env = operator_env
    await env.enroll()
    await env.start_alpha()
    before = len(env.launcher.calls)

    def full(*_a: Any, **_k: Any) -> Any:
        raise sqlite3.OperationalError("database or disk is full")

    env.supervisor.store._store.suspend_sandbox = full  # type: ignore[method-assign]  # noqa: SLF001
    response = await env.client.post("/api/sandboxes/alpha/security-stop", json={})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["access_cutoff"]["completed"] is False and body["process_stop"]["action"] == "freeze"
    assert [a for a, _ in env.launcher.calls[before:]] == [LauncherAction.FREEZE]


async def test_the_watcher_reads_a_resume_whole_or_not_at_all(store: AsyncStore, monkeypatch: pytest.MonkeyPatch,
                                                             ) -> None:  # fmt: skip
    """Live tokens, blocked and suspended sandboxes and paused tokens come from one read transaction: a Resume
    committing between two of those reads would otherwise show a held stream's token neither paused nor live, and
    the watcher would close a stream the Resume was about to release."""
    from src.store import access as access_queries

    token = hash_token(await seed_session(store, make_definition()))
    await store.run(_suspend)
    access_path = await store.run(lambda s: s.access_path)
    attempts: list[str] = []
    real = access_queries.suspended_sandboxes

    def resume_meanwhile(conn: sqlite3.Connection, prefix: str) -> set[str]:
        found = real(conn, prefix)
        other = sqlite3.connect(access_path, timeout=0.1, isolation_level=None)
        try:  # the operator's Resume, committing from another connection in the middle of the watcher's read
            other.execute("BEGIN IMMEDIATE")
            other.execute("UPDATE sandboxes SET access = 'enabled' WHERE name = 'alpha'")
            other.execute("COMMIT")
            attempts.append("committed")
        except sqlite3.OperationalError:
            other.execute("ROLLBACK")
            attempts.append("waited")
        finally:
            other.close()
        return found

    monkeypatch.setattr(access_queries, "suspended_sandboxes", resume_meanwhile)
    view = await StoreAccess(store).access_view([token], [token])
    monkeypatch.setattr(access_queries, "suspended_sandboxes", real)
    assert attempts == ["waited"]  # the read holds its snapshot: the Resume commits after it
    assert "alpha" in view.suspended and "alpha" in view.blocked and view.paused == {token} and token not in view.live
