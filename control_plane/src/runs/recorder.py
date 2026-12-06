"""``RunRecorder``: the one way entries get into a run's timeline (the operator process only).

The proxy never writes a run: it parses and redacts model traffic and sends it over the RPC
(``sandbox_facing/recording.py``), and the operator queues it here (``rpc/service.py``).

Every write is queued and done on one dedicated thread per process, in the
order it was queued. ``submit`` returns at once, so recording can never block
or slow the proxy path: Histarium's own entries are small, and model exchanges
are admitted only within the RPC's byte budget (``rpc/service.py``), released
when they are written. Workspace file contents are the one bulk source: the
watcher hands them over in byte-bounded batches through ``submit_waiting``,
which blocks the watcher's scanning thread while more than
``max_held_bytes`` of that sandbox's file content is queued (backpressure, per
sandbox, so one workspace never holds up another's recording), so memory stays
bounded and nothing is dropped. A batch's bytes are released once its job has
run, whatever happened (``_run`` releases them in ``finally``, ``submit`` when
queueing fails). ``flush()`` waits until everything queued so
far is written (the sandbox-facing process flushes before it acknowledges a
cutoff, so a run is sealed only after its traffic is in).

A write that fails (a full recordings volume, a missing run database, a run
already sealed) is lost from its run: the recorder keeps the first failure's time, the count and the
last reason, which the supervisor shows as a ``recording_failed`` system alarm
for the rest of the process's life (``SessionSupervisor.system_alarms``).

The thread keeps one ``RunDb`` connection per live run it writes to and closes
a sandbox's connection when that sandbox moves to another run. A write that
reaches a sealed run is refused by the run's triggers and counted (``late``); for an exchange the
operator also reports a ``recording_gap`` (``rpc/service.py``).

Histarium's own entries (sessions, approvals, security events, hook-reported
subagents) go through ``note``, which looks up the sandbox's live run in the
main store first; the model proxy passes the run id it already has.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel
from shared_data.runs import Provenance

from ..clock import to_text, utc_now
from ..store import AsyncStore
from .rundb import RunDb, RunSealedError, run_dir

logger = logging.getLogger(__name__)

Job = Callable[[RunDb], None]
MAX_HELD_BYTES = 64 * 1024 * 1024  # one sandbox's file content queued at most (a batch may exceed it only alone)


@dataclass(frozen=True)
class RecordingFailure:
    since: datetime
    count: int
    sandbox: str  # of the last failure
    what: str  # the last failure, in Histarium's fixed words (never sandbox-chosen text; details are in the log)


class RunRecorder:
    def __init__(self, runs_root: Path, store: AsyncStore | None = None, *,
                 max_held_bytes: int = MAX_HELD_BYTES) -> None:  # fmt: skip
        self.runs_root = runs_root
        self._store = store
        self.max_held_bytes = max_held_bytes
        self._held: dict[str, int] = {}  # sandbox -> bytes of file content queued (submit_waiting), not yet written
        self._room = threading.Condition()
        self.failure: RecordingFailure | None = None
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="histarium-recorder")
        self._dbs: dict[str, tuple[str, RunDb]] = {}  # sandbox -> (run id, connection); recorder thread only
        self._last: Future[None] | None = None
        self.failed = 0
        self.late = 0

    def submit(self, sandbox: str, run_id: str, job: Job) -> Future[None]:
        """Queue *job* to run against the run's database on the recorder thread. Never blocks; the future is
        done when the job ran (whatever its outcome)."""
        return self._queue(sandbox, run_id, job, 0)

    def submit_waiting(self, sandbox: str, run_id: str, job: Job, cost: int) -> Future[None]:
        """Queue *job*, which holds *cost* bytes, once *sandbox*'s queued file content leaves room for it; blocks
        the calling thread until then (never call it on the event loop). A job alone may exceed the bound."""
        with self._room:
            while self._held.get(sandbox, 0) and self._held.get(sandbox, 0) + cost > self.max_held_bytes:
                self._room.wait()
            self._held[sandbox] = self._held.get(sandbox, 0) + cost
        return self._queue(sandbox, run_id, job, cost)

    def _queue(self, sandbox: str, run_id: str, job: Job, cost: int) -> Future[None]:
        try:
            self._last = self._executor.submit(self._run, sandbox, run_id, job, cost)
        except BaseException:
            self._release(sandbox, cost)
            raise
        return self._last

    def _release(self, sandbox: str, cost: int) -> None:
        if not cost:
            return
        with self._room:
            left = self._held[sandbox] - cost
            if left:
                self._held[sandbox] = left
            else:
                del self._held[sandbox]
            self._room.notify_all()

    def held_bytes(self, sandbox: str) -> int:
        with self._room:
            return self._held.get(sandbox, 0)

    async def flush(self) -> None:
        """Wait until every job queued before this call has been written."""
        barrier = self._executor.submit(lambda: None)
        await asyncio.wrap_future(barrier)

    def close(self) -> None:
        def shut() -> None:
            for _run_id, db in self._dbs.values():
                db.close()
            self._dbs.clear()

        self._executor.submit(shut)
        self._executor.shutdown(wait=True)

    def _db(self, sandbox: str, run_id: str) -> RunDb:
        cached = self._dbs.get(sandbox)
        if cached is not None and cached[0] == run_id:
            return cached[1]
        if cached is not None:
            cached[1].close()
            del self._dbs[sandbox]
        db = RunDb.open(run_dir(self.runs_root, sandbox, run_id))
        self._dbs[sandbox] = (run_id, db)
        return db

    def _run(self, sandbox: str, run_id: str, job: Job, cost: int) -> None:
        try:
            db = self._db(sandbox, run_id)
            job(db)
        except RunSealedError:
            self.late += 1
            self.record_failure(sandbox, "a write reached the run after it was sealed")
            logger.error("a write reached the sealed run %s of %s; entry lost", run_id, sandbox)
        except FileNotFoundError:
            self.record_failure(sandbox, "the run has no database")
            logger.error("run %s of %s has no database (deleted?); entry lost", run_id, sandbox)
        except Exception:
            self.record_failure(sandbox, "a write into the run failed")
            logger.exception("recording into run %s of %s failed; entry lost", run_id, sandbox)
        finally:
            self._release(sandbox, cost)

    def record_failure(self, sandbox: str, what: str) -> None:
        """Something lost from a run, here or elsewhere (a file version's content that could not be stored, a scan
        that failed): it raises the ``recording_failed`` alarm. *what* is a fixed phrase, never sandbox-chosen text;
        the caller logs the details. Any thread."""
        with self._room:
            self.failed += 1
            since = self.failure.since if self.failure is not None else utc_now()
            self.failure = RecordingFailure(since=since, count=self.failed, sandbox=sandbox, what=what)

    def forget(self, sandbox: str) -> None:
        """Close the cached connection of *sandbox* (its run ended or was deleted)."""

        def drop() -> None:
            cached = self._dbs.pop(sandbox, None)
            if cached is not None:
                cached[1].close()

        self._executor.submit(drop)

    # -- Histarium's own entries ----------------------------------------------------------------

    async def live_run(self, sandbox: str) -> str | None:
        if self._store is None:
            return None
        record = await self._store.run(lambda s: s.get_sandbox(sandbox))
        return record.run_id if record is not None else None

    async def note(
        self,
        sandbox: str,
        payload: BaseModel,
        *,
        agent_id: str | None = None,
        provenance: Provenance = Provenance.OBSERVED,
        at: datetime | None = None,
        run_id: str | None = None,
        then: Job | None = None,
    ) -> None:
        """Append one entry to the sandbox's live run (if any). *then* runs in the same transaction's thread."""
        run = run_id or await self.live_run(sandbox)
        if run is None:
            return
        stamp = to_text(at or utc_now())

        def job(db: RunDb) -> None:
            with db.write() as cur:
                RunDb.append(cur, at=stamp, agent_id=agent_id, provenance=provenance.value, payload=payload)
            if then is not None:
                then(db)

        self.submit(sandbox, run, job)
