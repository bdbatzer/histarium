"""Everything the proxy needs from the operator, without operator authority (roadmap step 4c).

The proxy container holds no store it can write, no launcher socket and no runner secret. It reads
``access.db`` (``store/access.py``) and asks the operator for the rest over the RPC (``src/rpc/``,
``shared_data/control_plane_rpc.py``):

``ProxyEvents``    ``emit`` like ``events.SecurityEventPipeline``: the summary is redacted here (this process
                   holds the credential literals), the event gets its id and time, then it is sent as
                   ``emit_event``. One the operator cannot take is kept in ``<proxy_state_dir>/pending-events.jsonl``
                   and sent again, in order, until it is confirmed, also after a proxy restart. Never raises:
                   callers are refusals.
``ProxyStopper``   a ``stop_sandbox`` match. The sandbox is blocked here at once (every token check for it fails
                   and its open streams and tunnels are closed), then ``cut_off`` (naming the matched rules) asks
                   the operator to suspend its access in the store and freeze it through the launcher. Nothing
                   here can lift a suspension: the proxy only reads the access snapshot, and the RPC has no
                   method for it. Until the operator confirms, the block
                   stays and the request is retried in the background, so the cutoff never depends on the
                   operator being reachable at that moment. Pending cutoffs are written to
                   ``<proxy_state_dir>/pending-cutoffs.json`` before the operator is asked and reloaded at start,
                   so a proxy restart while the operator is unreachable does not lose one (review M4).
``ProxyAccess``    the ``AccessWatcher`` source: reads ``access.db``, counts the local blocks as cut off, and
                   acknowledges cutoffs with ``ack_cutoff``.
``ProxyRecorder``  forwarded model exchanges for the run recorder: parsed and redacted here, on a worker thread
                   (``recording.py``), then sent in order as ``record_exchange``; ``flush`` waits until everything
                   queued so far was delivered (the watcher flushes before acknowledging a cutoff, so a run is
                   sealed only after its traffic is in).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import secrets
from collections import deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from shared_data.common import new_opaque_id
from shared_data.control_plane_rpc import AckCutoff, CutOff, CutOffDone, Done, EmitEvent, RecordGap
from shared_data.definitions import SecretRuleAction
from shared_data.operator_api import SecurityEventKind, Severity

from ..clock import utc_now
from ..connections import ConnectionRegistry
from ..rpc.client import RpcClient, RpcRefused, RpcUnavailable
from ..security.redaction import NO_SECRETS
from ..store import AccessUnavailable, AccessView, AsyncAccess, CutoffRecord
from .recording import Exchange, encode_exchange

logger = logging.getLogger(__name__)

SUMMARY_MAX_CHARS = 2048
CUTOFF_RETRY_SECONDS = (0.5, 1.0, 2.0, 5.0)


OUTBOX_MAX_EVENTS = 10_000  # events kept on disk while the operator cannot take them (at most ~25 MiB)
OUTBOX_REWRITE_EVERY = 100  # delivered events between rewrites of the outbox file while it drains
EVENT_RETRY_SECONDS = (0.5, 1.0, 2.0, 5.0)


class ProxyEvents:
    """Security events for the operator, never lost to an operator that is down or busy.

    An event gets its id and time here, when it is seen. While nothing is waiting it is sent at once; if the
    operator cannot take it (unreachable, or its rate limit), it is appended to ``outbox_file`` (one JSON line,
    fsynced) and a background task sends what waits there in order, retrying, so later events queue behind it.
    The file is rewritten as events are confirmed (every ``OUTBOX_REWRITE_EVERY`` and when it empties); a restart
    may resend some, which the operator records once (by id). At start, ``resume_pending`` loads the file; only a
    torn last line (a crash during an append) is dropped, anything else unreadable stops the proxy, like the
    pending cutoffs. An event the operator refuses for good (not a sandbox it started) is logged and dropped. Past
    ``OUTBOX_MAX_EVENTS`` new events are dropped and counted (``dropped``), with a critical log line."""

    def __init__(self, rpc: RpcClient, *, outbox_file: Path) -> None:
        self._rpc = rpc
        self._file = outbox_file
        self._queue: deque[EmitEvent] = deque()
        self._lock = asyncio.Lock()  # the queue and the file change together
        self._wake = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self.failed = 0  # events refused for good, or built invalid
        self.dropped = 0  # events dropped because the outbox was full

    def resume_pending(self) -> None:
        """At start: load the events a previous run of this process could not deliver."""
        try:
            lines = self._file.read_text(encoding="utf-8").split("\n")
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            logger.critical("pending events unreadable (%s); refusing to start without them", exc)
            raise
        if lines and lines[-1] == "":
            lines.pop()
        for index, line in enumerate(lines):
            try:
                self._queue.append(EmitEvent.model_validate_json(line))
            except ValueError:
                if index == len(lines) - 1:  # torn by a crash during the append: that event never got further
                    logger.critical("the last pending event was cut short by a crash and is lost")
                    continue
                logger.critical("pending event %d is malformed; refusing to start without it", index + 1)
                raise ValueError(f"{self._file} is malformed") from None
        if self._queue:
            logger.critical("%d security event(s) not yet delivered to the operator; sending them first",
                            len(self._queue))  # fmt: skip

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._drain())
            if self._queue:
                self._wake.set()

    async def emit(
        self,
        *,
        sandbox: str,
        kind: SecurityEventKind,
        summary: str,
        severity: Severity | None = None,
        session_id: str | None = None,
        rule_name: str | None = None,
        rule_action: SecretRuleAction | None = None,
        redact: Callable[[str], str] = NO_SECRETS,
    ) -> None:
        text = redact(summary).replace("\n", " ").strip()[:SUMMARY_MAX_CHARS] or kind.value
        try:
            event = EmitEvent(event_id=new_opaque_id(), occurred_at=utc_now(), sandbox=sandbox, session_id=session_id,
                              kind=kind, severity=severity, summary=text, rule_name=rule_name,
                              rule_action=rule_action)  # fmt: skip
        except ValueError as exc:
            self.failed += 1
            logger.error("security event %s for %s is invalid and was not sent: %s", kind.value, sandbox, exc)
            return
        if not self._queue:  # nothing waits: send it now, keep it only if the operator cannot take it
            outcome = await self._send(event)
            if outcome != "retry":
                return
        await self._keep(event)

    async def _send(self, event: EmitEvent) -> str:
        """``sent``, ``refused`` (for good, logged) or ``retry`` (unreachable or rate limited)."""
        try:
            await self._rpc.call(event, Done)
        except RpcUnavailable:
            return "retry"
        except RpcRefused as exc:
            if exc.error.detail == "rate limited":
                return "retry"
            self.failed += 1
            logger.error("security event %s for %s was refused by the operator: %s", event.kind.value,
                         event.sandbox, exc)  # fmt: skip
            return "refused"
        return "sent"

    async def _keep(self, event: EmitEvent) -> None:
        async with self._lock:
            if len(self._queue) >= OUTBOX_MAX_EVENTS:
                self.dropped += 1
                logger.critical("security event %s for %s lost: %d events already wait for the operator",
                                event.kind.value, event.sandbox, len(self._queue))  # fmt: skip
                return
            if not self._queue:
                logger.error("the operator cannot take security events now; keeping them in %s", self._file.name)
            self._queue.append(event)
            try:
                await asyncio.to_thread(self._append, event)
            except OSError as exc:
                logger.critical("security event %s for %s could not be kept on disk (%s); held in memory only",
                                event.kind.value, event.sandbox, exc)  # fmt: skip
        self._wake.set()

    def _append(self, event: EmitEvent) -> None:
        self._file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self._file, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(event.model_dump_json() + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def _rewrite(self, events: list[EmitEvent]) -> None:
        if not events:
            with contextlib.suppress(FileNotFoundError):
                self._file.unlink()
            return
        tmp = self._file.with_name(f".{self._file.name}.{secrets.token_hex(6)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("".join(e.model_dump_json() + "\n" for e in events))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self._file)

    async def _drain(self) -> None:
        while True:
            await self._wake.wait()
            self._wake.clear()
            attempt = 0
            confirmed = 0
            while self._queue:
                outcome = await self._send(self._queue[0])
                if outcome == "retry":
                    await asyncio.sleep(EVENT_RETRY_SECONDS[min(attempt, len(EVENT_RETRY_SECONDS) - 1)])
                    attempt += 1
                    continue
                attempt = 0
                async with self._lock:
                    self._queue.popleft()
                    confirmed += 1
                    if confirmed % OUTBOX_REWRITE_EVERY == 0 or not self._queue:
                        await self._save()
            if confirmed:
                logger.warning("%d kept security event(s) delivered to the operator", confirmed)

    async def _save(self) -> None:
        try:
            await asyncio.to_thread(self._rewrite, list(self._queue))
        except OSError as exc:  # the file keeps events already delivered: resent after a restart, recorded once
            logger.error("the pending events file could not be rewritten: %s", exc)

    @property
    def pending(self) -> int:
        return len(self._queue)

    async def aclose(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)


class ProxyStopper:
    """A ``stop_sandbox`` match, from the proxy's side: block the sandbox here at once, have the operator cut it off
    and freeze it, and keep the block until the published access snapshot shows that cutoff (review L3: the
    operator recording it is not enough while its snapshot is not yet published). Pending stops survive a restart
    of the proxy (``pending_file``, review M4)."""

    def __init__(self, rpc: RpcClient, registry: ConnectionRegistry, *, pending_file: Path,
                 access: AsyncAccess | None = None) -> None:  # fmt: skip
        self._rpc = rpc
        self._registry = registry
        self._file = pending_file
        self._access = access
        self.blocked: set[str] = set()  # sandboxes cut off here, not yet shown cut off by the snapshot
        self._pending: dict[str, tuple[tuple[str, ...], str | None]] = {}  # sandbox -> (rules, session id), persisted
        self._confirmed: dict[str, int] = {}  # sandbox -> the cutoff the operator recorded, not yet published
        self._retries: dict[str, asyncio.Task[None]] = {}

    def resume_pending(self) -> None:
        """At start: block every sandbox a previous run of this process could not get cut off, and keep asking."""
        try:
            raw = json.loads(self._file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            logger.critical("pending cutoffs unreadable (%s); refusing to start without them", exc)
            raise
        try:
            entries = [(str(e["sandbox"]), tuple(str(rule) for rule in e["rules"]), e["session_id"]) for e in raw]
        except (KeyError, TypeError) as exc:
            logger.critical("pending cutoffs malformed (%r); refusing to start without them", exc)
            raise ValueError(f"{self._file} is malformed") from None
        for sandbox, rules, session_id in entries:
            self._pending[sandbox] = (rules, session_id)
            self.blocked.add(sandbox)
            self._schedule(sandbox)
        if self._pending:
            logger.critical("%d cutoff(s) not yet confirmed by the operator; those sandboxes stay blocked",
                            len(self._pending))  # fmt: skip

    def _save(self) -> None:
        data = [{"sandbox": s, "rules": list(r), "session_id": sid} for s, (r, sid) in sorted(self._pending.items())]
        self._file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self._file.with_name(f".{self._file.name}.{secrets.token_hex(6)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self._file)

    async def cut_off(self, sandbox: str, *, rules: tuple[str, ...], session_id: str | None) -> None:
        """Block *sandbox* here and close its connections, then have the operator suspend and freeze it."""
        self.blocked.add(sandbox)
        self._registry.close_sandbox(sandbox)
        self._pending[sandbox] = (rules, session_id)
        try:
            await asyncio.to_thread(self._save)
        except OSError as exc:
            logger.critical("the pending cutoff of %s could not be saved: %s", sandbox, exc)
        if not await self._ask(sandbox):
            self._schedule(sandbox)

    def _schedule(self, sandbox: str) -> None:
        running = self._retries.get(sandbox)
        if running is None or running.done():
            self._retries[sandbox] = asyncio.create_task(self._retry(sandbox))

    async def _ask(self, sandbox: str) -> bool:
        cutoff_id = self._confirmed.get(sandbox)
        if cutoff_id is None:
            rules, session_id = self._pending[sandbox]
            try:
                done = await self._rpc.call(CutOff(sandbox=sandbox, session_id=session_id, rules=rules),
                                            CutOffDone)  # fmt: skip
            except (RpcUnavailable, RpcRefused) as exc:
                logger.critical("the operator could not be asked to cut %s off (%s); blocked here, retrying",
                                sandbox, exc)  # fmt: skip
                return False
            if done.cutoff_id is None:
                return False  # not recorded in the store: keep the block, keep asking
            cutoff_id = self._confirmed[sandbox] = done.cutoff_id
        if not await self._published(cutoff_id):
            return False  # recorded, not yet in the snapshot every token check reads: keep the block, look again
        self._confirmed.pop(sandbox, None)
        self._pending.pop(sandbox, None)
        try:
            await asyncio.to_thread(self._save)
        except OSError as exc:
            logger.error("the confirmed cutoff of %s could not be removed from the pending file: %s", sandbox, exc)
        self.blocked.discard(sandbox)  # recorded: every token check fails in the published snapshot
        return True

    async def _published(self, cutoff_id: int) -> bool:
        if self._access is None:
            return True
        try:
            return await self._access.run(lambda a: a.has_cutoff(cutoff_id))
        except AccessUnavailable:
            return False

    async def _retry(self, sandbox: str) -> None:
        attempt = 0
        while True:
            await asyncio.sleep(CUTOFF_RETRY_SECONDS[min(attempt, len(CUTOFF_RETRY_SECONDS) - 1)])
            attempt += 1
            if await self._ask(sandbox):
                return

    async def aclose(self) -> None:
        for task in self._retries.values():
            task.cancel()
        await asyncio.gather(*self._retries.values(), return_exceptions=True)


class ProxyAccess:
    def __init__(self, access: AsyncAccess, rpc: RpcClient, stopper: ProxyStopper) -> None:
        self._access = access
        self._rpc = rpc
        self._stopper = stopper

    async def revocation_epoch(self) -> int:
        return await self._access.run(lambda a: a.revocation_epoch())

    async def unacked_cutoffs(self) -> list[CutoffRecord]:
        return await self._access.run(lambda a: a.unacked_cutoffs())

    async def access_view(self, token_hashes: list[str], holdable: list[str]) -> AccessView:
        """One snapshot, plus the sandboxes blocked here by a stop on its way to a freeze: blocked, and suspended
        unless the snapshot already has them cut off."""
        view = await self._access.run(lambda a: a.access_view(token_hashes, holdable))
        stopped = frozenset(self._stopper.blocked)
        suspended = view.suspended | (stopped - (view.blocked - view.suspended))
        return replace(view, blocked=view.blocked | stopped, suspended=suspended)

    async def ack(self, cutoff_id: int, streams_closed: int, at: datetime) -> None:
        await self._rpc.call(AckCutoff(cutoff_id=cutoff_id, streams_closed=streams_closed), Done)


RECORD_ATTEMPTS = 6  # one envelope, while the operator's recorder answers "unavailable" (about 8 s in all)
RECORD_RETRY_PAUSE = 0.25
QUEUE_BYTES_PER_SANDBOX = 32 * 1024 * 1024  # raw request and response bodies waiting to be recorded, per sandbox
QUEUE_BYTES = 128 * 1024 * 1024  # the same, all sandboxes together
FLUSH_BEFORE_ACK = 2.0  # seconds the access watcher waits for a cut-off sandbox's recording before acknowledging
DEFERRED_GAP_INTERVAL = 15.0  # seconds between attempts to report gaps the operator could not take at once


class _SandboxQueue:
    def __init__(self) -> None:
        self.queue: asyncio.Queue[tuple[Exchange, Callable[[str], str]]] = asyncio.Queue()
        self.bytes = 0
        self.dropped: list[datetime] = []  # request times of exchanges left out because the queue was full
        self.submitted = 0  # exchanges ever queued
        self.finished = 0  # exchanges ever handled (sent, reported as a gap, or skipped)
        self.progress = asyncio.Event()
        self.task: asyncio.Task[None] | None = None


class ProxyRecorder:
    """Sends forwarded exchanges to the operator's recorder (``record_exchange``), never blocking a request.

    One queue and one worker per sandbox (review B2): a sandbox whose exchanges are slow to record (large, or the
    recorder busy) delays only itself. The queues are bounded by the bytes they hold (``QUEUE_BYTES_PER_SANDBOX``,
    ``QUEUE_BYTES``). Every exchange that is not recorded is reported as a ``record_gap`` (a ``recording_gap``
    event in that sandbox's feed and run timeline): one left out of a full queue, one the operator refused or
    could not take, one the recorder could not parse, the work still queued when the proxy stops, and, when the
    proxy starts, possibly lost work of the process before it. A gap the operator cannot take at once (rate
    limited, unreachable) is kept and reported later, summed per sandbox, never only logged (review 5).
    ``flush_for`` waits only for what one sandbox had queued, and only so long (review 3).
    """

    def __init__(self, rpc: RpcClient) -> None:
        self._rpc = rpc
        self._queues: dict[str, _SandboxQueue] = {}
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="histarium-recording")
        self._started = False
        self._deferred: dict[str, tuple[int, str]] = {}  # sandbox -> (gaps not yet reported, the first reason)
        self._reporter: asyncio.Task[None] | None = None
        self.queued_bytes = 0
        self.sent = 0
        self.failed = 0
        self.gaps = 0

    def start(self) -> None:
        self._started = True
        self._reporter = asyncio.create_task(self._report_deferred())

    @staticmethod
    def _size(exchange: Exchange) -> int:
        return len(exchange.request_body) + len(exchange.response_body or b"")

    def _slot(self, sandbox: str) -> _SandboxQueue:
        slot = self._queues.get(sandbox)
        if slot is None:
            slot = self._queues[sandbox] = _SandboxQueue()
        return slot

    def reserve(self, sandbox: str) -> None:
        """Count an exchange that is about to be submitted (a model stream being closed: its ``submit`` follows once
        its handler runs again). ``flush_for`` from now on waits for it too, so a held or cut exchange is in the run
        before the cutoff is acknowledged. Every reservation ends in ``submit(..., reserved=True)`` or ``unreserve``."""
        self._slot(sandbox).submitted += 1

    def unreserve(self, sandbox: str) -> None:
        """A reserved exchange that will not be submitted (closed before it went upstream)."""
        self._finish(self._slot(sandbox))

    @staticmethod
    def _finish(slot: _SandboxQueue) -> None:
        slot.finished += 1
        slot.progress.set()

    def submit(self, exchange: Exchange, redact: Callable[[str], str], *, reserved: bool = False) -> None:
        """Queue *exchange* in its sandbox's queue (*reserved*: counted already, ``reserve``); never blocks."""
        slot = self._slot(exchange.sandbox)
        size = self._size(exchange)
        if slot.bytes + size > QUEUE_BYTES_PER_SANDBOX or self.queued_bytes + size > QUEUE_BYTES:
            slot.dropped.append(exchange.request_at)  # reported by the worker, once for every run of drops
            if len(slot.dropped) > 1:
                if reserved:
                    self._finish(slot)  # counted in the report already queued
                return  # a report is already queued
            exchange = Exchange(sandbox=exchange.sandbox, session_id=exchange.session_id, harness=exchange.harness,
                                provider="", request_body=b"", request_at=exchange.request_at)  # fmt: skip
            size = 0
        slot.bytes += size
        self.queued_bytes += size
        if not reserved:
            slot.submitted += 1
        slot.queue.put_nowait((exchange, redact))
        if self._started and (slot.task is None or slot.task.done()):
            slot.task = asyncio.create_task(self._run(exchange.sandbox, slot))

    async def flush(self) -> None:
        """Wait until everything queued so far was handled (tests, and the end of a run)."""
        for slot in list(self._queues.values()):
            await self._wait_for(slot, slot.submitted)

    async def flush_for(self, sandboxes: set[str], timeout: float = FLUSH_BEFORE_ACK) -> bool:
        """Wait at most *timeout* for what *sandboxes* had queued at this moment (not for what comes after); True
        when it was all handled. Recording never holds the access watcher longer than that (review 3)."""
        targets = [(slot, slot.submitted) for name in sandboxes if (slot := self._queues.get(name)) is not None]
        try:
            async with asyncio.timeout(timeout):
                for slot, target in targets:
                    await self._wait_for(slot, target)
        except TimeoutError:
            logger.warning("recording of %s not finished within %.1f s; acknowledging the cutoff anyway",
                           ", ".join(sorted(sandboxes)), timeout)  # fmt: skip
            return False
        return True

    @staticmethod
    async def _wait_for(slot: _SandboxQueue, target: int) -> None:
        while slot.finished < target:
            slot.progress.clear()
            await slot.progress.wait()

    async def _run(self, sandbox: str, slot: _SandboxQueue) -> None:
        loop = asyncio.get_running_loop()
        while True:
            exchange, redact = await slot.queue.get()
            size = self._size(exchange)
            try:
                if not exchange.provider:  # a placeholder for exchanges the queue had no room for
                    dropped, slot.dropped = slot.dropped, []
                    if dropped:
                        await self.report_gap(sandbox, exchange.session_id, None, exchange.request_at,
                                              f"{len(dropped)} exchange(s) left out: the proxy's recording queue "
                                              "for this sandbox was full")  # fmt: skip
                    continue
                encoded = await loop.run_in_executor(self._executor, encode_exchange, exchange, redact)
                if encoded is None:  # forwarded, but nothing the recorder can parse: never a silent skip
                    await self.report_gap(sandbox, exchange.session_id, None, exchange.request_at,
                                          "the proxy could not parse the request for the recorder")  # fmt: skip
                    continue
                exchange_id, frames = encoded
                try:
                    for envelope, blobs in frames:  # its parts in order; a part that fails ends the exchange
                        if not await self._send(envelope, blobs):
                            break  # the operator has no live run to record into (it reports that gap itself)
                except (RpcUnavailable, RpcRefused) as exc:
                    self.failed += 1
                    logger.warning("an exchange of %s could not be recorded: %s", sandbox, exc)
                    await self.report_gap(sandbox, exchange.session_id, exchange_id, exchange.request_at,
                                          f"not recorded: {exc}"[:400])  # fmt: skip
                    continue
                self.sent += 1
            except Exception:
                self.failed += 1
                logger.exception("recording an exchange of %s failed", sandbox)
                await self.report_gap(sandbox, exchange.session_id, None, exchange.request_at,
                                      "the proxy failed to encode it")  # fmt: skip
            finally:
                slot.bytes -= size
                self.queued_bytes -= size
                slot.finished += 1
                slot.progress.set()
                slot.queue.task_done()

    async def report_gap(self, sandbox: str, session_id: str | None, exchange_id: str | None, at: datetime,
                         reason: str) -> None:  # fmt: skip
        """Report an exchange that could not be recorded; when the operator cannot take it now, keep it for later."""
        self.gaps += 1
        gap = RecordGap(sandbox=sandbox, session_id=session_id, exchange_id=exchange_id, request_at=at,
                        reason=reason[:500] or "not recorded")  # fmt: skip
        try:
            await self._rpc.call(gap, Done)
        except (RpcUnavailable, RpcRefused) as exc:
            count, first = self._deferred.get(sandbox, (0, reason))
            self._deferred[sandbox] = (count + 1, first)
            logger.warning("a recording gap of %s is kept to report later: %s", sandbox, exc)

    async def _report_deferred(self) -> None:
        while True:
            await asyncio.sleep(DEFERRED_GAP_INTERVAL)
            await self.report_deferred()

    async def report_deferred(self) -> None:
        """Report the gaps kept for later, one summary per sandbox."""
        for sandbox, (count, first) in list(self._deferred.items()):
            gap = RecordGap(sandbox=sandbox, request_at=utc_now(),
                            reason=f"{count} exchange(s) could not be recorded (first: {first})"[:500])  # fmt: skip
            try:
                await self._rpc.call(gap, Done)
            except (RpcUnavailable, RpcRefused):
                continue
            if self._deferred.get(sandbox, (0, ""))[0] == count:
                del self._deferred[sandbox]
            else:  # more came meanwhile
                newer, newest_first = self._deferred[sandbox]
                self._deferred[sandbox] = (newer - count, newest_first)

    async def _send(self, envelope: bytes, blobs: list[bytes]) -> bool:
        """Send one envelope; while the operator's recorder is busy (``unavailable``), retry with a growing pause."""
        for attempt in range(RECORD_ATTEMPTS):
            try:
                return await self._rpc.record(envelope, blobs, timeout=60.0)
            except RpcRefused as exc:
                if exc.error.error != "unavailable" or attempt == RECORD_ATTEMPTS - 1:
                    raise
            await asyncio.sleep(min(RECORD_RETRY_PAUSE * 2**attempt, 4.0))
        raise AssertionError("not reached")

    async def close(self, timeout: float) -> None:
        """At the proxy's stop: let the queues drain for at most *timeout*, then report what is left as a gap per
        sandbox (review 4) and stop."""
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(timeout):
                await self.flush()
        for sandbox, slot in self._queues.items():
            left = slot.submitted - slot.finished
            if left:
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout(2.0):
                        reason = f"the proxy stopped with {left} exchange(s) not yet recorded"
                        await self.report_gap(sandbox, None, None, utc_now(), reason)
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(2.0):
                await self.report_deferred()
        await self.aclose()

    async def aclose(self) -> None:
        tasks = [slot.task for slot in self._queues.values() if slot.task is not None]
        if self._reporter is not None:
            tasks.append(self._reporter)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._executor.shutdown(wait=False, cancel_futures=True)
