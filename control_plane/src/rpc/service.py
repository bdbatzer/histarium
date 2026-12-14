"""The operator's answers to the proxy (``shared_data/control_plane_rpc.py``): what each request may do.

Every request comes from the proxy, which parses untrusted sandbox traffic and may be compromised, so each
handler does only what the proxy could legitimately cause, re-checks what it can, and is rate-limited per method
and per sandbox (``RATES``; review N5: one sandbox's flood cannot use up another's events, nor its own later
secret-rule events in another method); store writes the proxy can trigger go through ``MAX_STORE_WRITES`` slots,
and security stops use a store connection of their own (review H2), so the proxy cannot queue the operator's own
stops behind its writes.

- Every request naming a sandbox is refused unless the store knows it as started (a definition snapshot), so a
  stream of made-up names can grow nothing (review M2).
- ``emit_event``: only the kinds the proxy observes (the contract refuses the rest); the summary is redacted
  again with the sandbox's own rules and token shapes; recorded with source ``proxy`` (review L7), never as the
  control plane's own decision. The proxy's event id is recorded once (it resends what it could not get
  confirmed), and its time is kept but never later than the operator's clock. A compromised proxy could date
  its own events earlier or reuse an id to have one dropped; it could as well not send them at all.
- ``cut_off``: a freeze (the launcher freeze first, then the suspension) of a started sandbox, its cause taken
  from the named rules as the sandbox's definition has them; a sandbox already frozen gets the cause added (and a
  new cutoff, so a Resume confirmed for the earlier freeze fails); a cut-off one gets its latest cutoff back and
  nothing else happens. A compromised proxy can stop sandboxes; it can never start, resume, thaw
  or un-suspend one (there is no method for it).
- ``ack_cutoff``: written as the proxy's side of that cutoff row (nothing else).
- ``record_exchange`` (``admit`` the envelope, then ``deliver`` it with its blobs): only for a live session of
  that sandbox with the same harness, into its live run, its times clamped to the run's start and now; on the
  recorder's thread its blobs are decoded as UTF-8 text once each (never parsed as JSON) and every text is
  redacted again with the sandbox's own rules (``runs/traffic.py``). Admitted only when the recorder's queue has
  room for its real cost, else refused ``unavailable`` at once; nothing waits (review H1, N1, L2). An exchange in
  several parts is charged and reserved whole when its part 0 arrives, from the totals every part declares; its
  later parts are checked against them and cost nothing more (review B2).

  What is charged (``record_cost``) and why it bounds memory: ``ENVELOPE_COST_FACTOR`` x the envelopes' bytes
  (their parsed models), ``ITEM_COST`` per item (an item's model and its resolved form), and ``DECODE_FACTOR``
  x the bytes its items refer to, counting a blob once per reference (``content_bytes``, review B1): the raw
  blob, its decoded text (at most 4 bytes a character, when one astral character makes a whole string 4 bytes
  wide), a redacted copy and the entry's JSON while it is written. Measured in a fresh process
  (``tests/test_hostile_frames.py``): 40,000 one-character blocks are charged about 95 MiB and hold 38 MiB;
  2 x 1 MiB of astral text is charged 64 MiB and holds 50 MiB; 4,000 texts of 2.5 KB in parts are charged
  about 90 MiB and hold 34 MiB. Each charge is at least what the exchange holds, queued or while its job runs,
  and the charges of everything queued (the running job included, until it ends) stay under
  ``RECORD_QUEUE_BYTES`` (192 MiB) and, per sandbox, ``RECORD_SHARE_BYTES`` (96 MiB, so one sandbox can never
  take the budget from the others). So recording holds at most 192 MiB of the operator container's 2 GiB, plus
  one envelope being read (``ENVELOPE_MAX_BYTES``). An exchange that could never fit one sandbox's share (about
  12 MiB of referenced text, or some 45,000 items; an 8 MiB model request of ordinary text fits) is refused for
  good and becomes a ``recording_gap`` event in that sandbox's feed and run timeline, like every exchange that
  cannot be recorded (``record_gap``; review M1).
- ``credential_notice``: a "sign in again" notice for one provider (never a security event).
- ``refresh_chatgpt``: the operator refreshes its own login when the named token is still the current one and
  due (or refused); forced refreshes at most once per ``FORCED_REFRESH_INTERVAL``.
- ``refresh_google``: the same for the Google sign-in (Antigravity CLI), with its own forced-refresh interval.
- ``hold``: holds are the operator's (``approvals.hold_for_decision``): off unless the operator enabled them,
  only for a live session of the sandbox, decided and consumed here; the proxy closing the call cancels.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

import aiohttp
from pydantic import BaseModel
from shared_data.common import EventSource, ModelProvider
from shared_data.control_plane_rpc import (
    AckCutoff,
    CredentialNotice,
    CutOff,
    CutOffDone,
    Done,
    EmitEvent,
    Hold,
    HoldDone,
    ParsedItem,
    ParsedRequest,
    ParsedResponse,
    RecordExchange,
    RecordGap,
    RefreshChatGpt,
    RefreshDone,
    RefreshGoogle,
    RpcError,
    TokenUsage,
)
from shared_data.operator_api import AccessState, ProviderCredential, SecurityEventKind

from .. import approvals
from ..chatgpt_login import ChatGptLogin, ChatGptLoginError, ChatGptRefreshRefused, token_sha256
from ..clock import utc_now
from ..config import ControlPlaneConfig
from ..credential_notices import record_notice
from ..google_login import GoogleLogin, GoogleLoginError, GoogleRefreshRefused
from ..runs.rundb import RunDb, RunSealedError
from ..runs.traffic import record_exchange
from ..security.rate_limit import SlidingWindowRateLimiter
from ..store import StoreError
from ..supervisor import SessionSupervisor
from .server import RecordInvalid

logger = logging.getLogger(__name__)

FORCED_REFRESH_INTERVAL = 30.0
MAX_STORE_WRITES = 4  # concurrent store writes the proxy can trigger (events, acks, notices)
RECORD_QUEUE_PER_SANDBOX = 32  # recorder jobs from the proxy queued per sandbox; more are refused
RECORD_QUEUE_BYTES = 192 * 1024 * 1024  # the charges of every queued recorder job together (module docstring)
RECORD_SHARE_BYTES = 96 * 1024 * 1024  # the charges of one sandbox's queued jobs (review B2)
ENVELOPE_COST_FACTOR = 8  # what a parsed envelope holds per byte of its JSON (models, strings)
ITEM_COST = 2048  # per item, besides its share of the envelope
DECODE_FACTOR = 8  # per referenced blob byte: raw, decoded (up to 4 bytes a character), redacted, written JSON
SEQUENCE_TIMEOUT = 120.0  # an exchange whose next part has not come by then is dropped (and reported)
GAPPED_REMEMBERED = 256  # exchange ids already reported as gaps (the proxy may report the same one again)
LIVE_COUNT_TTL = 2.0  # seconds the count of sandboxes with a live run is reused


def record_cost(items: int, envelope_bytes: int, content_bytes: int) -> int:
    """What an exchange may hold in the operator's memory, queued or recorded (module docstring)."""
    return ENVELOPE_COST_FACTOR * envelope_bytes + ITEM_COST * items + DECODE_FACTOR * content_bytes


@dataclass
class Reservation:
    """An admitted envelope's place in the recorder's queue (``admit``), until it is recorded or released.

    Part 0 of an exchange in several parts reserves the whole exchange (``cost``, a job slot); its later parts
    reserve nothing more (``cost`` 0).
    """

    request: RecordExchange
    header: tuple[object, ...]  # of the part as it arrived (before its times were clamped)
    run_id: str
    cost: int
    envelope_bytes: int = 0
    takes_slot: bool = True
    delivered: bool = False
    released: bool = False


@dataclass
class _Sequence:
    """The parts of one exchange received so far (``exchange_id``), kept until the last one arrives."""

    exchange_id: str
    header: tuple[object, ...]
    parts: int
    started: float
    held: list[tuple[Reservation, list[bytes]]]
    items: int = 0
    envelope_bytes: int = 0
    content_bytes: int = 0

    @property
    def next(self) -> int:
        return len(self.held)


def _header(request: RecordExchange) -> tuple[object, ...]:
    """What every part of one exchange must share, as the proxy sent it (its items, tool names and blobs are its
    own; review L-b: compared before any clamping)."""
    return (request.exchange_id, request.parts, request.totals, request.sandbox, request.session_id,
            request.harness, request.request_at, request.response_at, request.held,
            request.request.model_copy(update={"items": (), "tool_names": ""}))  # fmt: skip


def assemble(held: list[tuple[Reservation, list[bytes]]]) -> tuple[RecordExchange, list[bytes]]:
    """The parts of one exchange as one: their items in order, their blobs together (each part's blob indices
    shifted past the blobs of the parts before it). Already validated part by part; the whole may exceed the
    per-envelope bounds, so it is built without validating them again."""
    first = held[0][0].request
    request_items: list[ParsedItem] = []
    response_items: list[ParsedItem] = []
    response_model: str | None = None
    usage: TokenUsage | None = None
    blobs: list[bytes] = []
    for reservation, part_blobs in held:
        part = reservation.request
        offset = len(blobs)
        for items, source in ((request_items, part.request.items),
                              (response_items, part.response.items if part.response is not None else ())):  # fmt: skip
            for item in source:
                shifted = {field: value + offset for field in _CONTENT_FIELDS
                           if isinstance(value := getattr(item, field), int) and not isinstance(value, bool)}
                items.append(item.model_copy(update=shifted) if shifted else item)  # fmt: skip
        if part.response is not None:
            response_model = part.response.model
            usage = part.response.usage or usage  # the last part carries it
        blobs.extend(part_blobs)
    request = ParsedRequest.model_construct(**{**dict(first.request), "items": tuple(request_items)})
    response = (ParsedResponse.model_construct(model=response_model, items=tuple(response_items), usage=usage)
                if response_model is not None else None)  # fmt: skip
    whole = RecordExchange.model_construct(**{**dict(first), "request": request, "response": response, "part": 0,
                                              "parts": 1, "blobs": ()})  # fmt: skip
    return whole, blobs


_CONTENT_FIELDS = ("text", "input", "paths", "command", "spawn_prompt", "handback", "content", "result_text")
RATES: dict[type[BaseModel], int] = {  # per minute
    EmitEvent: 3000,
    CutOff: 600,
    AckCutoff: 6000,
    RecordExchange: 6000,
    RecordGap: 600,
    CredentialNotice: 60,
    RefreshChatGpt: 120,
    RefreshGoogle: 120,
    Hold: 600,
}


class OperatorRpc:
    def __init__(
        self,
        config: ControlPlaneConfig,
        supervisor: SessionSupervisor,
        http: Callable[[], aiohttp.ClientSession],
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._supervisor = supervisor
        self._http = http
        self._clock = clock
        self._forced_at: float | None = None
        self._refresh_lock = asyncio.Lock()
        self._google_forced_at: float | None = None
        self._google_lock = asyncio.Lock()
        self._rates = {kind: SlidingWindowRateLimiter(limit=limit) for kind, limit in RATES.items()}
        self._writes = asyncio.Semaphore(MAX_STORE_WRITES)
        self._queued_jobs: dict[str, int] = {}  # recorder jobs queued per started sandbox
        self._sandbox_bytes: dict[str, int] = {}  # charges of each sandbox's queued jobs
        self._sequences: dict[str, _Sequence] = {}  # per sandbox: the exchange whose parts are arriving
        self._gapped: deque[str] = deque(maxlen=GAPPED_REMEMBERED)
        self._tasks: set[asyncio.Task[None]] = set()  # gaps reported from the recorder thread's callbacks
        self._live_count: tuple[float, int] | None = None
        self.dropped_sequences = 0
        self.queued_bytes = 0  # charges of every queued recorder job

    async def handle(self, request: BaseModel, gone: asyncio.Event) -> BaseModel:
        sandbox = getattr(request, "sandbox", None)
        if sandbox is not None and not await self._started(sandbox):
            return RpcError(error="refused", detail="not a sandbox the operator started")
        limiter = self._rates.get(type(request))
        if limiter is not None and not await limiter.allow(sandbox or ""):  # per sandbox, after it is known
            return RpcError(error="refused", detail="rate limited")
        if isinstance(request, EmitEvent):
            async with self._writes:
                return await self._emit(request)
        if isinstance(request, CutOff):
            return await self._cut_off(request)
        if isinstance(request, AckCutoff):
            ack = request
            async with self._writes:
                await self._supervisor.store.run(lambda s: s.ack_cutoff(
                    ack.cutoff_id, side="sandbox_facing", streams_closed=ack.streams_closed, at=utc_now()))
            return Done()
        if isinstance(request, RecordGap):
            return await self._gap(request)
        if isinstance(request, CredentialNotice):
            notice = request
            async with self._writes:
                await self._supervisor.store.run(lambda s: record_notice(s, notice.provider, notice.credential))
            return Done()
        if isinstance(request, RefreshChatGpt):
            return await self._refresh(request)
        if isinstance(request, RefreshGoogle):
            return await self._refresh_google(request)
        if isinstance(request, Hold):
            return await self._hold(request, gone)
        return RpcError(error="invalid_request", detail="unknown method")

    async def _started(self, sandbox: str) -> bool:
        record = await self._supervisor.store.run(lambda s: s.get_sandbox(sandbox))
        return record is not None and record.definition is not None

    async def _cut_off(self, request: CutOff) -> BaseModel:
        sandbox = request.sandbox
        record = await self._supervisor.store.run(lambda s: s.get_sandbox(sandbox))
        if record is not None and record.access is AccessState.CUT_OFF:  # nothing runs: the proxy may unblock
            existing = await self._supervisor.store.run(lambda s: s.latest_cutoff_if_blocked(sandbox))
            return CutOffDone(cutoff_id=existing)
        # Enabled, or frozen already: a frozen sandbox gets this cause added and a new cutoff, so a Resume confirmed
        # or under way for the earlier freeze fails and the next confirmation names every cause.
        cutoff_id = await self._supervisor.proxy_cut_off(sandbox, rules=request.rules, session_id=request.session_id)
        return CutOffDone(cutoff_id=cutoff_id)

    async def _live_session(self, sandbox: str, session_id: str) -> bool:
        session = await self._supervisor.store.run(lambda s: s.get_session(session_id))
        return session is not None and session.sandbox == sandbox and session.live

    async def _emit(self, request: EmitEvent) -> BaseModel:
        redact = await self._supervisor.redactor(request.sandbox)
        await self._supervisor.events.emit(
            sandbox=request.sandbox, kind=request.kind, summary=request.summary, source=EventSource.PROXY,
            severity=request.severity, session_id=request.session_id, rule_name=request.rule_name,
            rule_action=request.rule_action, redact=redact, event_id=request.event_id,
            occurred_at=request.occurred_at,
        )  # fmt: skip
        return Done()

    async def admit(self, request: RecordExchange, envelope_size: int) -> Reservation | RpcError | Done:
        """Admit an envelope before its blobs are read: a started sandbox, its rate limit, a live session with the
        same harness, the next part of the exchange whose parts are arriving (within its declared totals), room in
        the queue and in the sandbox's share for the exchange's whole cost. Never waits. Raises ``RecordInvalid``
        for a part out of order, of another exchange or beyond its totals (that exchange is dropped)."""
        sandbox = request.sandbox
        await self._expire_sequences()
        header = _header(request)
        sequence = self._sequences.get(sandbox)
        if request.parts > 1 and request.part > 0:
            if sequence is None or sequence.next != request.part or sequence.header != header:
                if sequence is not None:
                    await self._drop_sequence(sandbox, "a part came out of order or did not match it")
                raise RecordInvalid("a part out of order, or of another exchange")
            assert request.totals is not None
            if (sequence.items + request.item_count > request.totals.items
                    or sequence.envelope_bytes + envelope_size > request.totals.envelope_bytes
                    or sequence.content_bytes + request.content_bytes() > request.totals.content_bytes):  # fmt: skip
                await self._drop_sequence(sandbox, "a part went beyond the totals it declared")
                raise RecordInvalid("a part beyond its exchange's declared totals")
        elif sequence is not None:
            await self._drop_sequence(sandbox, "a new exchange began before it was complete")
        if not await self._started(sandbox):
            return RpcError(error="refused", detail="not a sandbox the operator started")
        if not await self._rates[RecordExchange].allow(sandbox):
            return RpcError(error="refused", detail="rate limited")
        record = await self._supervisor.store.run(lambda s: s.get_sandbox(sandbox))
        if record is None or record.run_id is None or record.started_at is None:
            # No live run (the sandbox is shutting down, or its run just ended): nothing to record into; said in
            # the sandbox's feed, never silently (review 4), and in the run that just ended while it is not sealed
            # (final review). The proxy sends nothing more of it.
            runs = await self._supervisor.store.run(lambda s: s.list_runs(sandbox))
            ended = next((r.run_id for r in runs if r.ended_at is not None and r.seal_digest is None), None)
            await self.record_gap(sandbox, request.session_id, request.exchange_id, request.request_at,
                                  "the sandbox had no live run to record it into", source=EventSource.CONTROL_PLANE,
                                  run_id=ended)  # fmt: skip
            return Done()
        session = await self._supervisor.store.run(lambda s: s.get_session(request.session_id))
        if session is None or session.sandbox != sandbox or not session.live or session.harness is not request.harness:
            return RpcError(error="refused", detail="not a live session of this sandbox with this harness")
        exchange = _clamped(request, start=record.started_at, now=utc_now())
        if request.part > 0:  # reserved whole with part 0
            return Reservation(request=exchange, header=header, run_id=record.run_id, cost=0, takes_slot=False,
                               envelope_bytes=envelope_size)  # fmt: skip
        if request.totals is not None:
            totals = request.totals
            cost = record_cost(totals.items, totals.envelope_bytes, totals.content_bytes)
            if request.item_count > totals.items or envelope_size > totals.envelope_bytes \
                    or request.content_bytes() > totals.content_bytes:  # fmt: skip
                raise RecordInvalid("a part beyond its exchange's declared totals")
        else:
            cost = record_cost(request.item_count, envelope_size, request.content_bytes())
        if cost > RECORD_SHARE_BYTES:
            await self.record_gap(sandbox, request.session_id, request.exchange_id, request.request_at,
                                  f"too large to record ({cost // 2**20} MiB to hold, a sandbox may use "
                                  f"{RECORD_SHARE_BYTES // 2**20} MiB)", source=EventSource.CONTROL_PLANE)  # fmt: skip
            return RpcError(error="refused", detail="too large to record (reported as a gap)")
        jobs = self._queued_jobs.get(sandbox, 0)
        share = self._sandbox_bytes.get(sandbox, 0)
        # While others are recording too, one sandbox may hold its fair part of the budget (review 7); alone, half
        # of it. ``RECORD_SHARE_BYTES`` (half) is what an exchange may ever cost, so waiting always ends.
        fair = RECORD_QUEUE_BYTES // max(2, await self._live_sandboxes())
        if jobs >= RECORD_QUEUE_PER_SANDBOX or (share and share + cost > fair) or share + cost > RECORD_SHARE_BYTES \
                or self.queued_bytes + cost > RECORD_QUEUE_BYTES:  # fmt: skip
            return RpcError(error="unavailable", detail="the recorder is busy")  # never waits (review N1)
        self._queued_jobs[sandbox] = jobs + 1
        self._sandbox_bytes[sandbox] = share + cost
        self.queued_bytes += cost
        return Reservation(request=exchange, header=header, run_id=record.run_id, cost=cost,
                           envelope_bytes=envelope_size)

    def release(self, reservation: Reservation) -> None:
        if reservation.released:
            return
        reservation.released = True
        sandbox = reservation.request.sandbox
        self.queued_bytes -= reservation.cost
        self._sandbox_bytes[sandbox] = self._sandbox_bytes.get(sandbox, 0) - reservation.cost
        if reservation.takes_slot:
            self._queued_jobs[sandbox] -= 1
        sequence = self._sequences.get(sandbox)
        if not reservation.delivered and sequence is not None \
                and sequence.exchange_id == reservation.request.exchange_id:  # fmt: skip
            # its blobs were not what the envelope said: the exchange cannot be complete
            self._sequences.pop(sandbox)
            self.dropped_sequences += 1
            for held, _blobs in sequence.held:
                self.release(held)
            asyncio.get_running_loop().create_task(self.record_gap(
                sandbox, reservation.request.session_id, sequence.exchange_id, reservation.request.request_at,
                "a part of it failed", source=EventSource.CONTROL_PLANE))  # fmt: skip

    async def _drop_sequence(self, sandbox: str, why: str) -> None:
        sequence = self._sequences.pop(sandbox)
        self.dropped_sequences += 1
        for held, _blobs in sequence.held:
            self.release(held)
        first = sequence.held[0][0].request if sequence.held else None
        await self.record_gap(sandbox, first.session_id if first else None, sequence.exchange_id,
                              first.request_at if first else utc_now(),
                              f"dropped after {sequence.next} of {sequence.parts} parts: {why}",
                              source=EventSource.CONTROL_PLANE)  # fmt: skip

    async def _expire_sequences(self) -> None:
        now = self._clock()
        for sandbox, sequence in list(self._sequences.items()):
            if now - sequence.started > SEQUENCE_TIMEOUT:
                await self._drop_sequence(sandbox, "its next part never came")

    async def deliver(self, reservation: Reservation, blobs: list[bytes]) -> BaseModel:
        """Queue the admitted envelope and its checked blobs for the recorder, or keep it until the exchange's last
        part has come; the reservations end when the exchange was recorded, or at once when this fails (M2)."""
        reservation.delivered = True
        part = reservation.request
        held = [(reservation, blobs)]
        try:
            if part.parts > 1:
                if part.part == 0:
                    assert part.totals is not None
                    self._sequences[part.sandbox] = _Sequence(
                        exchange_id=part.exchange_id, header=reservation.header, parts=part.parts,
                        started=self._clock(), held=[],
                    )  # fmt: skip
                sequence = self._sequences[part.sandbox]
                sequence.held.append((reservation, blobs))
                sequence.items += part.item_count
                sequence.envelope_bytes += reservation.envelope_bytes
                sequence.content_bytes += part.content_bytes()
                if sequence.next < sequence.parts:
                    return Done()  # kept until the last part
                del self._sequences[part.sandbox]
                held = sequence.held
            exchange, all_blobs = assemble(held) if len(held) > 1 else (part, blobs)
            if exchange.response is not None:  # counted before (and whether or not) it is written into the run
                usage = exchange.response.usage
                calls = sum(1 for item in exchange.response.items if item.kind == "tool_call")
                await self._supervisor.count_usage(part.sandbox, reservation.run_id,
                                                   tokens=usage.counted if usage is not None else 0,
                                                   tool_calls=calls)  # fmt: skip
            redact = await self._supervisor.redactor(part.sandbox)
            loop = asyncio.get_running_loop()
            failure: list[str] = []

            def job(db: RunDb) -> None:
                try:
                    record_exchange(db, exchange, all_blobs, redact)
                except RunSealedError:
                    failure.append("its run was sealed before it could be written")
                    raise
                except BaseException:
                    failure.append("writing it into the run failed")
                    raise

            def done() -> None:
                for each, _blobs in held:
                    self.release(each)
                if failure:  # a late write is never only a log line (final review)
                    task = loop.create_task(self.record_gap(
                        exchange.sandbox, exchange.session_id, exchange.exchange_id, exchange.request_at, failure[0],
                        source=EventSource.CONTROL_PLANE))  # fmt: skip
                    self._tasks.add(task)
                    task.add_done_callback(self._tasks.discard)

            future = self._supervisor.recorder.submit(part.sandbox, reservation.run_id, job)
            future.add_done_callback(lambda _f: loop.call_soon_threadsafe(done))
            return Done()
        except BaseException:
            open_sequence = self._sequences.get(part.sandbox)
            if open_sequence is not None and open_sequence.exchange_id == part.exchange_id:
                del self._sequences[part.sandbox]
                held = open_sequence.held
            for each, _blobs in held:
                self.release(each)
            raise

    async def _live_sandboxes(self) -> int:
        """How many sandboxes have a live run (cached for ``LIVE_COUNT_TTL`` seconds)."""
        now = self._clock()
        if self._live_count is None or now - self._live_count[0] > LIVE_COUNT_TTL:
            records = await self._supervisor.store.run(lambda s: s.list_sandboxes())
            self._live_count = (now, sum(1 for r in records if r.run_id is not None))
        return self._live_count[1]

    async def record_gap(self, sandbox: str, session_id: str | None, exchange_id: str | None, request_at: datetime,
                         reason: str, *, source: EventSource, run_id: str | None = None) -> None:  # fmt: skip
        """An exchange that could not be recorded: a ``recording_gap`` event in the sandbox's feed, which the event
        pipeline also writes into its live run's timeline (review M1), or into *run_id* (an ended run not yet
        sealed). Reported once per exchange."""
        if exchange_id is not None:
            if exchange_id in self._gapped:
                return
            self._gapped.append(exchange_id)
        redact = await self._supervisor.redactor(sandbox)
        await self._supervisor.events.emit(
            sandbox=sandbox, kind=SecurityEventKind.RECORDING_GAP, source=source, session_id=session_id,
            summary=f"A model exchange (request at {request_at.isoformat()}) could not be recorded: {reason}",
            redact=redact, coalesce_key=re.sub(r"\d+", "#", reason)[:120], run_id=run_id,
        )  # fmt: skip

    async def _gap(self, request: RecordGap) -> BaseModel:
        sequence = self._sequences.get(request.sandbox)
        if sequence is not None and sequence.exchange_id == request.exchange_id:
            self._sequences.pop(request.sandbox)
            self.dropped_sequences += 1
            for held, _blobs in sequence.held:
                self.release(held)
        async with self._writes:
            await self.record_gap(request.sandbox, request.session_id, request.exchange_id, request.request_at,
                                  request.reason, source=EventSource.PROXY)  # fmt: skip
        return Done()

    async def malformed(self, detail: str) -> None:
        """The proxy sent invalid RPC frames (a healthy proxy never does): one critical event in every live
        sandbox's feed, since the proxy serves them all."""
        records = await self._supervisor.store.run(lambda s: s.list_sandboxes())
        live = [r.name for r in records if r.run_id is not None]
        logger.critical("the proxy sent malformed RPC traffic: %s", detail)
        for name in live:
            await self._supervisor.events.emit(sandbox=name, kind=SecurityEventKind.PROXY_MISBEHAVED,
                                               summary=f"The proxy sent malformed RPC traffic: {detail}")  # fmt: skip

    async def _refresh(self, request: RefreshChatGpt) -> BaseModel:
        async with self._refresh_lock:
            config = self._config
            try:
                login = ChatGptLogin.load(config.chatgpt_login_path, config.chatgpt, http=self._http(),
                                          publish_to=config.chatgpt_access_path)  # fmt: skip
            except ChatGptLoginError as exc:
                return RefreshDone(outcome="refused", reason=str(exc)[:500])
            if login is None:
                return RefreshDone(outcome="no_login")
            before = login.current.access_token
            if token_sha256(before) != request.used_sha256:
                return RefreshDone(outcome="current")  # already replaced: the proxy re-reads the file
            now = self._clock()
            if request.force:
                if self._forced_at is not None and now - self._forced_at < FORCED_REFRESH_INTERVAL:
                    return RefreshDone(outcome="current")
                self._forced_at = now
            try:
                tokens = await (login.refresh_after_unauthorized(before) if request.force else login.tokens())
            except ChatGptRefreshRefused as exc:
                await self._supervisor.store.run(
                    lambda s: record_notice(s, ModelProvider.OPENAI, ProviderCredential.CHATGPT_LOGIN)
                )
                return RefreshDone(outcome="refused", reason=str(exc)[:500])
            except ChatGptLoginError as exc:
                return RefreshDone(outcome="unreachable", reason=str(exc)[:500])
            return RefreshDone(outcome="refreshed" if tokens.access_token != before else "current")

    async def _refresh_google(self, request: RefreshGoogle) -> BaseModel:
        async with self._google_lock:
            config = self._config
            try:
                login = GoogleLogin.load(config.google_login_path, config.google_login, http=self._http(),
                                         publish_to=config.google_access_path)  # fmt: skip
            except GoogleLoginError as exc:
                return RefreshDone(outcome="refused", reason=str(exc)[:500])
            if login is None:
                return RefreshDone(outcome="no_login")
            before = login.current.access_token
            if token_sha256(before) != request.used_sha256:
                return RefreshDone(outcome="current")  # already replaced: the proxy re-reads the file
            now = self._clock()
            if request.force:
                if self._google_forced_at is not None and now - self._google_forced_at < FORCED_REFRESH_INTERVAL:
                    return RefreshDone(outcome="current")
                self._google_forced_at = now
            try:
                tokens = await (login.refresh_after_unauthorized(before) if request.force else login.tokens())
            except GoogleRefreshRefused as exc:
                await self._supervisor.store.run(
                    lambda s: record_notice(s, ModelProvider.GOOGLE, ProviderCredential.GOOGLE_SIGN_IN)
                )
                return RefreshDone(outcome="refused", reason=str(exc)[:500])
            except GoogleLoginError as exc:
                return RefreshDone(outcome="unreachable", reason=str(exc)[:500])
            return RefreshDone(outcome="refreshed" if tokens.access_token != before else "current")

    async def _hold(self, request: Hold, gone: asyncio.Event) -> BaseModel:
        store = self._supervisor.store
        if not await approvals.is_hold_enabled(store, request.operation.kind):
            return HoldDone(outcome="disabled")
        if not await self._live_session(request.sandbox, request.session_id):
            return HoldDone(outcome="refused", reason="not a live session of this sandbox")
        settings = self._config.approvals
        try:
            outcome, _request = await approvals.hold_for_decision(
                store=store, events=self._supervisor.events, registry=self._supervisor.registry,
                sandbox=request.sandbox, session_id=request.session_id, token_hash=None,
                operation=request.operation, ttl_seconds=settings.egress_ttl_seconds,
                poll_interval=settings.poll_interval_seconds, requester_gone=gone,
            )  # fmt: skip
        except StoreError as exc:  # cut off meanwhile, or too many pending approvals for this sandbox
            return HoldDone(outcome="refused", reason=str(exc)[:500])
        return HoldDone(outcome=_HOLD_OUTCOMES[outcome])


_HOLD_OUTCOMES: dict[approvals.HoldOutcome, Literal["approved", "denied", "expired", "canceled"]] = {
    approvals.HoldOutcome.APPROVED: "approved",
    approvals.HoldOutcome.DENIED: "denied",
    approvals.HoldOutcome.EXPIRED: "expired",
    approvals.HoldOutcome.CANCELED: "canceled",
}


def _clamped(exchange: RecordExchange, *, start: datetime, now: datetime) -> RecordExchange:
    """The exchange with its times inside the run: never before its start, never in the future (review L2)."""
    request_at = min(max(exchange.request_at, start), now)
    response_at = exchange.response_at
    if response_at is not None:
        response_at = min(max(response_at, request_at), now)
    return exchange.model_copy(update={"request_at": request_at, "response_at": response_at})
