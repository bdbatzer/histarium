"""Fan-out of hook events to ``/events`` subscribers, with a bounded replay backlog.

Why a WebSocket and not SSE: the control plane already speaks WebSocket to the
runner for terminals, so one client stack, one auth path and one framing rule
(one JSON object per text frame, parsed with ``parse_runner_message``) cover
both; WebSocket also gives ping/pong liveness and an explicit close code (1013)
for the slow-consumer case, which SSE has no way to express.
"""

from __future__ import annotations

from collections import deque

from shared_data.sessions import RUNNER_MAX_MESSAGE_BYTES, HookEventReport

from .streams import Outbox


class EventHub:
    def __init__(self, *, backlog: int, subscriber_buffer: int) -> None:
        self._backlog: deque[str] = deque(maxlen=backlog)
        self._subscriber_buffer = subscriber_buffer
        self._subscribers: set[Outbox] = set()

    def publish(self, report: HookEventReport) -> None:
        text = report.model_dump_json()
        if len(text.encode("utf-8")) > RUNNER_MAX_MESSAGE_BYTES:
            text = report.model_copy(update={"payload": {}}).model_dump_json()
        self._backlog.append(text)
        for outbox in self._subscribers:
            outbox.push(text)

    def subscribe(self) -> Outbox:
        """A new subscriber, primed with the backlog (the receiver drops duplicates by ``seq``)."""
        outbox = Outbox(self._subscriber_buffer + len(self._backlog), count_items=True)
        for text in self._backlog:
            outbox.push(text)
        self._subscribers.add(outbox)
        return outbox

    def unsubscribe(self, outbox: Outbox) -> None:
        self._subscribers.discard(outbox)

    def close(self) -> None:
        for outbox in self._subscribers:
            outbox.finish()
