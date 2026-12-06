"""Faults of the control plane itself the operator must see (never security events), in the operator process.

Some alarms are read from their live signal when asked (a pending access-snapshot publish, failed recording
writes: ``SessionSupervisor.system_alarms``). The ones here are raised where a fault is caught and would
otherwise only be logged; each says when it clears:

- ``outcome_not_recorded``: a freeze could not be stored as the sandbox's requested outcome, so it is not
  retried after a restart. Cleared when a later request for that sandbox is stored.
- ``suspension_not_recorded``: a freeze reached the launcher but its suspension could not be stored, so the
  container may be frozen while the store says access is enabled (Start then needs a step-up: the launcher reports
  it frozen). Cleared when a later suspension of that sandbox is stored.
- ``freeze_timeout_unreadable``: a frozen sandbox's stored suspension (its deadline) cannot be read, so the freeze
  timeout cannot shut it down. Cleared when it can be read again (or the sandbox is no longer suspended).
- ``refreeze_unconfirmed``: a Resume thawed the container but could not lift the suspension, and the launcher did not
  confirm freezing it again: it may run with suspended tokens. Cleared when a freeze of that sandbox is confirmed.
- ``run_not_sealed``: a confirmed Shut down could not end and seal the sandbox's run. Kept until the control plane
  restarts (reconcile then ends the run).
"""

from __future__ import annotations

import threading

from shared_data.operator_api import SystemAlarm, SystemAlarmKind

from .clock import utc_now


class SystemAlarms:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: dict[tuple[SystemAlarmKind, str], SystemAlarm] = {}

    def raise_alarm(self, kind: SystemAlarmKind, sandbox: str, message: str) -> None:
        with self._lock:
            since = self._active[(kind, sandbox)].since if (kind, sandbox) in self._active else utc_now()
            self._active[(kind, sandbox)] = SystemAlarm(kind=kind, sandbox=sandbox, since=since, message=message[:512])

    def clear(self, kind: SystemAlarmKind, sandbox: str) -> None:
        with self._lock:
            self._active.pop((kind, sandbox), None)

    def active(self) -> tuple[SystemAlarm, ...]:
        with self._lock:
            return tuple(self._active[key] for key in sorted(self._active))
