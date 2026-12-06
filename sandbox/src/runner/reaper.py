"""Child reaping that works whether or not the runner is PID 1.

The launcher runs the container with ``--init`` (docker-init is PID 1 and
reaps orphans), but the image does not depend on it: without an init the
runner is PID 1 and must reap every orphan that reparents to it (processes
that left a session's process group, double-forked daemons). asyncio's child
watcher would only reap the pids it started, so the runner uses its own.

One SIGCHLD handler per event loop reaps all exited children with
``waitpid(-1, WNOHANG)``. Exit statuses of registered pids (the harness
launches) are delivered to their futures, in ``subprocess`` convention
(negative for a signal); everything else is an orphan and is just reaped. A
pid must be registered in the same synchronous step that spawned it, before
the loop can run the handler, so no status is ever lost.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import weakref

logger = logging.getLogger(__name__)


class ChildReaper:
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._waiters: dict[int, asyncio.Future[int]] = {}
        loop.add_signal_handler(signal.SIGCHLD, self.reap)

    def register(self, pid: int) -> asyncio.Future[int]:
        future: asyncio.Future[int] = self._loop.create_future()
        self._waiters[pid] = future
        self._loop.call_soon(self.reap)  # in case it already exited
        return future

    def reap(self) -> None:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            except InterruptedError:
                continue
            if pid == 0:
                return
            returncode = os.waitstatus_to_exitcode(status)
            future = self._waiters.pop(pid, None)
            if future is None:
                logger.debug("reaped orphan %d (status %d)", pid, returncode)
            elif not future.done():
                future.set_result(returncode)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._loop.remove_signal_handler(signal.SIGCHLD)
        for future in self._waiters.values():
            future.cancel()
        self._waiters.clear()


_REAPERS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, ChildReaper] = weakref.WeakKeyDictionary()


def get_reaper() -> ChildReaper:
    """The reaper for the running loop (created on first use; the loop must run in the main thread)."""
    loop = asyncio.get_running_loop()
    reaper = _REAPERS.get(loop)
    if reaper is None:
        reaper = _REAPERS[loop] = ChildReaper(loop)
    return reaper
