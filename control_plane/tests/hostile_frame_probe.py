"""The operator's RPC server, alone in this process, for ``test_hostile_frames.py`` to measure.

``python tests/hostile_frame_probe.py <socket path> <state dir>`` starts a real ``RpcServer`` with the real
``OperatorRpc`` record sink (admission, the cost charged, part sequences, ``assemble``, the recorder writing a
run), a started sandbox ``alpha`` with a live Claude Code session ``session-0001`` and a live run, prints
``ready``, and then for every line ``measure`` on its stdin prints one JSON line: the growth of this process's peak
RSS since the previous line (MiB), the longest gap of a 2 ms event-loop ticker, and the recorder's state once
everything was written. The frames are built and sent by the test, in its own process, so nothing in this
process but the server's own work moves the peak.
"""

from __future__ import annotations

import asyncio
import json
import os
import resource
import sys
import time
from pathlib import Path
from typing import Any

from conftest import make_config, make_definition, seed_session
from shared_data.launcher import SandboxState

from src.clock import utc_now
from src.events import SecurityEventPipeline
from src.rpc.server import RpcServer
from src.rpc.service import OperatorRpc
from src.runs.recorder import RunRecorder
from src.runs.rundb import create_run
from src.security.secret_scanner import build_secret_policy
from src.store import AsyncStore

RUN = "r" * 32


class Supervisor:
    """What ``OperatorRpc`` uses of the supervisor, with the real store, recorder and event pipeline."""

    def __init__(self, store: AsyncStore, runs: Path, events_file: Path) -> None:
        self.store = store
        self.recorder = RunRecorder(runs, store)
        self.events = SecurityEventPipeline(store, events_file)
        self._redactor = build_secret_policy(project=()).redactor

    async def redactor(self, _sandbox: str) -> Any:
        return self._redactor


def peak_mib() -> float:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (2**20 if sys.platform == "darwin" else 1024)


async def main(socket_path: str, state: str) -> None:
    root = Path(state)
    config = make_config(root)
    store = await AsyncStore.open(root / "state.db", publish_to=root / "shared" / "access.db")
    definition = make_definition()
    await store.run(lambda s: s.record_sandbox_started("alpha", definition, definition_sha256="0" * 64,
                                                       state=SandboxState.RUNNING, at=utc_now(), run_id=RUN))
    create_run(root / "runs", "alpha", RUN)
    await seed_session(store, definition, started=False)
    supervisor = Supervisor(store, root / "runs", root / "events.jsonl")
    rpc = OperatorRpc(config, supervisor, lambda: None)  # type: ignore[arg-type]
    server = RpcServer(Path(socket_path), client_uid=os.getuid(), handler=rpc.handle, records=rpc,
                       on_malformed=rpc.malformed)  # fmt: skip
    await server.start()
    gaps: list[float] = []

    async def ticker() -> None:
        last = time.perf_counter()
        while True:
            await asyncio.sleep(0.002)
            now = time.perf_counter()
            gaps.append(now - last)
            last = now

    tick = asyncio.create_task(ticker())
    await asyncio.sleep(0.2)
    base = peak_mib()
    print("ready", flush=True)
    loop = asyncio.get_running_loop()
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line or line.strip() != "measure":
            break
        await supervisor.recorder.flush()
        for _ in range(200):
            if rpc.queued_bytes == 0:
                break
            await asyncio.sleep(0.01)
        events = await store.run(lambda s: s.security_events_after(0))
        peak = peak_mib()
        print(json.dumps({"rss_mib": round(peak - base, 1), "max_gap": round(max(gaps), 4),
                          "queued_bytes": rpc.queued_bytes, "invalid_frames": server.invalid_frames,
                          "gaps": [e.summary for _seq, e in events if e.kind.value == "recording_gap"]}),
              flush=True)  # fmt: skip
        base, gaps[:] = peak, []
    tick.cancel()
    await server.close()
    await store.close()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2]))
