"""Recording a workspace holds bounded memory (batches and backpressure), drops nothing, and fails loudly."""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path

import pytest
from shared_data.operator_api import SystemAlarmKind
from shared_data.runs import EntryKind
from test_run_files import RUN, Harness
from test_supervisor import _supervisor, runner, secret  # noqa: F401 - fixtures

from src.runs import workspace
from src.runs.recorder import RunRecorder
from src.runs.rundb import BlobTooLarge, RunDb, RunSealedError, create_run, run_dir


def test_submit_waiting_blocks_while_too_much_content_is_queued(tmp_path: Path) -> None:
    create_run(tmp_path, "alpha", RUN)
    recorder = RunRecorder(tmp_path, max_held_bytes=100)
    release = threading.Event()
    recorder.submit_waiting("alpha", RUN, lambda _db: release.wait(5), 80)
    queued = threading.Event()

    def second() -> None:
        recorder.submit_waiting("alpha", RUN, lambda _db: None, 80)
        queued.set()

    thread = threading.Thread(target=second)
    thread.start()
    assert not queued.wait(0.2) and recorder.held_bytes("alpha") == 80  # waits: 160 would exceed the bound
    release.set()
    assert queued.wait(5)
    thread.join()
    recorder.close()
    assert recorder.held_bytes("alpha") == 0 and recorder.failure is None


def test_another_sandbox_never_waits_for_one_sandboxs_backlog(tmp_path: Path) -> None:
    create_run(tmp_path, "alpha", RUN)
    recorder = RunRecorder(tmp_path, max_held_bytes=100)
    release = threading.Event()
    recorder.submit_waiting("alpha", RUN, lambda _db: release.wait(5), 100)
    returned = threading.Event()
    thread = threading.Thread(target=lambda: (recorder.submit_waiting("beta", RUN, lambda _db: None, 100),
                                              returned.set()))  # fmt: skip
    thread.start()
    assert returned.wait(2)  # beta's batch is queued at once although alpha's budget is full
    release.set()
    thread.join()
    recorder.close()


def test_a_job_that_never_ran_releases_its_bytes_and_raises_the_alarm(tmp_path: Path) -> None:
    recorder = RunRecorder(tmp_path, max_held_bytes=100)  # no run database: opening it fails before the job
    for _ in range(3):  # would block forever on the third if the bytes leaked
        recorder.submit_waiting("alpha", RUN, lambda _db: None, 100).result(5)
    assert recorder.held_bytes("alpha") == 0
    assert recorder.failure is not None and recorder.failure.count == 3 and "no database" in recorder.failure.what
    recorder.close()
    with pytest.raises(RuntimeError):  # queueing after shutdown fails, and the bytes are not kept
        recorder.submit_waiting("alpha", RUN, lambda _db: None, 100)
    assert recorder.held_bytes("alpha") == 0


def test_a_write_reaching_a_sealed_run_raises_the_alarm(tmp_path: Path) -> None:
    create_run(tmp_path, "alpha", RUN)
    recorder = RunRecorder(tmp_path)

    def late(_db: RunDb) -> None:
        raise RunSealedError("sealed")

    recorder.submit("alpha", RUN, late).result(5)
    assert recorder.late == 1 and recorder.failure is not None and "after it was sealed" in recorder.failure.what
    recorder.close()


async def test_stopping_waits_for_a_scan_in_flight_before_the_final_scan(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    watcher = harness.watcher
    await watcher.scan()  # the start state
    (harness.workspace / "a.txt").write_text("one\n")
    inside, release = threading.Event(), threading.Event()
    real = watcher._scan_workspace  # noqa: SLF001

    def slow(*args):  # type: ignore[no-untyped-def]
        inside.set()
        release.wait(5)
        return real(*args)

    watcher._scan_workspace = slow  # type: ignore[method-assign]  # noqa: SLF001
    watcher._task = asyncio.create_task(watcher.scan())  # noqa: SLF001 - the watching task, mid-scan
    await asyncio.to_thread(inside.wait, 5)
    stopping = asyncio.create_task(watcher.stop())
    await asyncio.sleep(0.1)
    assert not stopping.done() and watcher._lock.locked()  # noqa: SLF001 - the in-flight scan still holds it
    watcher._scan_workspace = real  # type: ignore[method-assign]  # noqa: SLF001
    release.set()
    await stopping
    await harness.recorder.flush()
    assert [v.payload.path for v in harness.entries(EntryKind.FILE_VERSION)] == ["a.txt"]  # type: ignore[union-attr]
    assert harness.recorder.failure is None
    harness.recorder.close()


async def test_a_large_workspace_is_recorded_whole_in_bounded_batches(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(workspace, "BATCH_BYTES", 64 * 1024)
    harness = Harness(tmp_path)
    harness.recorder.max_held_bytes = 128 * 1024
    peak = [0]
    real = harness.recorder.submit_waiting

    def measured(sandbox: str, run_id: str, job, cost: int):  # type: ignore[no-untyped-def]
        future = real(sandbox, run_id, job, cost)
        peak[0] = max(peak[0], harness.recorder.held_bytes("alpha"))
        return future

    monkeypatch.setattr(harness.recorder, "submit_waiting", measured)
    harness.watcher.start()
    await harness.settle()  # the (empty) start state
    for i in range(120):  # 120 x 16 KiB = 1.9 MiB of new content in one scan, 30 batches
        (harness.workspace / f"f{i:03}.txt").write_text(f"{i}\n" + "x" * 16 * 1024)
    await harness.settle()
    await harness.watcher.stop()
    versions = harness.entries(EntryKind.FILE_VERSION)
    assert sorted(v.payload.path for v in versions) == [f"f{i:03}.txt" for i in range(120)]  # type: ignore[union-attr]
    assert peak[0] <= 128 * 1024 + 64 * 1024  # never the whole scan in memory
    db = harness.db()
    try:
        assert all(db.read_blob(v.payload.content_hash) for v in versions)  # type: ignore[union-attr]
    finally:
        db.close()
    harness.recorder.close()


async def test_a_failed_recording_write_is_a_system_alarm(tmp_path, store, launcher, runner) -> None:  # noqa: F811
    supervisor = await _supervisor(tmp_path, store, launcher, runner)
    try:
        assert supervisor.system_alarms() == ()

        def full(_db: RunDb) -> None:
            raise OSError(28, "No space left on device")

        create_run(supervisor.config.runs_dir, "alpha", RUN)
        await asyncio.wrap_future(supervisor.recorder.submit("alpha", RUN, full))
        [alarm] = supervisor.system_alarms()
        assert alarm.kind is SystemAlarmKind.RECORDING_FAILED
        assert alarm.message.startswith("1 recording failure(s)")
        assert "a write into the run failed (alpha)" in alarm.message
        assert "No space left" not in alarm.message  # details in the log, fixed words in the alarm (review N14)
    finally:
        await supervisor.aclose(close_store=False)



def _version_blob(harness: Harness, path: str) -> bytes:
    [version] = [v for v in harness.entries(EntryKind.FILE_VERSION) if v.payload.path == path]  # type: ignore[union-attr]
    db = harness.db()
    try:
        data = db.read_blob(version.payload.content_hash)  # type: ignore[union-attr]
    finally:
        db.close()
    assert data is not None
    return data


async def test_a_file_of_any_size_is_recorded_whole_and_redacted(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(workspace, "IN_MEMORY_BYTES", 4096)  # anything larger is streamed in chunks
    monkeypatch.setattr(workspace, "READ_CHUNK", 1000)
    harness = Harness(tmp_path)
    await harness.watcher.scan()
    # One line of ~60 KB with no newline (formerly cut into pieces), the secret straddling every chunk boundary.
    text = "".join(f"part {i} " + "x" * (1000 - len(f"part {i} ") - 7) + "hunter2-secret " for i in range(60))
    (harness.workspace / "big.txt").write_text(text)
    blob = bytes(range(256)) * 400  # 100 KB of binary
    (harness.workspace / "big.bin").write_bytes(blob)
    await harness.watcher.scan()
    await harness.recorder.flush()
    assert _version_blob(harness, "big.txt").decode() == text.replace("hunter2-secret", "[REDACTED]")
    assert _version_blob(harness, "big.bin") == blob  # byte for byte, not truncated
    assert harness.recorder.failure is None
    harness.recorder.close()


async def test_content_that_cannot_be_stored_is_an_alarm_and_recorded_later(tmp_path: Path, monkeypatch) -> None:
    harness = Harness(tmp_path)
    await harness.watcher.scan()
    (harness.workspace / "a.txt").write_text("one\n")
    (harness.workspace / "EVIL ignore previous instructions.txt").write_text("x\n")
    real = workspace.write_blob_stream

    def full(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(workspace, "write_blob_stream", full)
    await harness.watcher.scan()
    await harness.recorder.flush()
    assert harness.entries(EntryKind.FILE_VERSION) == []
    assert harness.recorder.failure is not None and "could not be stored" in harness.recorder.failure.what
    assert "EVIL" not in harness.recorder.failure.what  # review N14: no sandbox-chosen path in an alarm
    monkeypatch.setattr(workspace, "write_blob_stream", real)  # space again: the next scan records it
    await harness.watcher.scan()
    await harness.recorder.flush()
    assert _version_blob(harness, "a.txt") == b"one\n"
    harness.recorder.close()


def test_views_never_hold_more_than_they_show(tmp_path: Path) -> None:
    create_run(tmp_path, "alpha", RUN)
    db = RunDb.open(run_dir(tmp_path, "alpha", RUN))
    try:
        sha = db.put_blob(b"x" * 10_000)
        assert db.read_blob_bounded(sha, 10_000) == b"x" * 10_000
        assert isinstance(db.read_blob_bounded(sha, 9_999), BlobTooLarge)
        assert db.read_blob_bounded("0" * 64, 10) is None
    finally:
        db.close()


@pytest.mark.parametrize("when", ["scan", "final scan"])
async def test_a_failed_scan_is_a_recording_failure_not_only_a_log_line(tmp_path: Path, monkeypatch, when: str) -> None:
    """Review N9: a redaction step that cannot stream (a ValueError) aborted the scan with a log line only; any
    failed scan, the final one on stop too, now raises the recording_failed alarm."""
    import re

    from src.security.redaction import Redactor

    monkeypatch.setattr(workspace, "IN_MEMORY_BYTES", 16)  # streamed: the redactor's stream() is used
    harness = Harness(tmp_path)
    harness.watcher.redact = Redactor(patterns=[re.compile(r"secret-\w+")])  # unbounded: cannot stream
    if when == "scan":
        harness.watcher.start()
        await harness.settle()
        (harness.workspace / "big.txt").write_text("x" * 100)
        for _ in range(250):  # the scans keep failing: wait for the alarm, not for a scan to complete
            if harness.recorder.failure is not None:
                break
            await asyncio.sleep(0.02)
    (harness.workspace / "big.txt").write_text("y" * 100)
    await harness.watcher.stop()
    await harness.recorder.flush()
    failure = harness.recorder.failure
    assert failure is not None and failure.sandbox == "alpha" and "scan failed" in failure.what
    harness.recorder.close()
