"""The git worker container's process: ``python -m src.workspace_files.gitlog_service`` (``--help``).

Reading a repository with dulwich parses sandbox-written data, so it runs in a container of its own (roadmap
step 4c) under its own uid, with no network, no state directory, no credentials and no secret: it mounts the
operator's job directory read-only and its own socket directory. Per connection (``shared_data/git_worker.py``):

1. The peer's uid must be the operator's (``--client-uid``); anything else is closed.
2. One ``GitLogRequest`` line names a job; its copy is ``<jobs>/<job>/repo.git``, the commits the run
   knows are in ``<jobs>/<job>/known``, where to walk from in ``<jobs>/<job>/start`` and what it already
   received in ``<jobs>/<job>/staged``, all made by the
   operator (``gitlog.py``: only HEAD, refs and objects, refs validated, a minimal config).
3. ``gitlog_worker.py`` reads it in a subprocess with memory, CPU and wall-clock limits (it fails rather than
   run without them), so a hostile repository can only make the log unavailable (or, at worst, take over this
   container, which can reach nothing).
4. Its ``GitLogLine`` lines (each at most ``GIT_LINE_MAX_BYTES``) are checked strictly and passed on as they
   come, ending with ``done`` or ``error``; a worker that dies, is killed by a limit or runs out of time ends
   the stream with an ``error`` that says which.

At most ``MAX_CONCURRENT`` jobs run at once. Standard library and the contracts only.
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from pydantic import TypeAdapter, ValidationError
from shared_data.git_worker import (
    GIT_LINE_MAX_BYTES,
    GitLogDone,
    GitLogFailed,
    GitLogLine,
    GitLogRequest,
)

from ..rpc.framing import peer_uid

logger = logging.getLogger("src.workspace_files.gitlog_service")

WORKER = Path(__file__).with_name("gitlog_worker.py")
WORKER_MEMORY_MIB = 1024
MAX_CONCURRENT = 4
REQUEST_MAX_BYTES = 4096
READ_TIMEOUT = 5.0


LINE_ADAPTER: TypeAdapter[GitLogLine] = TypeAdapter(GitLogLine)


def _failed(why: str) -> bytes:
    return GitLogFailed(type="error", error=why).model_dump_json().encode() + b"\n"


def _ended(proc: subprocess.Popen[bytes], *, timed_out: bool) -> str:
    """Why the worker process ended before its last line, from its exit status."""
    status = proc.wait()
    if timed_out:
        return "reading the repository timed out"
    if status == -signal.SIGXCPU:
        return "reading the repository needed more CPU time than the git worker allows"
    if status < 0:
        return f"the git worker process was killed by signal {-status} (out of memory?)"
    return f"the git worker process ended without finishing (exit status {status})"


def run_job(jobs_dir: Path, request: GitLogRequest, send: Callable[[bytes], None]) -> None:
    """Read one job's commits with the worker and *send* every checked line, ending with ``done`` or ``error``."""
    job = jobs_dir / request.job
    repo, known, start, staged = job / "repo.git", job / "known", job / "start", job / "staged"
    try:
        lists = all(stat.S_ISREG(os.lstat(path).st_mode) for path in (known, start, staged))
        if not stat.S_ISDIR(os.lstat(repo).st_mode) or not lists:
            send(_failed("the job has no repository copy"))
            return
    except OSError:
        send(_failed("the job has no repository copy"))
        return
    deadline = time.monotonic() + request.timeout_seconds
    proc = subprocess.Popen(
        [sys.executable, "-I", str(WORKER), str(repo), str(known), str(start), str(staged),
         "new" if request.new else "head",
         str(WORKER_MEMORY_MIB), str(request.timeout_seconds)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=str(repo),
        env={"PATH": "/usr/bin:/bin", "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1"},
    )  # fmt: skip
    timer = threading.Timer(request.timeout_seconds, proc.kill)  # the wall-clock limit of the whole job
    timer.start()
    try:
        assert proc.stdout is not None
        while True:
            line = proc.stdout.readline(GIT_LINE_MAX_BYTES + 1)
            if len(line) > GIT_LINE_MAX_BYTES:
                send(_failed(f"the git worker wrote a line over {GIT_LINE_MAX_BYTES} bytes"))
                return
            if not line.endswith(b"\n"):  # nothing more, or cut off: the process ended or was killed
                send(_failed(_ended(proc, timed_out=time.monotonic() >= deadline)))
                return
            try:
                parsed = LINE_ADAPTER.validate_json(line)
            except ValidationError:
                send(_failed("the repository holds a commit that cannot be shown"))
                return
            send(parsed.model_dump_json().encode() + b"\n")
            if isinstance(parsed, (GitLogDone, GitLogFailed)):
                return
    finally:
        timer.cancel()
        proc.kill()
        proc.wait()


class GitlogService:
    def __init__(self, socket_path: Path, jobs_dir: Path, *, client_uid: int) -> None:
        self.socket_path = socket_path
        self.jobs_dir = jobs_dir
        self.client_uid = client_uid
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        self._sock: socket.socket | None = None

    def bind(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            if not stat.S_ISSOCK(os.lstat(self.socket_path).st_mode):
                raise RuntimeError(f"{self.socket_path} exists and is not a socket")
            self.socket_path.unlink()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o660)
        sock.listen(16)
        self._sock = sock

    def serve_forever(self) -> None:
        assert self._sock is not None
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return  # closed
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self) -> None:
        if self._sock is not None:
            with contextlib.suppress(OSError):  # wakes an accept() in serve_forever (on Linux close alone does not)
                self._sock.shutdown(socket.SHUT_RDWR)
            self._sock.close()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            if peer_uid(conn) != self.client_uid:
                logger.warning("refused a connection that is not from the operator's uid %d", self.client_uid)
                return
            conn.settimeout(READ_TIMEOUT)
            try:
                line = conn.makefile("rb").readline(REQUEST_MAX_BYTES + 1)
                request = GitLogRequest.model_validate_json(line)
            except (OSError, ValidationError, ValueError):
                with contextlib.suppress(OSError):
                    conn.sendall(_failed("invalid request"))
                return
            conn.settimeout(None)
            with contextlib.suppress(OSError), self._slots:
                run_job(self.jobs_dir, request, conn.sendall)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.workspace_files.gitlog_service")
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--jobs", type=Path, required=True)
    parser.add_argument("--client-uid", type=int, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    service = GitlogService(args.socket, args.jobs, client_uid=args.client_uid)
    service.bind()
    logger.info("git worker listening on %s (operator uid %d only)", args.socket, args.client_uid)
    service.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
