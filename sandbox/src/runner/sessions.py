"""Session lifecycle: per-session directories, the PTY, the caged harness process, output fan-out and stop.

One ``Session`` per harness process. Starting a session:

1. create ``<sessions_root>/<id>/`` (0700, runner-only) with ``home/`` and
   ``tmp/`` (the harness's HOME and TMPDIR) and the hook socket ``hook.sock``;
2. let the harness adapter write its config into ``home/``; when the sandbox
   has persistent harness state (``config.harness_state``, mounted by the
   launcher), ``<harness_state>/<harness>/`` is made (never following a
   link) and handed to the adapter, and the cage grants it read-write;
3. open a PTY and start the cage launcher (``cage.py``) on it in a new session,
   passing the grants on its command line and the harness environment over a
   pipe; the cage takes the PTY as controlling terminal, applies Landlock and
   execs the harness, or reports a failure byte on a status pipe (fail closed:
   the start command then answers ``launch_failed``).

The harness environment is built from scratch: ``PATH``, ``HOME``, ``TMPDIR``,
``TERM``, ``SHELL``, ``LANG``/``TZ`` from ``SessionEnv``, plus the adapter's
proxy base URL, session token and fixed switches. Nothing from the runner's
environment (in particular its secret) is passed on.

Output is read continuously into a bounded scrollback and fanned out to each
attached terminal client through its own bounded ``Outbox``; a slow client is
disconnected (1013), never allowed to grow memory or stall the harness.

Interrupt types the harness's own interrupt key into the PTY (``HarnessAdapter.interrupt_key``;
Claude Code: Esc), exactly what pressing that key in a terminal does. A raw-mode TUI reads Ctrl-C as
a byte, not a signal, and Claude Code exits on a real SIGINT, so a signal would end the session
instead of stopping the turn. Only a harness without a defined key gets SIGINT to the PTY's
foreground process group (what Ctrl-C does for a program in cooked mode). Stop sends SIGHUP
and SIGTERM to the session's process groups, then SIGKILL after the grace
period. When the harness exits, whatever is left in its process group (and, on
Linux, in its PTY session) is killed, the exit status is sent as an ``exited``
frame, and the session directory is deleted. These are conveniences: a process
that calls ``setsid`` leaves the PTY session and survives them. The security
stop is the launcher's freeze or kill of the whole sandbox.
"""

from __future__ import annotations

import asyncio
import contextlib
import enum
import errno
import fcntl
import json
import logging
import os
import shutil
import signal
import struct
import sys
import termios
from collections import OrderedDict
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from shared_data.common import Harness
from shared_data.sessions import (
    TERMINAL_MAX_BINARY_FRAME_BYTES,
    HookEventReport,
    InterruptSession,
    RunnerError,
    RunnerReply,
    RunnerSessionInfo,
    RunnerSessionList,
    RunnerSessionState,
    StartSession,
    StopSession,
    TerminalExited,
)

from .adapters import HarnessAdapter, SessionPaths, build_adapters
from .adapters.antigravity import ca_bundle_path
from .adapters.base import ensure_private_dir
from .cage import STATUS_MESSAGES
from .config import RunnerConfig
from .events import EventHub
from .hooks import HookEndpoint, parse_hook_message, proc_stat
from .osc7501 import Osc7501Parser
from .reaper import get_reaper
from .streams import Outbox
from .userinfo_ca import CaUnavailable, fetch_ca, write_bundle

logger = logging.getLogger(__name__)

SYSTEM_PATH = ("/usr/local/bin", "/usr/bin", "/bin")
HARNESS_SHELL = "/bin/bash"


class SessionState(enum.Enum):
    STARTING = "starting"
    RUNNING = "running"
    EXITED = "exited"


class LaunchError(Exception):
    def __init__(self, error: RunnerError, detail: str) -> None:
        super().__init__(detail)
        self.error = error


FORWARD_PROXY_EXEMPT = "control-plane,localhost,127.0.0.1,::1"


def build_harness_env(
    adapter: HarnessAdapter, command: StartSession, paths: SessionPaths, config: RunnerConfig
) -> dict[str, str]:
    """The complete harness environment. Built from constants and validated inputs only."""
    env = {
        "PATH": ":".join([*(str(p) for p in adapter.install.bin_dirs), *SYSTEM_PATH]),
        "HOME": str(paths.home),
        "TMPDIR": str(paths.tmp),
        "TERM": config.terminal_term,
        "SHELL": HARNESS_SHELL,
        "LANG": command.env.lang or config.default_lang,
    }
    if command.env.tz:
        env["TZ"] = command.env.tz
    token = command.session_token.get_secret_value()
    # Non-model egress goes through the control plane's CONNECT proxy, authenticated by the session
    # token (Basic, token as password). The control plane itself is never proxied.
    parts = urlsplit(config.forward_proxy_url)
    proxy = f"{parts.scheme}://histarium:{token}@{parts.netloc}"
    env.update(
        {"HTTPS_PROXY": proxy, "https_proxy": proxy, "NO_PROXY": FORWARD_PROXY_EXEMPT, "no_proxy": FORWARD_PROXY_EXEMPT}
    )
    # git (libcurl) otherwise opens every proxied connection without credentials to learn the auth scheme
    # (CURLAUTH_ANY), which the proxy refuses with 407 and records as a rejected credential; send Basic at once.
    env["GIT_HTTP_PROXY_AUTHMETHOD"] = "basic"
    if config.git_identity is not None:  # the project's identity (sandbox.yaml); .git/config is read-only
        identity = config.git_identity
        env.update({"GIT_AUTHOR_NAME": identity.name, "GIT_AUTHOR_EMAIL": identity.email,
                    "GIT_COMMITTER_NAME": identity.name, "GIT_COMMITTER_EMAIL": identity.email})  # fmt: skip
    env.update(adapter.environment(session_token=token, paths=paths))
    return env


def force_rmtree(path: Path) -> None:
    """Delete *path* even if the harness made parts of it unwritable. Never follows symlinks."""

    def _retry(function: Callable[..., object], failed: str, _exc: BaseException) -> None:
        with contextlib.suppress(OSError):
            os.chmod(os.path.dirname(failed), 0o700)
            if os.path.isdir(failed) and not os.path.islink(failed):
                os.chmod(failed, 0o700)
            function(failed)

    if path.is_symlink() or not path.exists():
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        return
    shutil.rmtree(path, onexc=_retry)


def _session_members(session_leader: int) -> list[int]:
    """Linux: every process whose session id is *session_leader* (processes that left the process group)."""
    if sys.platform != "linux":
        return []
    members = []
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            stat = proc_stat(int(entry))
            if stat is not None and stat[2] == session_leader:
                members.append(int(entry))
    return members


class Session:
    def __init__(
        self, *, session_id: str, harness: Harness, paths: SessionPaths, config: RunnerConfig, hub: EventHub
    ) -> None:
        self.session_id = session_id
        self.harness = harness
        self.paths = paths
        self.config = config
        self.hub = hub
        self.state = SessionState.STARTING
        self.started_at = datetime.now(timezone.utc)
        self.exit_code: int | None = None
        self.exit_signal: int | None = None
        self.exited = asyncio.Event()
        self.pid: int | None = None  # the cage, then (after execve) the harness; also its pgid and sid
        self._exit_status: asyncio.Future[int] | None = None
        self.master_fd: int | None = None
        self.scrollback = bytearray()
        self.clients: set[Outbox] = set()
        self._eof = asyncio.Event()
        self._seq = 0
        self._hooks: HookEndpoint | None = None
        self.state_dir: Path | None = None  # persistent harness state granted to the cage, if any
        self.interrupt_key: bytes | None = None  # the adapter's interrupt key, set at launch
        self._osc: Osc7501Parser | None = None  # the harness's OSC 7501 status (Antigravity), set at launch
        self._waiter: asyncio.Task[None] | None = None
        self._stopper: asyncio.Task[None] | None = None

    # -- launch -------------------------------------------------------------

    async def launch(self, adapter: HarnessAdapter, command: StartSession) -> None:
        config = self.config
        self.interrupt_key = adapter.interrupt_key
        if not config.workspace.is_dir():
            raise LaunchError(RunnerError.LAUNCH_FAILED, "workspace is missing")
        try:
            self.paths.root.mkdir(mode=0o700)
            self.paths.home.mkdir(mode=0o700)
            self.paths.tmp.mkdir(mode=0o700)
            if config.harness_state.is_dir():
                self.state_dir = ensure_private_dir(config.harness_state, adapter.harness.value)
            adapter.write_config(
                self.paths,
                hook_helper=config.hook_helper,
                workspace=config.workspace,
                mcp_tools=config.mcp_tools,
                state_dir=self.state_dir,
                session_token=command.session_token.get_secret_value(),
            )
        except OSError as exc:
            raise LaunchError(RunnerError.LAUNCH_FAILED, f"cannot create session directories ({exc})") from exc
        if adapter.trusts_userinfo_ca:  # Antigravity's token check is answered by the proxy under its own CA
            try:
                pem = await fetch_ca(config.forward_proxy_url, command.session_token.get_secret_value())
                await asyncio.to_thread(write_bundle, ca_bundle_path(self.paths), config.system_ca_bundle, pem)
            except (CaUnavailable, OSError) as exc:
                raise LaunchError(RunnerError.LAUNCH_FAILED, str(exc)) from None
        if adapter.reads_osc7501:
            self._osc = Osc7501Parser()

        if adapter.has_status_hooks:
            self._hooks = HookEndpoint(
                path=self.paths.hook_socket,
                session_id=self.session_id,
                session_leader=lambda: self.pid,
                emit=self.emit_hook,
            )
            try:
                await self._hooks.start()
            except OSError as exc:
                raise LaunchError(RunnerError.LAUNCH_FAILED, f"cannot open the hook socket ({exc})") from exc

        env = build_harness_env(adapter, command, self.paths, config)
        master, slave = os.openpty()
        env_read, env_write = os.pipe()
        status_read, status_write = os.pipe()
        argv = self._cage_argv(adapter, env_fd=env_read, status_fd=status_write, resume=command.resume)
        try:
            _set_winsize(master, command.cols, command.rows)
            os.set_blocking(master, False)
            payload = json.dumps(env).encode()
            if len(payload) > 8 * 1024:  # fits one pipe buffer on every platform, so the write cannot block
                raise LaunchError(RunnerError.LAUNCH_FAILED, "harness environment too large")
            os.write(env_write, payload)
            os.close(env_write)
            env_write = -1
            self.pid, self._exit_status = _spawn(argv, tty=slave, pass_fds=(env_read, status_write))
        except LaunchError:
            os.close(master)
            os.close(status_read)
            raise
        except OSError as exc:
            os.close(master)
            os.close(status_read)
            raise LaunchError(RunnerError.LAUNCH_FAILED, f"cannot start the cage ({exc})") from exc
        finally:
            for fd in (slave, env_read, env_write, status_write):
                if fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(fd)
        self.master_fd = master

        try:
            status = await asyncio.wait_for(_read_to_eof(status_read), config.launch_timeout_seconds)
        except asyncio.TimeoutError:
            status = b"timeout"
        finally:
            os.close(status_read)
        if status:
            reason = STATUS_MESSAGES.get(status[:1], "the cage did not report") if status != b"timeout" else "timed out"
            logger.error("session %s: cage refused to launch: %s", self.session_id, reason)
            self._signal_all(signal.SIGKILL)
            assert self._exit_status is not None
            await self._exit_status
            self._close_master()
            raise LaunchError(RunnerError.LAUNCH_FAILED, "the cage refused to launch the harness")

        self.state = SessionState.RUNNING
        asyncio.get_running_loop().add_reader(master, self._on_readable)
        self._waiter = asyncio.create_task(self._wait_for_exit(), name=f"session-{self.session_id}")
        logger.info("session %s: started %s (pid %s)", self.session_id, self.harness.value, self.pid)

    def _cage_argv(self, adapter: HarnessAdapter, *, env_fd: int, status_fd: int, resume: bool) -> list[str]:
        config = self.config
        argv = [*config.cage_command, "--cwd", str(config.workspace), "--env-fd", str(env_fd)]
        argv += ["--status-fd", str(status_fd)]
        for path in (config.workspace, self.paths.home, self.paths.tmp):
            argv += ["--rw", str(path)]
        if self.state_dir is not None:
            argv += ["--rw", str(self.state_dir)]
        read_only = [config.attachments] if config.attachments.exists() else []
        read_only += list(adapter.install.read_only_paths)
        for path in read_only:
            argv += ["--ro", str(path)]
        return [*argv, "--", *adapter.argv(resume=resume)]

    # -- hooks --------------------------------------------------------------

    def emit_hook(self, raw: bytes) -> HookEventReport | None:
        if self.state is not SessionState.RUNNING:
            return None
        report = parse_hook_message(raw, session_id=self.session_id, seq=self._seq)
        if report is None:
            return None
        self._seq += 1
        self.hub.publish(report)
        return report

    # -- terminal -----------------------------------------------------------

    def _on_readable(self) -> None:
        assert self.master_fd is not None
        try:
            data = os.read(self.master_fd, TERMINAL_MAX_BINARY_FRAME_BYTES)
        except BlockingIOError:
            return
        except OSError as exc:  # EIO: every slave fd is closed
            if exc.errno != errno.EIO:
                logger.debug("session %s: pty read failed: %s", self.session_id, exc)
            data = b""
        if not data:
            asyncio.get_running_loop().remove_reader(self.master_fd)
            self._eof.set()
            return
        if self._osc is not None:
            for message in self._osc.feed(data):
                self.emit_hook(message)
        self.scrollback += data
        overflow = len(self.scrollback) - self.config.scrollback_bytes
        if overflow > 0:
            del self.scrollback[:overflow]
        for client in self.clients:
            client.push(data)

    def attach(self) -> Outbox:
        """A new terminal client: scrollback replay first, then live output (and ``exited`` if over)."""
        outbox = Outbox(self.config.terminal_client_buffer_bytes + len(self.scrollback))
        snapshot = bytes(self.scrollback)
        for start in range(0, len(snapshot), TERMINAL_MAX_BINARY_FRAME_BYTES):
            outbox.push(snapshot[start : start + TERMINAL_MAX_BINARY_FRAME_BYTES])
        if self.state is SessionState.EXITED:
            outbox.push(self._exited_frame())
            outbox.finish()
        else:
            self.clients.add(outbox)
        return outbox

    def detach(self, outbox: Outbox) -> None:
        self.clients.discard(outbox)

    async def write_input(self, data: bytes) -> None:
        view = memoryview(data)
        loop = asyncio.get_running_loop()
        while view:
            fd = self.master_fd
            if fd is None or self.state is SessionState.EXITED:
                return
            try:
                written = os.write(fd, view)
                view = view[written:]
                continue
            except BlockingIOError:
                pass
            except OSError:
                return
            ready = loop.create_future()
            loop.add_writer(fd, _resolver(ready))
            try:
                await asyncio.wait_for(ready, 0.5)
            except asyncio.TimeoutError:
                pass
            finally:
                if self.master_fd == fd:
                    loop.remove_writer(fd)

    def resize(self, cols: int, rows: int) -> None:
        """Set the PTY size; the same size again still means "redraw at this size": SIGWINCH without a change.

        The kernel sends SIGWINCH only when the size changes. A harness that read the size before it listened for
        SIGWINCH (Claude Code while it starts) misses a change made meanwhile and keeps drawing at the start size,
        so the terminal client sends its size again once the harness has drawn, and that must reach it.
        """
        if self.master_fd is None or self.state is not SessionState.RUNNING:
            return
        if _get_winsize(self.master_fd) != (cols, rows):
            _set_winsize(self.master_fd, cols, rows)
            return
        target = self._foreground_group()
        if target is not None:
            self._deliver(os.killpg, target, signal.SIGWINCH)

    # -- signals ------------------------------------------------------------

    async def interrupt(self) -> None:
        """Type the harness's interrupt key; SIGINT to the foreground group only if it has none."""
        if self.interrupt_key:
            await self.write_input(self.interrupt_key)
            return
        target = self._foreground_group()
        if target is not None:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(target, signal.SIGINT)

    def _foreground_group(self) -> int | None:
        if self.master_fd is not None:
            with contextlib.suppress(OSError):
                group = os.tcgetpgrp(self.master_fd)
                if group > 0:
                    return group
        return self.pid

    def _signal_all(self, sig: signal.Signals) -> None:
        """Signal the harness's process group, the PTY's foreground group and (Linux) the whole PTY session."""
        leader = self.pid
        if leader is None:
            return
        groups = {leader}
        foreground = self._foreground_group()
        if foreground is not None:
            groups.add(foreground)
        for group in groups:
            self._deliver(os.killpg, group, sig)
        for pid in _session_members(leader):
            self._deliver(os.kill, pid, sig)

    def _deliver(self, send: Callable[[int, int], None], target: int, sig: signal.Signals) -> None:
        """Send *sig*; a vanished target is fine, a refused one is logged (an LSM such as AppArmor may block it)."""
        try:
            send(target, sig)
        except ProcessLookupError:
            pass
        except PermissionError as exc:
            logger.warning("session %s: %s to %d refused (%s)", self.session_id, sig.name, target, exc)

    def request_stop(self) -> None:
        if self._stopper is None and self.state is not SessionState.EXITED:
            self._stopper = asyncio.create_task(self._stop())

    async def _stop(self) -> None:
        self._signal_all(signal.SIGHUP)
        self._signal_all(signal.SIGTERM)
        try:
            await asyncio.wait_for(self.exited.wait(), self.config.stop_grace_seconds)
        except asyncio.TimeoutError:
            logger.info("session %s: did not exit after SIGTERM; killing", self.session_id)
            self._signal_all(signal.SIGKILL)

    # -- exit ---------------------------------------------------------------

    async def _wait_for_exit(self) -> None:
        assert self._exit_status is not None
        returncode = await self._exit_status
        if returncode < 0:
            self.exit_signal = min(-returncode, 64)
        else:
            self.exit_code = min(returncode, 255)
        try:
            await self._finish()
        finally:
            if not self.exited.is_set():  # _finish failed part-way; never leave waiters hanging
                self.state = SessionState.EXITED
                self.exited.set()

    async def _finish(self) -> None:
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(self._eof.wait(), self.config.exit_drain_seconds)
        # The session is over: nothing it started may outlive it inside the PTY session.
        self._signal_all(signal.SIGKILL)
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(self._eof.wait(), 0.5)
        self._close_master()
        if self._hooks is not None:
            await self._hooks.close()
        try:
            await asyncio.to_thread(force_rmtree, self.paths.root)
        except OSError as exc:
            logger.warning("session %s: could not remove session directory: %s", self.session_id, exc)

        # Report the exit only once the session's processes and directories are gone.
        self.state = SessionState.EXITED
        frame = self._exited_frame()
        for client in self.clients:
            client.push(frame)
            client.finish()
        self.clients.clear()
        self.exited.set()
        logger.info("session %s: exited (code %s, signal %s)", self.session_id, self.exit_code, self.exit_signal)

    def _close_master(self) -> None:
        if self.master_fd is None:
            return
        loop = asyncio.get_running_loop()
        loop.remove_reader(self.master_fd)
        loop.remove_writer(self.master_fd)
        os.close(self.master_fd)
        self.master_fd = None

    def _exited_frame(self) -> str:
        return TerminalExited(type="exited", exit_code=self.exit_code, signal=self.exit_signal).model_dump_json()

    def info(self) -> RunnerSessionInfo:
        exited = self.state is SessionState.EXITED
        return RunnerSessionInfo(
            session_id=self.session_id,
            harness=self.harness,
            state=RunnerSessionState.EXITED if exited else RunnerSessionState.RUNNING,
            started_at=self.started_at,
            exit_code=self.exit_code if exited else None,
            signal=self.exit_signal if exited else None,
        )

    async def abandon(self) -> None:
        """Clean up after a failed launch."""
        if self._hooks is not None:
            await self._hooks.close()
        await asyncio.to_thread(force_rmtree, self.paths.root)


class SessionManager:
    def __init__(
        self, config: RunnerConfig, hub: EventHub, adapters: Mapping[Harness, HarnessAdapter] | None = None
    ) -> None:
        self.config = config
        self.hub = hub
        self.adapters = (
            dict(adapters)
            if adapters is not None
            else build_adapters(
                anthropic_base_url=config.anthropic_base_url,
                openai_base_url=config.openai_base_url,
                google_base_url=config.google_base_url,
                installs=config.harness_installs,
            )
        )
        self.sessions: OrderedDict[str, Session] = OrderedDict()
        self._lock = asyncio.Lock()

    def prepare(self) -> None:
        """Create the sessions root (launcher-provided tmpfs parent) and clear leftovers from a previous run."""
        root = self.config.sessions_root
        if root.is_symlink():
            raise RuntimeError(f"{root} must not be a symlink")
        get_reaper()  # reap from the start (orphans too, when the runner is PID 1)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(root, 0o700)
        for child in root.iterdir():
            force_rmtree(child)
        if not self.config.hook_helper.exists():
            logger.warning("hook helper %s is missing; sessions will report no status", self.config.hook_helper)

    def get(self, session_id: str) -> Session | None:
        return self.sessions.get(session_id)

    async def handle(self, command: StartSession | InterruptSession | StopSession) -> RunnerReply:
        if isinstance(command, StartSession):
            async with self._lock:  # one start at a time keeps the session cap exact
                error = await self._start(command)
        else:
            error = await self._signal_command(command)
        return RunnerReply(
            type="reply", command=command.type, session_id=command.session_id, ok=error is None, error=error
        )

    async def _start(self, command: StartSession) -> RunnerError | None:
        if command.session_id in self.sessions:
            return RunnerError.SESSION_EXISTS
        adapter = self.adapters.get(command.harness)
        if adapter is None or not adapter.install.available():
            return RunnerError.HARNESS_UNAVAILABLE
        running = sum(1 for s in self.sessions.values() if s.state is not SessionState.EXITED)
        if running >= self.config.max_running_sessions:
            logger.warning("refusing session %s: %d sessions already running", command.session_id, running)
            return RunnerError.LAUNCH_FAILED
        self._evict_exited()
        session = Session(
            session_id=command.session_id,
            harness=command.harness,
            paths=SessionPaths.under(self.config.sessions_root, command.session_id),
            config=self.config,
            hub=self.hub,
        )
        self.sessions[command.session_id] = session
        try:
            await session.launch(adapter, command)
        except LaunchError as exc:
            logger.warning("session %s: launch failed: %s", command.session_id, exc)
            del self.sessions[command.session_id]
            await session.abandon()
            return exc.error
        return None

    def _evict_exited(self) -> None:
        exited = [sid for sid, s in self.sessions.items() if s.state is SessionState.EXITED]
        for session_id in exited[: max(0, len(exited) - self.config.max_retained_exited + 1)]:
            del self.sessions[session_id]

    async def _signal_command(self, command: InterruptSession | StopSession) -> RunnerError | None:
        session = self.sessions.get(command.session_id)
        if session is None:
            return RunnerError.UNKNOWN_SESSION
        if session.state is SessionState.EXITED:
            return RunnerError.ALREADY_EXITED
        if isinstance(command, InterruptSession):
            await session.interrupt()
        else:
            session.request_stop()
        return None

    def listing(self) -> RunnerSessionList:
        return RunnerSessionList(type="session_list", sessions=tuple(s.info() for s in self.sessions.values()))

    async def shutdown(self) -> None:
        """Stop every session (used when the runner itself is stopped)."""
        live = [s for s in self.sessions.values() if s.state is not SessionState.EXITED]
        for session in live:
            session.request_stop()
        waits = [asyncio.create_task(s.exited.wait()) for s in live]
        if waits:
            await asyncio.wait(waits, timeout=self.config.stop_grace_seconds + 3)
        for task in waits:
            task.cancel()
        self.hub.close()


async def _read_to_eof(fd: int) -> bytes:
    """Read a non-blocking-capable pipe until EOF without blocking the event loop."""
    os.set_blocking(fd, False)
    loop = asyncio.get_running_loop()
    data = bytearray()
    while True:
        try:
            chunk = os.read(fd, 64)
        except BlockingIOError:
            ready = loop.create_future()
            loop.add_reader(fd, _resolver(ready))
            try:
                await ready
            finally:
                loop.remove_reader(fd)
            continue
        if not chunk:
            return bytes(data)
        data += chunk
        if len(data) > 64:
            return bytes(data)


def _resolver(future: asyncio.Future[None]) -> Callable[[], None]:
    def resolve() -> None:
        if not future.done():
            future.set_result(None)

    return resolve


# Signals reset to their default action in the cage (Python ignores SIGPIPE and SIGXFSZ, and
# the runner's caught signals must not leak dispositions); the signal mask is cleared.
_DEFAULT_SIGNALS = frozenset(
    {
        signal.SIGPIPE,
        signal.SIGXFSZ,
        signal.SIGHUP,
        signal.SIGINT,
        signal.SIGQUIT,
        signal.SIGTERM,
        signal.SIGUSR1,
        signal.SIGUSR2,
        signal.SIGCHLD,
        signal.SIGTSTP,
        signal.SIGTTIN,
        signal.SIGTTOU,
        signal.SIGWINCH,
    }
)


def _spawn(argv: list[str], *, tty: int, pass_fds: tuple[int, ...]) -> tuple[int, asyncio.Future[int]]:
    """Start *argv* in a new session with *tty* on fds 0-2, an empty environment and only *pass_fds* inherited.

    ``posix_spawn`` (not ``fork``) because the runner is multi-threaded, and our own
    reaper (not asyncio's child watcher) because the runner may be PID 1.
    """
    for fd in pass_fds:
        os.set_inheritable(fd, True)
    try:
        pid = os.posix_spawn(
            argv[0],
            argv,
            {},
            file_actions=[(os.POSIX_SPAWN_DUP2, tty, 0), (os.POSIX_SPAWN_DUP2, tty, 1), (os.POSIX_SPAWN_DUP2, tty, 2)],
            setsid=True,
            setsigmask=(),
            setsigdef=_DEFAULT_SIGNALS,
        )
        return pid, get_reaper().register(pid)  # same synchronous step: the status cannot be missed
    finally:
        for fd in pass_fds:
            os.set_inheritable(fd, False)


def _set_winsize(fd: int, cols: int, rows: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def _get_winsize(fd: int) -> tuple[int, int]:
    rows, cols, _x, _y = struct.unpack("HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8))
    return cols, rows
