"""Cage launcher: take the PTY as controlling terminal, apply Landlock, then exec the harness.

The session runner starts this as a fresh process (never a fork of the
multi-threaded runner) with the session's PTY slave on fds 0-2, in a new
session (``setsid``). Landlock is inherited across fork and execve, so the
harness and everything it starts (native file tools, Bash, MCP servers,
subagents, detached descendants) stay inside the same ruleset.

Fails closed: if Landlock is unavailable, older than ABI ``REQUIRED_ABI`` (6,
Linux 6.12) or cannot be applied there is no launch. There is no skip flag;
tests substitute a wrapper that mocks Landlock.

Beyond the filesystem, the domain stops a harness from attacking the runner
(every sandbox process shares uid 1000):
  - ptrace scoping (inherent): it cannot ptrace, or read ``/proc/<pid>/environ``
    or memory of, the runner, PID 1 or anything else outside its domain, so it
    cannot read the runner secret the launcher put in their environments;
  - ``LANDLOCK_SCOPE_SIGNAL``: it cannot signal (kill, stop) processes outside
    its domain, including the runner and other sessions;
  - TCP bind is NOT restricted, so dev servers and local test servers work. The
    runner keeps port 7000 because it holds the socket, cannot be signalled
    (signal scoping) and its death stops the container; the control plane also
    checks the runner's HMAC proof. ``--allow-bind-port`` still exists for
    callers that want a restricted cage;
  - ``LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET``: it cannot connect to abstract Unix
    sockets created outside its domain.
Each session's cage creates its own domain, so sessions are scoped from each
other too.

Grants (all paths absolute; nothing else is reachable):
  - the system read-only set ``SYSTEM_READ_ONLY`` (binaries, libraries, /etc,
    /proc, /dev);
  - read-write ``/dev/null``, ``/dev/tty`` and this session's own PTY slave;
  - whatever ``--rw`` / ``--ro`` the runner passes: the workspace, the
    session's HOME and TMPDIR (rw), ``/attachments`` and the harness install
    dir (ro). ``/tmp`` and the sessions root are deliberately not granted.

Protocol with the runner:
  ``--env-fd N``    read the harness environment as one JSON object of strings
                    from fd N until EOF (at most ``MAX_ENV_BYTES``). The cage's
                    own environment is empty, and the env never appears in argv
                    (``/proc/<pid>/cmdline`` is world-readable). Without it the
                    harness gets an empty environment.
  ``--status-fd N`` on failure, write one status byte (``STATUS_*``) to fd N and
                    exit 126; on success the fd is closed by execve (CLOEXEC),
                    so the runner reads EOF with no data.

Runs as a script (``python -I cage.py``) using only the standard library and
``security.landlock``.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import signal
import sys
import termios
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

if __name__ == "__main__" and __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from security import landlock  # noqa: E402

SYSTEM_READ_ONLY: tuple[str, ...] = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/dev")
SYSTEM_READ_WRITE: tuple[str, ...] = ("/dev/null", "/dev/tty")

MAX_ENV_BYTES = 64 * 1024

STATUS_USAGE = b"U"  # bad arguments or environment
STATUS_TTY = b"T"  # could not take the PTY as controlling terminal
STATUS_NO_LANDLOCK = b"L"  # not Linux, or the kernel has no Landlock
STATUS_ABI_TOO_OLD = b"V"  # Landlock ABI below REQUIRED_ABI
STATUS_LANDLOCK_FAILED = b"A"  # Landlock rules could not be applied
STATUS_CWD = b"C"  # could not enter the working directory
STATUS_EXEC = b"E"  # execve failed
EXIT_LAUNCH_FAILED = 126

REQUIRED_ABI = landlock.ABI_SCOPE  # 6: signal scoping (Linux 6.12); TCP bind restriction needs 4
REQUIRED_KERNEL = "Linux 6.12"

STATUS_MESSAGES: dict[bytes, str] = {
    STATUS_USAGE: "invalid launch request",
    STATUS_TTY: "cannot take the PTY as controlling terminal",
    STATUS_NO_LANDLOCK: "Landlock is not available (not Linux, or disabled in the kernel)",
    STATUS_ABI_TOO_OLD: f"Landlock ABI below {REQUIRED_ABI} (needs {REQUIRED_KERNEL} or newer)",
    STATUS_LANDLOCK_FAILED: "Landlock rules could not be applied",
    STATUS_CWD: "cannot enter the workspace",
    STATUS_EXEC: "cannot exec the harness",
}


def build_policy(
    read_write: Sequence[str], read_only: Sequence[str], tty_path: str | None
) -> tuple[list[str], list[str]]:
    """Return (read-write, read-only) Landlock paths: the system set plus the session grants."""
    for path in (*read_write, *read_only):
        if not os.path.isabs(path):
            raise ValueError(f"grant paths must be absolute: {path!r}")
    rw = list(SYSTEM_READ_WRITE)
    if tty_path is not None:
        rw.append(tty_path)
    rw.extend(os.path.realpath(p) for p in read_write)
    ro = list(SYSTEM_READ_ONLY)
    ro.extend(os.path.realpath(p) for p in read_only)
    return rw, ro


def read_environment(fd: int) -> dict[str, str]:
    """Read the harness environment (a JSON object of strings) from *fd* until EOF."""
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        size += len(chunk)
        if size > MAX_ENV_BYTES:
            raise ValueError("environment too large")
        chunks.append(chunk)
    os.close(fd)
    data = json.loads(b"".join(chunks) or b"{}")
    if not isinstance(data, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and k and "=" not in k and "\0" not in k + v for k, v in data.items()
    ):
        raise ValueError("environment must be a JSON object of strings")
    return data


def landlock_abi() -> int:
    """The kernel's Landlock ABI, 0 if unavailable. Checks the platform first: the raw
    syscall numbers mean something else on other kernels."""
    return landlock.landlock_abi_version() if sys.platform == "linux" else 0


def _fail(status_fd: int | None, status: bytes, message: str) -> NoReturn:
    print(f"histarium-cage: FATAL: {message}; refusing to launch", file=sys.stderr, flush=True)
    if status_fd is not None:
        try:
            os.write(status_fd, status)
        except OSError:
            pass
    os._exit(EXIT_LAUNCH_FAILED)


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="histarium-cage", description="Apply Landlock, then exec a harness.")
    parser.add_argument("--rw", action="append", default=[], help="read-write grant (repeatable)")
    parser.add_argument("--ro", action="append", default=[], help="read-only grant (repeatable)")
    parser.add_argument("--cwd", required=True, help="working directory for the harness (must be granted)")
    parser.add_argument("--env-fd", type=int, help="fd carrying the harness environment as JSON")
    parser.add_argument("--status-fd", type=int, help="fd for a one-byte failure status")
    parser.add_argument("--no-ctty", action="store_true", help="do not take stdin as the controlling terminal")
    parser.add_argument(
        "--allow-bind-port", type=int, action="append", default=[], help="TCP port the harness may bind (0 = ephemeral)"
    )
    parser.add_argument("cmd", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.cmd[:1] == ["--"]:
        args.cmd = args.cmd[1:]
    return args


def main(argv: Sequence[str] | None = None) -> NoReturn:
    try:
        args = _parse_args(argv)
    except SystemExit:
        _fail(None, STATUS_USAGE, "invalid arguments")
    status_fd: int | None = args.status_fd

    cmd: list[str] = args.cmd
    if not cmd or not os.path.isabs(cmd[0]) or not os.access(cmd[0], os.X_OK):
        _fail(status_fd, STATUS_USAGE, "the harness must be an absolute path to an executable")
    try:
        env = read_environment(args.env_fd) if args.env_fd is not None else {}
    except (OSError, ValueError) as exc:
        _fail(status_fd, STATUS_USAGE, f"cannot read the harness environment ({exc})")

    tty_path: str | None = None
    if not args.no_ctty:
        try:
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            tty_path = os.ttyname(0)
        except OSError as exc:
            _fail(status_fd, STATUS_TTY, f"cannot take the PTY as controlling terminal ({exc})")

    try:
        read_write, read_only = build_policy(args.rw, args.ro, tty_path)
    except ValueError as exc:
        _fail(status_fd, STATUS_USAGE, str(exc))

    abi = landlock_abi()
    if abi < 1:
        _fail(status_fd, STATUS_NO_LANDLOCK, "Landlock is not available on this kernel")
    if abi < REQUIRED_ABI:
        _fail(
            status_fd,
            STATUS_ABI_TOO_OLD,
            f"Landlock ABI {abi} is too old: signal scoping needs ABI {REQUIRED_ABI} ({REQUIRED_KERNEL} or newer)",
        )
    try:
        landlock.apply_landlock_policy(
            read_write_paths=read_write,
            read_only_paths=read_only,
            restrict_tcp_bind=bool(args.allow_bind_port),
            allowed_bind_ports=args.allow_bind_port,
            scope_signals=True,
            scope_abstract_unix_sockets=True,
        )
    except Exception as exc:  # noqa: BLE001 - any failure must stop the launch
        _fail(status_fd, STATUS_LANDLOCK_FAILED, f"cannot apply Landlock ({exc})")

    try:
        os.chdir(args.cwd)
    except OSError as exc:
        _fail(status_fd, STATUS_CWD, f"cannot enter {args.cwd} ({exc.strerror})")

    # Python ignores SIGPIPE and SIGXFSZ; ignored dispositions survive execve, so restore them.
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
    if status_fd is not None:
        os.set_inheritable(status_fd, False)
        fcntl.fcntl(status_fd, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
    try:
        os.execve(cmd[0], cmd, env)
    except OSError as exc:
        _fail(status_fd, STATUS_EXEC, f"cannot exec {cmd[0]} ({exc.strerror})")


if __name__ == "__main__":
    main()
