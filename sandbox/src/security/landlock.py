"""Landlock restriction for sandbox subprocesses: filesystem, TCP bind and IPC scoping.

ABI history (``landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)``):
  1 (Linux 5.13) filesystem rights; ptrace scoping is inherent in every domain
    (a confined process cannot ptrace, or read /proc/<pid>/environ or mem of,
    a process outside its domain)
  2 (5.19) ``REFER``; 3 (6.2) ``TRUNCATE``
  4 (6.7) TCP: ``LANDLOCK_ACCESS_NET_BIND_TCP`` / ``CONNECT_TCP``
  5 (6.10) ``IOCTL_DEV`` (not handled here: the harness needs tty ioctls)
  6 (6.12) scoping: ``LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET``, ``LANDLOCK_SCOPE_SIGNAL``

Requesting a feature the running kernel lacks raises; nothing is silently skipped.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import logging
import os
from collections.abc import Sequence
from typing import Callable, TypedDict

logger = logging.getLogger(__name__)

_O_PATH = getattr(os, "O_PATH", 0)

_SYS_landlock_create_ruleset = 444
_SYS_landlock_add_rule = 445
_SYS_landlock_restrict_self = 446

ABI_NET_TCP = 4
ABI_SCOPE = 6

_PR_SET_NO_NEW_PRIVS = 38
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1
_LANDLOCK_RULE_NET_PORT = 2

_ACCESS_NET_BIND_TCP = 1 << 0
_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
_SCOPE_SIGNAL = 1 << 1

_ACCESS_FS_EXECUTE = 1 << 0
_ACCESS_FS_WRITE_FILE = 1 << 1
_ACCESS_FS_READ_FILE = 1 << 2
_ACCESS_FS_READ_DIR = 1 << 3
_ACCESS_FS_REMOVE_DIR = 1 << 4
_ACCESS_FS_REMOVE_FILE = 1 << 5
_ACCESS_FS_MAKE_CHAR = 1 << 6
_ACCESS_FS_MAKE_DIR = 1 << 7
_ACCESS_FS_MAKE_REG = 1 << 8
_ACCESS_FS_MAKE_SOCK = 1 << 9
_ACCESS_FS_MAKE_FIFO = 1 << 10
_ACCESS_FS_MAKE_BLOCK = 1 << 11
_ACCESS_FS_MAKE_SYM = 1 << 12
_ACCESS_FS_REFER = 1 << 13
_ACCESS_FS_TRUNCATE = 1 << 14

_READ_ONLY_RIGHTS = _ACCESS_FS_EXECUTE | _ACCESS_FS_READ_FILE | _ACCESS_FS_READ_DIR
_FILE_READ_ONLY_RIGHTS = _ACCESS_FS_EXECUTE | _ACCESS_FS_READ_FILE
_FILE_READ_WRITE_RIGHTS = _ACCESS_FS_EXECUTE | _ACCESS_FS_WRITE_FILE | _ACCESS_FS_READ_FILE

_ALL_RIGHTS_V1 = (1 << 13) - 1
_ALL_RIGHTS_V2 = _ALL_RIGHTS_V1 | _ACCESS_FS_REFER
_ALL_RIGHTS_V3 = _ALL_RIGHTS_V2 | _ACCESS_FS_TRUNCATE

# Base system allowlist baked into every caged process.
# /workspace is intentionally absent — workspace access is granted only by the
# session grants the caller passes to effective_landlock_policy().
_BASE_RW_PATHS = ["/tmp", "/dev/null"]
_BASE_RO_PATHS = [
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/app/.venv",
    "/etc",
    "/proc",
    "/dev",
]

# Env vars carrying the per-session policy across an exec boundary to a launcher that applies Landlock.
LANDLOCK_AGENT_RW_PATHS_ENV = "LANDLOCK_AGENT_RW_PATHS"
LANDLOCK_AGENT_RO_PATHS_ENV = "LANDLOCK_AGENT_RO_PATHS"
SKIP_LANDLOCK_ENV = "SKIP_LANDLOCK"
LANDLOCK_DEGRADED_EVENT_TYPE = "security"
LANDLOCK_DEGRADED_EVENT_DETAILS = (
    "Landlock unavailable; agent is running without filesystem sandboxing "
    "(SKIP_LANDLOCK enabled)"
)


class LandlockPolicy(TypedDict):
    read_write_paths: list[str]
    read_only_paths: list[str]
    no_access_paths: list[str] | None


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class _LandlockNetPortAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("port", ctypes.c_uint64),
    ]


def _libc() -> ctypes.CDLL:
    if not hasattr(_libc, "_cached"):
        libc_name = ctypes.util.find_library("c")
        if libc_name is None:
            raise OSError("libc not found")
        _libc._cached = ctypes.CDLL(libc_name, use_errno=True)  # type: ignore[attr-defined]
    return _libc._cached  # type: ignore[attr-defined]


def _syscall(libc: ctypes.CDLL, nr: int, *args: object) -> int:
    return libc.syscall(nr, *args)


def _get_abi_version() -> int:
    try:
        libc = _libc()
        result = _syscall(libc, _SYS_landlock_create_ruleset, None, 0, _LANDLOCK_CREATE_RULESET_VERSION)
        if result < 0:
            return 0
        return int(result)
    except Exception:
        return 0


def _all_rights_for_abi(abi: int) -> int:
    if abi >= 3:
        return _ALL_RIGHTS_V3
    if abi >= 2:
        return _ALL_RIGHTS_V2
    return _ALL_RIGHTS_V1


def _file_rw_rights_for_abi(abi: int) -> int:
    rights = _FILE_READ_WRITE_RIGHTS
    if abi >= 3:
        rights |= _ACCESS_FS_TRUNCATE
    return rights


def _create_ruleset(libc: ctypes.CDLL, handled_access_fs: int, handled_access_net: int = 0, scoped: int = 0) -> int:
    # The full struct is always passed: older kernels accept a larger struct whose unknown fields are zero.
    attr = _LandlockRulesetAttr()
    attr.handled_access_fs = handled_access_fs
    attr.handled_access_net = handled_access_net
    attr.scoped = scoped
    ruleset_fd = _syscall(libc, _SYS_landlock_create_ruleset, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"landlock_create_ruleset failed: {os.strerror(err)}")
    return int(ruleset_fd)


def _add_path_rule(libc: ctypes.CDLL, ruleset_fd: int, path: str, allowed_access: int) -> None:
    if not os.path.exists(path):
        return

    try:
        parent_fd = os.open(path, _O_PATH | os.O_CLOEXEC)
    except OSError:
        return

    try:
        rule = _LandlockPathBeneathAttr()
        rule.allowed_access = allowed_access
        rule.parent_fd = parent_fd
        ret = _syscall(libc, _SYS_landlock_add_rule, ruleset_fd, _LANDLOCK_RULE_PATH_BENEATH, ctypes.byref(rule), 0)
        if ret < 0:
            err = ctypes.get_errno()
            raise OSError(err, f"landlock_add_rule({path!r}) failed: {os.strerror(err)}")
    finally:
        os.close(parent_fd)


def _add_net_port_rule(libc: ctypes.CDLL, ruleset_fd: int, port: int, allowed_access: int) -> None:
    rule = _LandlockNetPortAttr()
    rule.allowed_access = allowed_access
    rule.port = port
    ret = _syscall(libc, _SYS_landlock_add_rule, ruleset_fd, _LANDLOCK_RULE_NET_PORT, ctypes.byref(rule), 0)
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"landlock_add_rule(port {port}) failed: {os.strerror(err)}")


def landlock_available() -> bool:
    return _get_abi_version() >= 1


def landlock_abi_version() -> int:
    """The kernel's Landlock ABI version, 0 if Landlock is unavailable. Call only on Linux."""
    return _get_abi_version()


def skip_landlock_enabled() -> bool:
    return os.environ.get(SKIP_LANDLOCK_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def apply_landlock_policy(
    read_write_paths: list[str],
    read_only_paths: list[str],
    no_access_paths: list[str] | None = None,
    *,
    restrict_tcp_bind: bool = False,
    allowed_bind_ports: Sequence[int] = (),
    scope_signals: bool = False,
    scope_abstract_unix_sockets: bool = False,
) -> None:
    """Restrict this process (and every future descendant) for good.

    Filesystem: the listed paths only. ``restrict_tcp_bind`` (ABI 4) denies
    binding any TCP port except ``allowed_bind_ports``. ``scope_signals`` (ABI 6)
    denies signalling processes outside the domain; ``scope_abstract_unix_sockets``
    (ABI 6) denies connecting to abstract Unix sockets created outside it.
    Raises ``RuntimeError`` if the kernel's ABI lacks a requested feature.
    """
    abi = _get_abi_version()
    if abi < 1:
        raise RuntimeError("Landlock not available on this kernel")
    if (restrict_tcp_bind or allowed_bind_ports) and abi < ABI_NET_TCP:
        raise RuntimeError(f"TCP bind restriction needs Landlock ABI {ABI_NET_TCP}; this kernel has ABI {abi}")
    if (scope_signals or scope_abstract_unix_sockets) and abi < ABI_SCOPE:
        raise RuntimeError(f"signal and socket scoping need Landlock ABI {ABI_SCOPE}; this kernel has ABI {abi}")
    if allowed_bind_ports and not restrict_tcp_bind:
        raise ValueError("allowed_bind_ports requires restrict_tcp_bind")
    for port in allowed_bind_ports:
        if not 0 <= port <= 65535:
            raise ValueError(f"invalid port {port}")

    libc = _libc()
    all_rights = _all_rights_for_abi(abi)
    handled_net = _ACCESS_NET_BIND_TCP if restrict_tcp_bind else 0
    scoped = _SCOPE_SIGNAL if scope_signals else 0
    if scope_abstract_unix_sockets:
        scoped |= _SCOPE_ABSTRACT_UNIX_SOCKET
    ruleset_fd = _create_ruleset(libc, all_rights, handled_net, scoped)
    try:
        for port in allowed_bind_ports:
            _add_net_port_rule(libc, ruleset_fd, port, _ACCESS_NET_BIND_TCP)

        if no_access_paths:
            for path in no_access_paths:
                if os.path.exists(path):
                    try:
                        os.chmod(path, 0o555)
                    except OSError:
                        pass

        file_rw_rights = _file_rw_rights_for_abi(abi)
        for path in read_write_paths:
            if os.path.isdir(path):
                _add_path_rule(libc, ruleset_fd, path, all_rights)
            else:
                _add_path_rule(libc, ruleset_fd, path, file_rw_rights)

        for path in read_only_paths:
            if os.path.isdir(path):
                ro_rights = _READ_ONLY_RIGHTS & all_rights
            else:
                ro_rights = _FILE_READ_ONLY_RIGHTS & all_rights
            _add_path_rule(libc, ruleset_fd, path, ro_rights)

        ret = libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        if ret < 0:
            err = ctypes.get_errno()
            raise OSError(err, f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(err)}")

        ret = _syscall(libc, _SYS_landlock_restrict_self, ruleset_fd, 0)
        if ret < 0:
            err = ctypes.get_errno()
            raise OSError(err, f"landlock_restrict_self failed: {os.strerror(err)}")

        logger.debug(
            "Landlock policy applied: rw=%s ro=%s no_access=%s tcp_bind=%s ports=%s scoped=%#x",
            read_write_paths,
            read_only_paths,
            no_access_paths,
            restrict_tcp_bind,
            list(allowed_bind_ports),
            scoped,
        )
    finally:
        os.close(ruleset_fd)


def _require_absolute(paths: Sequence[str]) -> list[str]:
    for path in paths:
        if not path.startswith("/"):
            raise ValueError(f"Landlock grant paths must be absolute: {path!r}")
    return list(paths)


def effective_landlock_policy(
    read_write_paths: Sequence[str],
    read_only_paths: Sequence[str] = (),
) -> LandlockPolicy:
    """Return the effective Landlock policy: base system allowlist + the session's grants.

    /workspace is NOT in the base allowlist; workspace access comes only from the
    grants passed here (the session runner derives them; no wire contract carries them).
    """
    if not read_write_paths and not read_only_paths:
        raise ValueError("Landlock grants must contain at least one read-write or read-only path")
    return {
        "read_write_paths": _BASE_RW_PATHS + _require_absolute(read_write_paths),
        "read_only_paths": _BASE_RO_PATHS + _require_absolute(read_only_paths),
        "no_access_paths": None,
    }


def landlock_policy_env(read_write_paths: Sequence[str], read_only_paths: Sequence[str] = ()) -> dict[str, str]:
    """Serialize session grants for a launcher process that applies Landlock after exec."""
    env = {
        LANDLOCK_AGENT_RW_PATHS_ENV: ":".join(_require_absolute(read_write_paths)),
    }
    if read_only_paths:
        env[LANDLOCK_AGENT_RO_PATHS_ENV] = ":".join(_require_absolute(read_only_paths))
    return env


def effective_landlock_policy_from_env() -> LandlockPolicy:
    """Read per-agent policy from env vars (for a launcher that applies Landlock after exec).

    Env vars LANDLOCK_AGENT_RW_PATHS / LANDLOCK_AGENT_RO_PATHS are colon-separated
    absolute paths set by the trusted parent before exec.
    Falls back to an empty agent policy (base-only) if the env vars are absent.
    """
    rw_env = os.environ.get(LANDLOCK_AGENT_RW_PATHS_ENV, "")
    ro_env = os.environ.get(LANDLOCK_AGENT_RO_PATHS_ENV, "")

    agent_rw = [p for p in rw_env.split(":") if p.strip()] if rw_env else []
    agent_ro = [p for p in ro_env.split(":") if p.strip()] if ro_env else []

    return {
        "read_write_paths": _BASE_RW_PATHS + agent_rw,
        "read_only_paths": _BASE_RO_PATHS + agent_ro,
        "no_access_paths": None,
    }


def make_landlock_preexec_for_policy(
    read_write_paths: Sequence[str],
    read_only_paths: Sequence[str] = (),
) -> Callable[[], None] | None:
    """Build a preexec function that applies the effective Landlock policy.

    Returns None if Landlock is not available and SKIP_LANDLOCK is enabled
    (macOS / old kernel degraded mode).
    On failure inside the subprocess, logs loudly to stderr and exits — there is
    no silent fallback.
    """
    if not landlock_available():
        if skip_landlock_enabled():
            logger.warning("Landlock unavailable; SKIP_LANDLOCK is enabled, continuing without filesystem sandboxing")
            return None
        raise RuntimeError("Landlock is not available and SKIP_LANDLOCK is not enabled")

    policy = effective_landlock_policy(read_write_paths, read_only_paths)

    def _preexec() -> None:
        try:
            apply_landlock_policy(**policy)
        except Exception as exc:
            import sys

            print(
                f"[landlock] FATAL: failed to apply Landlock policy: {exc}",
                file=sys.stderr,
            )
            sys.exit(1)

    return _preexec
