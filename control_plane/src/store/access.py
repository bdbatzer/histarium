"""The access tables: what the sandbox-facing proxy reads to authorize a request, and its snapshot reader.

The operator keeps the tables in its own ``access.db`` (attached by ``Store``) and publishes a snapshot of them
to the shared directory after every change (``Store.publish``: a fresh file renamed into place). The proxy
container mounts that directory read-only and opens the snapshot with ``mode=ro&immutable=1``
(``AccessReader``): it takes no lock (so it can never delay an operator write, review H2) and changes nothing.
It checks the file's identity (device, inode) before every read and reopens a replaced file.

Which file the reader reads is exactly the file whose identity it recorded (review N2, L1). It opens the path
once and takes the identity from that descriptor (``fstat``), keeping it open for the reader's life: the
descriptor pins the inode, which no other file can reuse while it is held. SQLite is pointed at
``/proc/self/fd/N``, but on Linux it resolves that link back to a path and opens the path, so it may open a
newer snapshot published in between, or fail when the pinned file was already replaced and unlinked. So after
opening, the reader checks that the path still names the pinned inode: snapshots only move forward and the
pinned inode cannot come back under a new file, so if the path names it now, it named it when SQLite opened it.
A mismatch, or SQLite failing to open (``sqlite3.OperationalError``), is ``AccessUnavailable``: the request is
answered 503 and the next one reopens. Every snapshot also carries a generation
(``meta.snapshot_generation``, bumped by every publish); a reader that would go back to an older generation is
refused (fails closed), logged once per outage. The queries are
written once here and used by both (``prefix`` is ``"access."`` on the operator's connection, ``""`` on the
proxy's).

A missing snapshot, or one of another schema version (the operator has not started, or a reset is under way),
makes every read fail, so the proxy refuses requests until it is there: it fails closed.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sqlite3
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from shared_data.common import Harness, ModelProvider
from shared_data.definitions import ProjectDefinition
from shared_data.launcher import SandboxState
from shared_data.operator_api import AccessState

from ..clock import from_text
from .records import AccessView, CutoffRecord, SandboxPolicy, TokenBinding, TokenCheck, TokenStatus

logger = logging.getLogger(__name__)

EPOCH_KEY = "revocation_epoch"
GENERATION_KEY = "snapshot_generation"
_FD_DIR = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"  # /dev/fd: macOS (development)


class AccessUnavailable(RuntimeError):
    """``access.db`` cannot be read (missing, of another schema version, or locked past the busy timeout)."""


def _opt_time(value: str | None) -> Any:
    return from_text(value) if value is not None else None


def cutoff_from_row(row: sqlite3.Row) -> CutoffRecord:
    return CutoffRecord(
        cutoff_id=row["cutoff_id"],
        sandbox=row["sandbox"],
        requested_at=from_text(row["requested_at"]),
        epoch=row["epoch"],
        sessions_suspended=row["sessions_suspended"],
        sessions_revoked=row["sessions_revoked"],
        approvals_canceled=row["approvals_canceled"],
        ack_at=_opt_time(row["ack_at"]),
        streams_closed=row["streams_closed"],
        operator_ack_at=_opt_time(row["operator_ack_at"]),
        operator_streams_closed=row["operator_streams_closed"],
    )


def check_token(conn: sqlite3.Connection, token_hash: str, prefix: str) -> TokenCheck:
    row = conn.execute(
        f"SELECT t.sandbox, t.session_id, t.harness, t.provider, t.revoked_at, b.access, b.budget_reached "
        f"FROM {prefix}session_tokens t "
        f"JOIN {prefix}sandboxes b ON b.name = t.sandbox WHERE t.token_hash = ?",
        (token_hash,),
    ).fetchone()
    if row is None:
        return TokenCheck(TokenStatus.UNKNOWN, token_hash, None)
    binding = TokenBinding(
        sandbox=row["sandbox"],
        session_id=row["session_id"],
        harness=Harness(row["harness"]),
        provider=ModelProvider(row["provider"]),
    )
    if row["revoked_at"] is not None:
        status = TokenStatus.REVOKED
    elif row["access"] == AccessState.SUSPENDED.value:
        status = TokenStatus.SUSPENDED
    elif row["access"] != AccessState.ENABLED.value:
        status = TokenStatus.ACCESS_CUT_OFF
    else:
        status = TokenStatus.VALID
    return TokenCheck(status, token_hash, binding, budget_reached=bool(row["budget_reached"]))


def live_token_hashes(conn: sqlite3.Connection, token_hashes: Iterable[str], prefix: str) -> set[str]:
    wanted = list(dict.fromkeys(token_hashes))
    live: set[str] = set()
    for start in range(0, len(wanted), 500):
        chunk = wanted[start : start + 500]
        marks = ",".join("?" * len(chunk))
        rows = conn.execute(
            f"SELECT t.token_hash FROM {prefix}session_tokens t JOIN {prefix}sandboxes b ON b.name = t.sandbox "
            f"WHERE t.token_hash IN ({marks}) AND t.revoked_at IS NULL AND b.access = ?",
            (*chunk, AccessState.ENABLED.value),
        ).fetchall()
        live.update(row["token_hash"] for row in rows)
    return live


def suspended_token_hashes(conn: sqlite3.Connection, token_hashes: Iterable[str], prefix: str) -> set[str]:
    """Of *token_hashes*, the unrevoked tokens of frozen (suspended) sandboxes: valid again after a Resume."""
    wanted = list(dict.fromkeys(token_hashes))
    paused: set[str] = set()
    for start in range(0, len(wanted), 500):
        chunk = wanted[start : start + 500]
        marks = ",".join("?" * len(chunk))
        rows = conn.execute(
            f"SELECT t.token_hash FROM {prefix}session_tokens t JOIN {prefix}sandboxes b ON b.name = t.sandbox "
            f"WHERE t.token_hash IN ({marks}) AND t.revoked_at IS NULL AND b.access = ?",
            (*chunk, AccessState.SUSPENDED.value),
        ).fetchall()
        paused.update(row["token_hash"] for row in rows)
    return paused


def suspended_sandboxes(conn: sqlite3.Connection, prefix: str) -> set[str]:
    """Sandboxes whose access is suspended (frozen): their model streams are held, not closed."""
    rows = conn.execute(f"SELECT name FROM {prefix}sandboxes WHERE access = ?", (AccessState.SUSPENDED.value,))
    return {row["name"] for row in rows.fetchall()}


def access_view(conn: sqlite3.Connection, token_hashes: Iterable[str], holdable: Iterable[str],
                prefix: str) -> AccessView:  # fmt: skip
    """The watcher's view; the caller makes it one read (one snapshot, or one read transaction), so a Resume or a
    freeze committing meanwhile is seen whole or not at all (a stream is never released on half of it)."""
    suspended = suspended_sandboxes(conn, prefix)
    return AccessView(
        live=frozenset(live_token_hashes(conn, token_hashes, prefix)),
        blocked=frozenset(blocked_sandboxes(conn, prefix)),
        suspended=frozenset(suspended),
        paused=frozenset(suspended_token_hashes(conn, holdable, prefix)) if suspended else frozenset(),
    )


def sandbox_policy(conn: sqlite3.Connection, name: str, prefix: str) -> SandboxPolicy | None:
    row = conn.execute(f"SELECT * FROM {prefix}sandboxes WHERE name = ?", (name,)).fetchone()
    if row is None:
        return None
    definition = row["definition_json"]
    return SandboxPolicy(
        name=row["name"],
        state=SandboxState(row["state"]),
        access=AccessState(row["access"]),
        definition=ProjectDefinition.model_validate_json(definition) if definition else None,
        definition_sha256=row["definition_sha256"],
    )


def blocked_sandboxes(conn: sqlite3.Connection, prefix: str) -> set[str]:
    """Sandboxes whose access is not enabled (suspended or cut off): their streams and tunnels are closed."""
    rows = conn.execute(f"SELECT name FROM {prefix}sandboxes WHERE access != ?", (AccessState.ENABLED.value,))
    return {row["name"] for row in rows.fetchall()}


def revocation_epoch(conn: sqlite3.Connection, prefix: str) -> int:
    row = conn.execute(f"SELECT value FROM {prefix}meta WHERE key = ?", (EPOCH_KEY,)).fetchone()
    return int(row["value"]) if row is not None else 0


def unacked_cutoffs(conn: sqlite3.Connection, column: str, prefix: str) -> list[CutoffRecord]:
    rows = conn.execute(f"SELECT * FROM {prefix}cutoffs WHERE {column} IS NULL ORDER BY cutoff_id").fetchall()
    return [cutoff_from_row(row) for row in rows]


class AccessReader:
    """The proxy's connection to the access snapshot (``mode=ro&immutable=1``: no writes, no locks, no journal)."""

    def __init__(self, path: Path, *, schema_version: int) -> None:
        self.path = path
        try:
            self._fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            raise AccessUnavailable(f"{path} does not exist yet (the operator container publishes it)") from None
        try:
            info = os.fstat(self._fd)
            self.identity = (info.st_dev, info.st_ino)  # of exactly the file opened below
            # immutable=1: no locks, no journal: the operator never changes this file, it replaces it.
            self._conn = sqlite3.connect(f"file:{_FD_DIR}/{self._fd}?mode=ro&immutable=1", uri=True,
                                         isolation_level=None, check_same_thread=False)  # fmt: skip
        except sqlite3.Error as exc:  # the pinned file was replaced and unlinked while SQLite opened its path
            os.close(self._fd)
            raise AccessUnavailable(f"{path.name} was replaced while it was opened ({exc})") from None
        except BaseException:
            os.close(self._fd)
            raise
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA query_only = ON")
            row = self._conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
            if row is None or row["value"] != str(schema_version):
                raise AccessUnavailable(f"{path} has another schema version than this proxy ({schema_version})")
            row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (GENERATION_KEY,)).fetchone()
            self.generation = int(row["value"]) if row is not None else 0
            try:
                now = os.stat(path)
            except FileNotFoundError:
                now = None
            if now is None or (now.st_dev, now.st_ino) != self.identity:
                raise AccessUnavailable(f"{path.name} was replaced while it was opened")
        except sqlite3.Error as exc:
            self.close()
            raise AccessUnavailable(f"cannot read {path.name}: {exc}") from None
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        self._conn.close()
        os.close(self._fd)

    def check_token(self, token_hash: str) -> TokenCheck:
        return check_token(self._conn, token_hash, "")

    def live_token_hashes(self, token_hashes: Iterable[str]) -> set[str]:
        return live_token_hashes(self._conn, token_hashes, "")

    def get_sandbox(self, name: str) -> SandboxPolicy | None:
        return sandbox_policy(self._conn, name, "")

    def running_sandboxes(self) -> list[str]:
        rows = self._conn.execute(
            "SELECT name FROM sandboxes WHERE state = ? AND access = ?",
            (SandboxState.RUNNING.value, AccessState.ENABLED.value),
        ).fetchall()
        return [row["name"] for row in rows]

    def started_sandboxes(self) -> list[str]:
        """Sandboxes running or frozen (whatever their access): the ones whose run is live, the operator ends a run
        only when its sandbox shuts down."""
        rows = self._conn.execute(
            "SELECT name FROM sandboxes WHERE state IN (?, ?)", (SandboxState.RUNNING.value, SandboxState.FROZEN.value)
        ).fetchall()
        return [row["name"] for row in rows]

    def blocked_sandboxes(self) -> set[str]:
        return blocked_sandboxes(self._conn, "")

    def access_view(self, token_hashes: Iterable[str], holdable: Iterable[str]) -> AccessView:
        """One snapshot (the file is immutable): consistent by itself."""
        return access_view(self._conn, token_hashes, holdable, "")

    def revocation_epoch(self) -> int:
        return revocation_epoch(self._conn, "")

    def unacked_cutoffs(self) -> list[CutoffRecord]:
        """Cutoffs the proxy has not acknowledged yet, oldest first."""
        return unacked_cutoffs(self._conn, "ack_at", "")

    def latest_cutoff(self, sandbox: str) -> int | None:
        """The sandbox's newest cutoff id (a freeze or a graceful stop) in this snapshot, or None."""
        row = self._conn.execute("SELECT MAX(cutoff_id) AS n FROM cutoffs WHERE sandbox = ?", (sandbox,)).fetchone()
        return int(row["n"]) if row is not None and row["n"] is not None else None

    def has_cutoff(self, cutoff_id: int) -> bool:
        """True once this snapshot holds the cutoff (the operator recorded it and published it)."""
        return self._conn.execute("SELECT 1 FROM cutoffs WHERE cutoff_id = ?", (cutoff_id,)).fetchone() is not None


class AsyncAccess:
    """Runs an ``AccessReader`` on one dedicated thread, opening it on first use (and again after a failure)."""

    def __init__(self, path: Path, *, schema_version: int) -> None:
        self.path = path
        self._schema_version = schema_version
        self._reader: AccessReader | None = None
        self._generation = -1  # the newest snapshot generation read so far
        self._refusing = False  # an older snapshot is being refused (logged once per outage)
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="histarium-access")

    def _call[T](self, fn: Callable[[AccessReader], T]) -> T:
        if self._reader is not None:
            try:
                info = os.stat(self.path)
                current = (info.st_dev, info.st_ino)
            except FileNotFoundError:
                current = None
            if current != self._reader.identity:  # a new snapshot was published (or the file is gone)
                self._reader.close()
                self._reader = None
        if self._reader is None:
            reader = AccessReader(self.path, schema_version=self._schema_version)
            if reader.generation < self._generation:
                reader.close()
                if not self._refusing:
                    self._refusing = True
                    logger.error("the access snapshot went back from generation %d to %d; refusing it until a "
                                 "newer one is published", self._generation, reader.generation)  # fmt: skip
                raise AccessUnavailable("the access snapshot is older than one already read")
            if self._refusing:
                self._refusing = False
                logger.warning("the access snapshot is current again (generation %d)", reader.generation)
            self._generation = reader.generation
            self._reader = reader
        try:
            return fn(self._reader)
        except sqlite3.Error as exc:
            self._reader.close()
            self._reader = None
            raise AccessUnavailable(f"cannot read {self.path.name}: {exc}") from None

    async def run[T](self, fn: Callable[[AccessReader], T]) -> T:
        return await asyncio.get_running_loop().run_in_executor(self._executor, self._call, fn)

    async def close(self) -> None:
        def shut() -> None:
            if self._reader is not None:
                self._reader.close()
                self._reader = None

        await asyncio.get_running_loop().run_in_executor(self._executor, shut)
        self._executor.shutdown(wait=True)
