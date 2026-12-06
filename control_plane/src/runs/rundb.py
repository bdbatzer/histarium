"""One run's recorded timeline on disk: ``<state_dir>/runs/<sandbox>/<run-id>/``.

Layout::

    run.db                SQLite (WAL): the timeline, the agents, and the recorders' bookkeeping
    blobs/<aa>/<sha256>   content (tool results, file versions) once per distinct content, zlib-compressed,
                          named by the SHA-256 of the uncompressed bytes

**Why SQLite per run (not a table in ``state.db``).** A live run gets a lot
of writes (model traffic, file versions, commits, sessions, approvals and
events); a database per run keeps them off ``state.db``, whose writes the
security path (events, token revocation, cutoffs) needs, so a burst of
recording can never delay them. Only the operator process writes runs, from
its recorder's queue thread with short ``BEGIN IMMEDIATE`` transactions and
``busy_timeout`` (the proxy sends its parsed traffic over the RPC).
Deleting a past run is removing its directory; sealing is local to the file.
The main store keeps only the index (``runs`` table).

Tables
    ``meta``        run id, sandbox, and once sealed: ``seal_digest`` then ``sealed_at``.
    ``entries``     the timeline (append-only: triggers refuse UPDATE and DELETE).
    ``agents``      one row per agent (session, subagent, utility), parent links and provenance.
    ``streams``     request-stream key -> agent (sandbox-facing bookkeeping, ``traffic.py``).
    ``seen``        per agent and content fingerprint, how many times it was recorded (``traffic.py``).
    ``spawns``      subagent-spawning tool calls and the agent each one started.
    ``threads``     Codex threads spawned in a session: agent path (``/root/<task_name>``) -> agent (``traffic.py``).
    ``tool_paths``  workspace paths named by edit tool calls, for attributing file versions.
    ``shell_calls`` shell tool calls' command text (redacted), for attributing shell edits and commits.
    ``handbacks``   Claude Code subagents' SubagentHandback reports (redacted), to link the parent's message.
    ``files``       the workspace watcher's last known state per path (``workspace.py``).
    ``commits``     commit ids already known in this run.

**Sealed means read-only.** ``seal()`` records the digest (SHA-256 chained over
every entry in ``seq`` order, ``entry_digest``) and then ``sealed_at``; from then
on triggers refuse every INSERT, UPDATE and DELETE on every table, so a late
write fails instead of changing a sealed run.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import secrets
import shutil
import sqlite3
import zlib
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from pydantic import BaseModel

DB_NAME = "run.db"
BUSY_TIMEOUT_MS = 10_000

_TABLES = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE entries (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    agent_id TEXT,
    kind TEXT NOT NULL,
    provenance TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX entries_at ON entries(at, seq);
CREATE INDEX entries_agent ON entries(agent_id, seq);
CREATE INDEX entries_kind ON entries(kind, seq);
CREATE TABLE agents (
    agent_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    role TEXT NOT NULL,
    parent_agent_id TEXT,
    parent_tool_use_id TEXT,
    link TEXT NOT NULL,
    label TEXT,
    harness TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    result_tool_use_id TEXT,
    handback_tool_use_id TEXT,
    signature TEXT
);
CREATE TABLE streams (stream_key TEXT PRIMARY KEY, agent_id TEXT NOT NULL);
CREATE TABLE seen (agent_id TEXT NOT NULL, fingerprint TEXT NOT NULL, count INTEGER NOT NULL,
                   PRIMARY KEY (agent_id, fingerprint));
CREATE TABLE spawns (tool_use_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, parent_agent_id TEXT NOT NULL,
                     prompt TEXT NOT NULL, label TEXT, task_name TEXT, child_agent_id TEXT);
CREATE TABLE threads (session_id TEXT NOT NULL, agent_path TEXT NOT NULL, agent_id TEXT NOT NULL,
                      PRIMARY KEY (session_id, agent_path));
CREATE TABLE tool_paths (path TEXT NOT NULL, at TEXT NOT NULL, agent_id TEXT NOT NULL, tool_use_id TEXT NOT NULL);
CREATE INDEX tool_paths_path ON tool_paths(path, at);
CREATE TABLE shell_calls (at TEXT NOT NULL, agent_id TEXT NOT NULL, tool_use_id TEXT NOT NULL, command TEXT NOT NULL);
CREATE INDEX shell_calls_at ON shell_calls(at);
CREATE TABLE handbacks (tool_use_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, agent_id TEXT NOT NULL,
                        text TEXT NOT NULL, linked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE files (path TEXT PRIMARY KEY, kind TEXT NOT NULL, sha256 TEXT, size INTEGER NOT NULL,
                    key_json TEXT NOT NULL, binary INTEGER NOT NULL, link TEXT);
CREATE TABLE commits (commit_id TEXT PRIMARY KEY);
CREATE TABLE commit_staging (seq INTEGER PRIMARY KEY AUTOINCREMENT, commit_id TEXT NOT NULL UNIQUE,
                             payload_json TEXT NOT NULL);
CREATE TABLE commit_staging_parents (commit_id TEXT NOT NULL, parent TEXT NOT NULL, UNIQUE (commit_id, parent));
CREATE INDEX commit_staging_parents_parent ON commit_staging_parents(parent);
"""
_ALL_TABLES = ("meta", "entries", "agents", "streams", "seen", "spawns", "threads", "tool_paths", "shell_calls",
               "handbacks", "files", "commits", "commit_staging", "commit_staging_parents")


def _triggers() -> list[str]:
    sealed = "EXISTS (SELECT 1 FROM meta WHERE key = 'sealed_at')"
    statements = [
        "CREATE TRIGGER entries_no_update BEFORE UPDATE ON entries BEGIN SELECT RAISE(ABORT, 'append-only'); END",
        "CREATE TRIGGER entries_no_delete BEFORE DELETE ON entries BEGIN SELECT RAISE(ABORT, 'append-only'); END",
    ]
    for table in _ALL_TABLES:
        for op in ("INSERT", "UPDATE", "DELETE"):
            statements.append(
                f"CREATE TRIGGER {table}_sealed_{op.lower()} BEFORE {op} ON {table} WHEN {sealed} "
                "BEGIN SELECT RAISE(ABORT, 'run is sealed'); END"
            )
    return statements


class RunSealedError(RuntimeError):
    """A write reached a sealed run."""


def run_dir(runs_root: Path, sandbox: str, run_id: str) -> Path:
    return runs_root / sandbox / run_id


def entry_digest(rows: Iterable[sqlite3.Row]) -> str:
    """SHA-256 chain over entries in seq order: each step hashes the previous digest and the entry's columns."""
    digest = "0" * 64
    for row in rows:
        line = "\t".join(
            (digest, str(row["seq"]), row["at"], row["agent_id"] or "", row["kind"], row["provenance"],
             row["payload_json"])
        )  # fmt: skip
        digest = hashlib.sha256(line.encode("utf-8", errors="surrogateescape")).hexdigest()
    return digest


class RunDb:
    """A connection to one run's database plus its blob directory. Not thread-safe: one per thread."""

    def __init__(self, root: Path, conn: sqlite3.Connection) -> None:
        self.root = root
        self.conn = conn

    @classmethod
    def create(cls, root: Path, *, run_id: str, sandbox: str) -> RunDb:
        root.mkdir(parents=True, exist_ok=False, mode=0o700)
        (root / "blobs").mkdir(mode=0o700)
        fd = os.open(root / DB_NAME, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        db = cls._connect(root)
        with db.write() as cur:
            for statement in [s for s in _TABLES.split(";") if s.strip()] + _triggers():
                cur.execute(statement)
            cur.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", [("run_id", run_id), ("sandbox", sandbox)])
        return db

    @classmethod
    def open(cls, root: Path) -> RunDb:
        if not (root / DB_NAME).is_file():
            raise FileNotFoundError(root / DB_NAME)
        return cls._connect(root)

    @classmethod
    def _connect(cls, root: Path) -> RunDb:
        conn = sqlite3.connect(root / DB_NAME, timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None,
                               check_same_thread=False)  # fmt: skip
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        return cls(root, conn)

    def close(self) -> None:
        self.conn.close()

    @contextmanager
    def write(self) -> Iterator[sqlite3.Cursor]:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            yield cur
        except sqlite3.IntegrityError as exc:
            cur.execute("ROLLBACK")
            if "run is sealed" in str(exc):
                raise RunSealedError(str(self.root)) from None
            raise
        except BaseException:
            cur.execute("ROLLBACK")
            raise
        else:
            cur.execute("COMMIT")
        finally:
            cur.close()

    def one(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self.conn.execute(sql, tuple(params)).fetchone()
        return row

    def all(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        return list(self.conn.execute(sql, tuple(params)).fetchall())

    # -- entries --------------------------------------------------------------------

    @staticmethod
    def append(cur: sqlite3.Cursor, *, at: str, agent_id: str | None, provenance: str, payload: BaseModel) -> int:
        kind = str(payload.kind)  # type: ignore[attr-defined]
        cur.execute(
            "INSERT INTO entries (at, agent_id, kind, provenance, payload_json) VALUES (?, ?, ?, ?, ?)",
            (at, agent_id, kind, provenance, payload.model_dump_json()),
        )
        return int(cur.lastrowid or 0)

    def meta(self, key: str) -> str | None:
        row = self.one("SELECT value FROM meta WHERE key = ?", (key,))
        return row["value"] if row is not None else None

    @property
    def sealed(self) -> bool:
        return self.meta("sealed_at") is not None

    def digest(self) -> str:
        return entry_digest(self.conn.execute("SELECT * FROM entries ORDER BY seq"))

    def seal(self, *, at: str) -> str:
        """Record the digest and make the run read-only. Sealing twice returns the recorded digest."""
        existing = self.meta("seal_digest")
        if existing is not None and self.sealed:
            return existing
        with self.write() as cur:
            digest = entry_digest(cur.execute("SELECT * FROM entries ORDER BY seq").fetchall())
            cur.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('seal_digest', ?)", (digest,))
            cur.execute("INSERT INTO meta (key, value) VALUES ('sealed_at', ?)", (at,))
        with contextlib.suppress(sqlite3.Error):
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return digest

    # -- blobs ------------------------------------------------------------------------

    def blob_path(self, sha256: str) -> Path:
        return self.root / "blobs" / sha256[:2] / sha256

    @staticmethod
    def hash(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def put_blob(self, data: bytes) -> str:
        """Store *data* once (compressed); returns its SHA-256. Safe against a concurrent writer of the same blob."""
        sha256 = self.hash(data)
        target = self.blob_path(sha256)
        if target.exists():
            return sha256
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = target.with_name(f".{sha256}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        with open(tmp, "xb") as handle:
            handle.write(zlib.compress(data, 6))
        os.replace(tmp, target)
        return sha256

    def read_blob(self, sha256: str) -> bytes | None:
        try:
            raw = self.blob_path(sha256).read_bytes()
        except FileNotFoundError:
            return None
        return zlib.decompress(raw)

    def read_blob_bounded(self, sha256: str, limit: int) -> bytes | None | BlobTooLarge:
        """The blob's content if it is at most *limit* bytes, ``BlobTooLarge`` if it is larger (only that much is
        ever decompressed), None if there is no such blob. For views of stored versions (diffs, line counts, the
        content view), which never need to hold a huge file."""
        try:
            handle = open(self.blob_path(sha256), "rb")  # noqa: SIM115 - closed below
        except FileNotFoundError:
            return None
        with handle:
            inflate = zlib.decompressobj()
            out = bytearray()
            while chunk := handle.read(BLOB_CHUNK):
                out += inflate.decompress(chunk, limit + 1 - len(out))
                if len(out) > limit:
                    return BlobTooLarge()
                while inflate.unconsumed_tail:
                    out += inflate.decompress(inflate.unconsumed_tail, limit + 1 - len(out))
                    if len(out) > limit:
                        return BlobTooLarge()
            out += inflate.flush()
            return BlobTooLarge() if len(out) > limit else bytes(out)


BLOB_CHUNK = 1024 * 1024


class BlobTooLarge:
    """A stored blob larger than the reader asked to hold (``RunDb.read_blob_bounded``)."""


class BlobWriter:
    """Content written in pieces into a run's blob store (compressed, named by its SHA-256 at ``finish``), holding
    one piece at a time; the same format as ``RunDb.put_blob``. ``abort`` (or a failed ``finish``) leaves nothing.
    Safe against a concurrent writer of the same blob."""

    def __init__(self, run_root: Path) -> None:
        self._blobs = run_root / "blobs"
        self._blobs.mkdir(exist_ok=True, mode=0o700)
        self._tmp = self._blobs / f".incoming.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        self._handle = open(self._tmp, "xb")  # noqa: SIM115 - closed by finish or abort
        self._digest = hashlib.sha256()
        self._deflate = zlib.compressobj(6)
        self.size = 0

    def write(self, chunk: bytes) -> None:
        try:
            self._digest.update(chunk)
            self.size += len(chunk)
            self._handle.write(self._deflate.compress(chunk))
        except BaseException:
            self.abort()
            raise

    def finish(self) -> tuple[str, int]:
        try:
            self._handle.write(self._deflate.flush())
            self._handle.close()
            sha256 = self._digest.hexdigest()
            target = self._blobs / sha256[:2] / sha256
            if target.exists():
                self._tmp.unlink()
            else:
                target.parent.mkdir(exist_ok=True, mode=0o700)
                os.replace(self._tmp, target)
        except BaseException:
            self.abort()
            raise
        return sha256, self.size

    def abort(self) -> None:
        with contextlib.suppress(OSError):
            self._handle.close()
        self._tmp.unlink(missing_ok=True)


def write_blob_stream(run_root: Path, chunks: Iterable[bytes]) -> tuple[str, int]:
    """Store content given in chunks into the run's blob store, holding one chunk at a time: ``(sha256, size)``.
    Used for workspace file versions of any size."""
    writer = BlobWriter(run_root)
    try:
        for chunk in chunks:
            writer.write(chunk)
    except BaseException:
        writer.abort()
        raise
    return writer.finish()


def create_run(runs_root: Path, sandbox: str, run_id: str) -> None:
    RunDb.create(run_dir(runs_root, sandbox, run_id), run_id=run_id, sandbox=sandbox).close()


def remove_run(runs_root: Path, sandbox: str, run_id: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        shutil.rmtree(run_dir(runs_root, sandbox, run_id))
