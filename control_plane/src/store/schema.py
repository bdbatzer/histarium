"""SQLite schema of the control-plane state: two databases, split by who may read them (roadmap step 4c).

``state.db`` (``/var/lib/histarium``, the operator container only, mode 0600) holds everything that is
operator authority or operator history. ``access.db`` (``/var/lib/histarium-shared``, mode 0640, group
``histarium-proxy``) holds only what the sandbox-facing proxy must read to authorize a request: token checks,
sandbox policy snapshots and access state, the revocation epoch and the cutoffs it acknowledges. The proxy
opens ``access.db`` read-only (and its mount is read-only); every write, including the proxy's cutoff
acknowledgements, is made by the operator process (the proxy asks over the RPC,
``shared_data/control_plane_rpc.py``). The operator's connection opens ``state.db`` and attaches
``access.db`` as ``access``, so one transaction changes both; both use a rollback journal (``TRUNCATE``),
which makes a transaction that spans the two files atomic (SQLite's super-journal; WAL would not), and lets
the proxy read ``access.db`` without write access to anything.

``access.db``
    ``meta``             schema version and the revocation epoch (bumped on every token revocation or access
                         cutoff, so open streams and tunnels in both containers are re-checked).
    ``sandboxes``        per sandbox: launcher-observed state, access (enabled / suspended / cut_off), the
                         definition snapshot taken at start (secret rules, harnesses, extra domains, the freeze
                         timeout) and ``budget_reached`` (the live run reached its budget: the proxy holds its model
                         requests until the operator continues it).
    ``session_tokens``   SHA-256 of each session token (never the token), bound to sandbox, session, harness and
                         provider; revocation time. Ending a session revokes its tokens in the same transaction.
    ``cutoffs``          one row per freeze (a suspension) or graceful stop; each side acknowledges it after closing
                         that sandbox's connections it holds (``ack_at`` / ``streams_closed``: the proxy, written
                         by the operator on its behalf; ``operator_ack_at`` / ``operator_streams_closed``).

``state.db``
    ``meta``             schema version, operator user handle.
    ``sandboxes``        the operator's side of each sandbox: when its state was observed, why access changed,
                         when it started, its live run, a freeze or shut down the launcher has not confirmed
                         yet (``OutcomeRequest``, kept and retried until it is), and while it is frozen why and
                         until when (``Suspension``: its trigger and the freeze timeout's deadline), and what its
                         live run has used and may use (``RunUsage``).
    ``sessions``         harness sessions: runner-reported process state, hook-reported status, ``last_prompt``.
    ``approvals``        exit-point approval requests (``ApprovalRequest``) plus decision and use times.
    ``security_events``  append-only (triggers refuse UPDATE and DELETE).
    ``hook_events``      sandbox-reported hook events with receiver-assigned provenance.
    ``stops``            ``StopResult`` of every whole-sandbox stop.
    ``settings``         operator settings (approval holds, credential notices).
    ``runs``             the index of recorded runs; the timelines are one SQLite file per run (``src/runs/``).
    ``operator_credentials``, ``operator_sessions``, ``enrollment_codes``, ``webauthn_challenges``: passkeys,
                         browser sessions (SHA-256 of the cookie), one-time codes and challenges (SHA-256).
    ``push_subscriptions`` the browsers that get Web Push notifications, each bound to the passkey that
                         subscribed it (removing the passkey removes them).

There are no migrations. A store with another ``schema_version`` is refused at start-up; the operator resets
the state (``Store`` says how) and starts afresh.
"""

from __future__ import annotations

SCHEMA_VERSION = 11  # 11: push_subscriptions, run usage and budgets

ACCESS_SCHEMA = """
CREATE TABLE IF NOT EXISTS access.meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS access.sandboxes (
    name TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    access TEXT NOT NULL DEFAULT 'enabled' CHECK (access IN ('enabled', 'suspended', 'cut_off')),
    definition_json TEXT,
    definition_sha256 TEXT,
    budget_reached INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS access.session_tokens (
    token_hash TEXT PRIMARY KEY,
    sandbox TEXT NOT NULL,
    session_id TEXT NOT NULL,
    harness TEXT NOT NULL,
    provider TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    revoked_at TEXT,
    revoke_reason TEXT
);
CREATE INDEX IF NOT EXISTS access.session_tokens_sandbox ON session_tokens(sandbox);
CREATE INDEX IF NOT EXISTS access.session_tokens_session ON session_tokens(session_id);

CREATE TABLE IF NOT EXISTS access.cutoffs (
    cutoff_id INTEGER PRIMARY KEY AUTOINCREMENT,
    sandbox TEXT NOT NULL,
    reason TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    sessions_suspended INTEGER NOT NULL,
    sessions_revoked INTEGER NOT NULL,
    approvals_canceled INTEGER NOT NULL,
    ack_at TEXT,
    streams_closed INTEGER,
    operator_ack_at TEXT,
    operator_streams_closed INTEGER
);
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sandboxes (
    name TEXT PRIMARY KEY,
    state_observed_at TEXT NOT NULL,
    access_changed_at TEXT,
    access_reason TEXT,
    started_at TEXT,
    run_id TEXT,
    outcome_request_json TEXT,
    suspension_json TEXT,
    usage_json TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    sandbox TEXT NOT NULL REFERENCES sandboxes(name),
    harness TEXT NOT NULL,
    process_state TEXT NOT NULL,
    harness_status TEXT NOT NULL,
    status_reported_at TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    exit_code INTEGER,
    last_hook_seq INTEGER,
    last_prompt TEXT
);
CREATE INDEX IF NOT EXISTS sessions_sandbox ON sessions(sandbox);

CREATE TABLE IF NOT EXISTS approvals (
    request_id TEXT PRIMARY KEY,
    sandbox TEXT NOT NULL,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    operation_json TEXT NOT NULL,
    operation_digest TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    state TEXT NOT NULL,
    decided_at TEXT,
    consumed_at TEXT
);
CREATE INDEX IF NOT EXISTS approvals_state ON approvals(state, sandbox);

CREATE TABLE IF NOT EXISTS security_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    sandbox TEXT NOT NULL,
    session_id TEXT,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    event_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS security_events_sandbox ON security_events(sandbox, seq);
CREATE TRIGGER IF NOT EXISTS security_events_no_update BEFORE UPDATE ON security_events
BEGIN SELECT RAISE(ABORT, 'security_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS security_events_no_delete BEFORE DELETE ON security_events
BEGIN SELECT RAISE(ABORT, 'security_events is append-only'); END;

CREATE TABLE IF NOT EXISTS hook_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    sandbox TEXT NOT NULL,
    session_id TEXT NOT NULL,
    report_seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    received_at TEXT NOT NULL,
    record_json TEXT NOT NULL,
    UNIQUE (session_id, report_seq)
);

CREATE TABLE IF NOT EXISTS stops (
    stop_id INTEGER PRIMARY KEY AUTOINCREMENT,
    sandbox TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    result_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    sandbox TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    end_reason TEXT,
    definition_sha256 TEXT NOT NULL,
    seal_digest TEXT
);
CREATE INDEX IF NOT EXISTS runs_sandbox ON runs(sandbox, started_at);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operator_credentials (
    credential_id TEXT PRIMARY KEY,
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL,
    label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS operator_sessions (
    session_hash TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enrollment_codes (
    code_hash TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    endpoint TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
    challenge_hash TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    bound_to TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
"""
