// A mock of the control plane's operator port for UI tests and screenshots. NOT the real thing: it serves the
// built UI with the same security headers and enforces the same CSRF rules, then answers the API with canned
// data. Run: `node e2e/mock-server.mjs [port]`. Test hooks live under /__mock/*.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WebSocketServer } from "ws";

const PORT = Number(process.argv[2] ?? process.env.MOCK_PORT ?? 8765);
const ORIGIN = `http://localhost:${PORT}`;
const STATIC = fileURLToPath(new URL("../../control_plane/src/operator_app/static", import.meta.url));

// Keep in sync with control_plane/src/operator_app/guard.py (CONTENT_SECURITY_POLICY); e2e/csp.test.ts checks it.
const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
  "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const HEADERS = {
  "content-security-policy": CSP,
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "cache-control": "no-store",
  // Keep in sync with guard.py (SECURITY_HEADERS); tests/static.test.ts checks it.
  "permissions-policy": "camera=(), microphone=(), geolocation=(), usb=(), payment=(), clipboard-read=(self)",
};
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".txt": "text/plain",
  ".png": "image/png", ".svg": "image/svg+xml", ".webmanifest": "application/manifest+json" };

const now = () => new Date().toISOString();
const ago = (s) => new Date(Date.now() - s * 1000).toISOString();
const SID1 = "a1b2c3d4e5f60718";
const SID2 = "b2c3d4e5f6071829";
const SID3 = "c3d4e5f607182930";
const LONG_PROMPT = "Refactor the login route to use the new session middleware, then add tests for the expired-token and wrong-audience cases and update the docs";
const GREETING = "\x1b[1;32mhistarium mock\x1b[0m terminal\r\n\x1b[31mred\x1b[0m \x1b[34mblue\x1b[0m $ ";

const policy = (domains) => ({
  providers: ["anthropic", "openai", "google"], extra_domains: domains, secret_rules: [{ name: "aws-key", action: "block" }, { name: "private-key", action: "stop_sandbox" }, { name: "prod-db", action: "warn" }],
  mcp_tools: [],
  limits: { memory_mib: 16384, cpus: 8, pids: 1024 },
  freeze_timeout_minutes: 60, budget: null, recording_exclude: [],
});
const session = (id, sandbox, harness, status, extra = {}) => ({
  session_id: id, sandbox, harness, process_state: "running", harness_status: status, status_reported_at: ago(20),
  started_at: ago(600), ended_at: null, exit_code: null, last_prompt: null, ...extra,
});

const fresh = () => ({
  authenticated: true, enrolled: true, nextSeq: 100, nextSession: 1, stopCalls: [], sessionOpens: [], sessionStops: [], attaches: [],
  resizes: [], uploads: [], decisions: [], inputs: [], interrupts: [], runRequests: [],
  // Provider status and sign-in (provider_routes.py): what "New session" asks first. Both work by default.
  providers: {
    anthropic: { state: "ok", credential: "claude_sign_in", sign_in: "paste_code", reason: null },
    openai: { state: "ok", credential: "chatgpt_login", sign_in: "device_code", reason: null },
    google: { state: "ok", credential: "google_sign_in", sign_in: "paste_code", reason: null },
  },
  statusChecks: [], signIns: [], signInCodes: [], flows: {}, notices: [], startRefusal: null,
  // The recorded runs of web-app (replay): the live one and a past one, each with its timeline and blobs.
  runs: recordedRuns(),
  // Per-session terminal output the "runner" replays to every new attachment (like the real scrollback).
  scrollback: { [SID1]: GREETING, [SID2]: GREETING },
  sandboxes: [
    {
      name: "web-app", workspace: "web-app", image: "histarium-sandbox-base:latest", harnesses: ["claude-code", "codex", "antigravity"],
      state: "running", state_observed_at: now(), access: "enabled", suspension: null, outcome_request: null, policy: policy(["github.com", "registry.npmjs.org"]),
      sessions: [
        session(SID1, "web-app", "claude-code", "working", { last_prompt: LONG_PROMPT, started_at: ago(300) }),
        session(SID2, "web-app", "codex", "unavailable", { started_at: ago(1200) }),
      ], pending_approvals: 0,
    },
    {
      name: "data-pipeline", workspace: "data-pipeline", image: "histarium-sandbox-base:latest", harnesses: ["claude-code"],
      state: "stopped", state_observed_at: now(), access: "enabled", suspension: null, outcome_request: null, policy: policy([]), sessions: [], pending_approvals: 0,
    },
  ],
  approvals: [],
  events: [
    { seq: 3, event: { event_id: "e3", sandbox: "web-app", session_id: SID1, source: "control_plane", kind: "secret_rule_match", severity: "critical", occurred_at: ago(300), summary: "Secret rule aws-key matched in a model request (blocked)", rule_name: "aws-key", rule_action: "block" } },
    { seq: 2, event: { event_id: "e2", sandbox: "web-app", session_id: null, source: "control_plane", kind: "egress_denied", severity: "warning", occurred_at: ago(900), summary: "Connection to pastebin.com:443 refused (not in extra_domains)", rule_name: null, rule_action: null } },
    { seq: 1, event: { event_id: "e1", sandbox: "web-app", session_id: null, source: "launcher", kind: "sandbox_state_changed", severity: "info", occurred_at: ago(1200), summary: "Sandbox started", rule_name: null, rule_action: null } },
  ],
});
// ---- recorded runs (replay) ----------------------------------------------------------------------------------
// A small timeline per run, served like the control plane's runs API: files, file history and commits AT a time
// (by the entries' `at`), version diffs, agents, and the live run's SSE stream of new entries.
const LIVE_RUN = "1".repeat(32);
const PAST_RUN = "2".repeat(32);
const SUB = "5".repeat(32);
const UTIL = "6".repeat(32);
const PY_SUB = "9".repeat(32); // Codex spawn_agent threads (short-lived): python_summary and docs_summary
const DOCS_SUB = "d".repeat(32);
const BLOBS = {}; // hash -> text
let blobCount = 0;
function blob(text) {
  blobCount += 1;
  const hash = blobCount.toString(16).padStart(64, "c");
  BLOBS[hash] = text;
  return hash;
}
const SERVER_V0 = blob('import express from "express";\nconst port = 3000;\nconst app = express();\n');
const SERVER_V1 = blob('import express from "express";\nconst port = Number(process.env.PORT ?? 3000);\nconst app = express();\n');
const SERVER_V2 = blob('import express from "express";\nconst port = Number(process.env.PORT ?? 3000);\nconst host = "0.0.0.0";\nconst app = express();\n');
const LOGIN = blob("export function login(user: string) {\n  return user.trim();\n}\n");
const NOTES = blob("# Old notes\nNothing to see.\n");
const DATA_V0 = blob("binary-ish");
const DATA_V1 = blob("binary-ish, changed");
const PAST_NOTES = blob("first line\n");

function fileVersion(seq, at, path, change, content, previous, agent = null) {
  return {
    seq, at, run_id: "", agent_id: agent, kind: "file_version", provenance: "observed",
    payload: { kind: "file_version", path, change, size: content ? (BLOBS[content] ?? "").length : change === "deleted" ? null : 9_000_000,
      content_hash: content, previous_hash: previous, binary: path.endsWith(".bin"), symlink: null, agent_id: agent, tool_use_id: agent ? `toolu_${seq}` : null,
      attribution: agent ? "inferred" : null },
  };
}
function commit(seq, at, id, message, agent = null) {
  return {
    seq, at, run_id: "", agent_id: agent, kind: "commit", provenance: "observed",
    payload: { kind: "commit", commit_id: id.repeat(40).slice(0, 40), claimed_at: ago(400000), author: "Agent <agent@example.com>", message,
      agent_id: agent, tool_use_id: agent ? "toolu_c" : null, attribution: agent ? "inferred" : null },
  };
}
// Conversation and agent entries (replay step 3, the agent graph).
const GREP_RESULT = blob('[\n  "src/middleware/session.ts:12: export function validateSession(token) {",\n  "src/routes/login.ts:3"\n]');
function entry(seq, at, agent, payload, provenance = "observed") {
  return { seq, at, run_id: "", agent_id: agent, kind: payload.kind, provenance, payload };
}
const message = (role, text, extra = {}) => ({ kind: "message", role, text, from_agent_id: null, ...extra });
const toolCall = (id, name, input) => ({ kind: "tool_call", tool_use_id: id, name, input: JSON.stringify(input), paths: [] });
const toolResult = (id, hash, preview, format = "text") =>
  ({ kind: "tool_result", tool_use_id: id, is_error: false, content_hash: hash, size: (BLOBS[hash] ?? "").length, format, preview });
const started = (a) => ({ kind: "agent_started", agent_id: a.agent_id, session_id: a.session_id, role: a.role,
  parent_agent_id: a.parent_agent_id, parent_tool_use_id: a.parent_tool_use_id, link: a.link, label: a.label, harness: a.harness });
const ended = (a) => ({ kind: "agent_ended", agent_id: a.agent_id, session_id: a.session_id, link: a.link });
const agentView = (agent_id, session_id, role, parent, label, harness, startedAt, endedAt = null) => ({
  agent_id, session_id, role, parent_agent_id: parent, parent_tool_use_id: role === "subagent" ? "toolu_t" : null,
  link: role === "session" ? "observed" : "inferred", label, harness, started_at: startedAt, ended_at: endedAt, result_tool_use_id: null });
const SPAWN = "Find where sessions are validated and report the file and function names.";

function recordedRuns() {
  // The live run: a Claude Code session (SID1) whose Explore subagent (SUB) ran and ended, with side requests (UTIL);
  // a second harness session (Codex, SID2). Sequence numbers follow the write order, not time (as in the recorder).
  const s1 = agentView(SID1, SID1, "session", null, "claude-code", "claude-code", ago(3500));
  const s2 = agentView(SID2, SID2, "session", null, "codex", "codex", ago(3400));
  const util = agentView(UTIL, SID1, "utility", SID1, "side requests", "claude-code", ago(3300));
  const sub = agentView(SUB, SID1, "subagent", SID1, "Explore", "claude-code", ago(2500), ago(2300));
  // Codex's two parallel spawn_agent threads, 8 s and 12 s long; the second had a security event. The first one's
  // task was encrypted (no prompt recorded), the second's plaintext.
  const py = agentView(PY_SUB, SID2, "subagent", SID2, "python_summary", "codex", ago(2700), ago(2692));
  const docs = agentView(DOCS_SUB, SID2, "subagent", SID2, "docs_summary", "codex", ago(2699), ago(2687));
  const live = [
    fileVersion(4, ago(3000), "src/server.ts", "modified", SERVER_V1, SERVER_V0, SID1),
    fileVersion(5, ago(2400), "src/routes/login.ts", "added", LOGIN, null, SUB),
    commit(6, ago(2000), "a", "Add login route\n\nWith a body.", SID1),
    fileVersion(7, ago(1800), "src/server.ts", "modified", SERVER_V2, SERVER_V1),
    fileVersion(8, ago(1200), "docs/old-notes.md", "deleted", null, NOTES),
    fileVersion(9, ago(900), "assets/data.bin", "modified", DATA_V1, DATA_V0),
    entry(10, ago(3500), SID1, started(s1)),
    entry(11, ago(3450), SID1, message("user", LONG_PROMPT)),
    entry(12, ago(3440), SID1, message("assistant", "I'll look at the session middleware first.")),
    entry(13, ago(3400), SID2, started(s2)),
    entry(14, ago(3390), SID2, message("user", "Add a health check endpoint")),
    entry(15, ago(3300), UTIL, started(util)),
    entry(16, ago(3300), UTIL, message("user", "Write a 5-word title for this conversation.")),
    entry(17, ago(3299), UTIL, message("assistant", "Login route session refactor")),
    entry(18, ago(2510), SID1, toolCall("toolu_t", "Agent", { subagent_type: "Explore", description: "Find validation", prompt: SPAWN })),
    entry(19, ago(2500), SUB, started(sub)),
    entry(20, ago(2500), SUB, message("user", SPAWN)),
    entry(21, ago(2490), SUB, toolCall("toolu_g", "Grep", { pattern: "validateSession", path: "src" })),
    entry(22, ago(2480), SUB, toolResult("toolu_g", GREP_RESULT, '["src/middleware/session.ts:12: export function validat', "json")),
    entry(23, ago(2310), SUB, message("assistant", "validateSession in src/middleware/session.ts")),
    entry(24, ago(2300), SUB, ended(sub)),
    entry(25, ago(300), SID1, { kind: "security_event", event: { event_id: "e3", sandbox: "web-app", session_id: SID1,
      source: "control_plane", kind: "secret_rule_match", severity: "critical", occurred_at: ago(300),
      summary: "Secret rule aws-key matched in a model request (blocked)", rule_name: "aws-key", rule_action: "block" } }),
    entry(26, ago(2701), SID2, toolCall("call_s1", "spawn_agent", { task_name: "python_summary", message: "gAAAAABencrypted" })),
    entry(27, ago(2701), SID2, toolCall("call_s2", "spawn_agent", { task_name: "docs_summary", message: "Summarize the docs folder" })),
    entry(28, ago(2700), PY_SUB, started(py)),
    entry(29, ago(2698), PY_SUB, toolCall("call_py", "exec", "text(await tools.exec_command({cmd: \"rg --files -g '*.py'\"}));")),
    entry(30, ago(2692), PY_SUB, message("assistant", "Python: 3 modules.")),
    entry(31, ago(2692), PY_SUB, ended(py)),
    entry(32, ago(2699), DOCS_SUB, started(docs)),
    entry(33, ago(2699), DOCS_SUB, message("user", "Summarize the docs folder")),
    entry(34, ago(2690), DOCS_SUB, { kind: "security_event", event: { event_id: "e4", sandbox: "web-app", session_id: SID2,
      source: "control_plane", kind: "egress_denied", severity: "warning", occurred_at: ago(2690),
      summary: "CONNECT pastebin.com:443 denied", rule_name: null, rule_action: null } }),
    entry(35, ago(2687), DOCS_SUB, message("assistant", "Docs: a README only.")),
    entry(36, ago(2687), DOCS_SUB, ended(docs)),
    entry(37, ago(2686), SID2, message("user", "Python: 3 modules.", { from_agent_id: PY_SUB })),
  ];
  // The past run: one Claude Code session for the whole run (it closed when the run ended).
  const past1 = agentView(SID1, SID1, "session", null, "claude-code", "claude-code", ago(89500), ago(86000));
  const past = [
    entry(1, ago(89500), SID1, started(past1)),
    fileVersion(2, ago(89000), "notes.txt", "added", PAST_NOTES, null, SID1),
    commit(3, ago(88000), "b", "Initial notes", SID1),
    entry(4, ago(89400), SID1, message("user", "Start a notes file")),
    entry(5, ago(86000), SID1, ended(past1)),
  ];
  return [
    { summary: { sandbox: "web-app", run_id: LIVE_RUN, status: "live", started_at: ago(3600), ended_at: null, end_reason: null,
        definition_sha256: "0".repeat(64), seal_digest: null, entry_counts: { file_version: 5, commit: 1 }, agent_count: 6, last_seq: 37 },
      entries: live, agents: [s1, s2, util, sub, py, docs], streams: new Set() },
    { summary: { sandbox: "web-app", run_id: PAST_RUN, status: "ended", started_at: ago(90000), ended_at: ago(86000),
        end_reason: "shut_down", definition_sha256: "0".repeat(64), seal_digest: "f".repeat(64),
        entry_counts: { file_version: 1, commit: 1 }, agent_count: 1, last_seq: 5 },
      entries: past, agents: [past1], streams: new Set() },
  ];
}

/** The agent graph at a time, like `RunManager.graph`. */
function runGraph(run, at) {
  const t = at ? Date.parse(at) : Infinity;
  const upTo = run.entries.filter((e) => Date.parse(e.at) <= t).sort(byTime);
  const count = (id, kind) => upTo.filter((e) => e.agent_id === id && e.kind === kind).length;
  const agents = run.agents.filter((a) => a.role !== "utility" && Date.parse(a.started_at) <= t).map((a) => {
    const mine = upTo.filter((e) => e.agent_id === a.agent_id);
    const prompts = mine.filter((e) => e.kind === "message" && e.payload.role === "user" && !e.payload.from_agent_id);
    const side = run.agents.find((u) => u.role === "utility" && u.parent_agent_id === a.agent_id && Date.parse(u.started_at) <= t);
    return {
      agent: { ...a, ended_at: a.ended_at && Date.parse(a.ended_at) <= t ? a.ended_at : null },
      last_prompt: prompts.at(-1)?.payload.text ?? null, last_active_at: mine.at(-1)?.at ?? null,
      file_versions: count(a.agent_id, "file_version"), commits: count(a.agent_id, "commit"),
      security_events: count(a.agent_id, "security_event"), side_agent_id: side?.agent_id ?? null,
    };
  });
  const times = [...run.entries.map((e) => e.at), ...run.agents.flatMap((a) => [a.started_at, a.ended_at]).filter(Boolean)]
    .filter((x) => Date.parse(x) > t).sort();
  return { run_id: run.summary.run_id, at: at ?? null, agents, last_change_at: upTo.at(-1)?.at ?? null, next_change_at: at ? (times[0] ?? null) : null };
}

const lines = (text) => (text ? text.replace(/\n$/, "").split("\n") : []);
/** A minimal line diff for the mock: the common head and tail are context, the middle is removed then added. */
function lineDiff(oldText, newText) {
  const a = lines(oldText), b = lines(newText);
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head += 1;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail += 1;
  const removed = a.slice(head, a.length - tail), added = b.slice(head, b.length - tail);
  if (!removed.length && !added.length) return { hunks: [], added: 0, removed: 0 };
  const ctx = head > 0 ? [{ op: "context", text: a[head - 1] }] : [];
  const out = [...ctx, ...removed.map((text) => ({ op: "remove", text })), ...added.map((text) => ({ op: "add", text }))];
  const oldLines = ctx.length + removed.length, newLines = ctx.length + added.length;
  return { added: added.length, removed: removed.length, hunks: [{ old_start: oldLines ? head - ctx.length + 1 : head, old_lines: oldLines,
    new_start: newLines ? head - ctx.length + 1 : head, new_lines: newLines, lines: out }] };
}
const byTime = (a, b) => a.at.localeCompare(b.at) || a.seq - b.seq;

function runFiles(run, at) {
  const t = at ? Date.parse(at) : Infinity;
  const versions = run.entries.filter((e) => e.kind === "file_version").sort(byTime);
  const upTo = versions.filter((e) => Date.parse(e.at) <= t);
  const byPath = new Map();
  for (const e of upTo) {
    const f = byPath.get(e.payload.path) ?? { first: e.payload, count: 0 };
    f.last = e; f.count += 1;
    byPath.set(e.payload.path, f);
  }
  const files = [...byPath.keys()].sort().map((path) => {
    const { first, last, count } = byPath.get(path);
    const now = last.payload;
    const startPresent = first.change !== "added", present = now.change !== "deleted";
    const counts = now.binary ? null : lineDiff(BLOBS[first.previous_hash] ?? "", BLOBS[now.content_hash] ?? "");
    return { path, change: !present ? "deleted" : startPresent ? "modified" : "added", start_present: startPresent,
      start_hash: first.previous_hash, present, content_hash: now.content_hash, size: now.size,
      binary: now.binary, symlink: null, added: counts?.added ?? null, removed: counts?.removed ?? null, versions: count,
      last_at: last.at, last_agent_id: last.agent_id };
  });
  const next = at ? versions.find((e) => Date.parse(e.at) > t) : undefined;
  return { run_id: run.summary.run_id, at: at ?? null, files, last_change_at: upTo.at(-1)?.at ?? null, next_change_at: next?.at ?? null };
}

function pushRunEntry(run, entry) {
  run.entries.push(entry);
  run.summary.last_seq = entry.seq;
  for (const res of run.streams) res.write(`id: ${entry.seq}\nevent: entry\ndata: ${JSON.stringify({ type: "entry", entry: { ...entry, run_id: run.summary.run_id } })}\n\n`);
}

function runApi(req, res, url, sb, rest, method) {
  if (rest === "runs") return json(res, 200, { sandbox: sb.name, runs: S.runs.map((r) => r.summary) });
  const m = rest.match(/^runs\/([0-9a-f]{32})(?:\/(.*))?$/);
  if (!m) return false;
  const run = S.runs.find((r) => r.summary.run_id === m[1]);
  if (!run) return err(res, 404, "unknown_run");
  const sub = m[2] ?? "";
  const at = url.searchParams.get("at");
  if (sub) S.runRequests.push(`${sub}${at ? "@" : ""}`);
  const withRun = (e) => ({ ...e, run_id: run.summary.run_id });
  if (sub === "" && method === "DELETE") {
    if (run.summary.status === "live") return err(res, 409, "run_live");
    if (needsStepUp(req, res, `Delete the run of ${sb.name}`)) return;
    S.runs = S.runs.filter((r) => r !== run);
    return json(res, 200, { sandbox: sb.name, run_id: m[1] });
  }
  if (sub === "") return json(res, 200, run.summary);
  if (sub === "agents") return json(res, 200, { run_id: m[1], agents: run.agents });
  if (sub === "files") return json(res, 200, runFiles(run, at));
  if (sub === "graph") return json(res, 200, runGraph(run, at));
  if (sub === "entries") {
    const agent = url.searchParams.get("agent"), kinds = url.searchParams.getAll("kind");
    const after = Number(url.searchParams.get("after") ?? 0), limit = Number(url.searchParams.get("limit") ?? 200);
    const all = run.entries.filter((e) => e.seq > after && (!agent || e.agent_id === agent) && (!kinds.length || kinds.includes(e.kind)))
      .sort((a, b) => a.seq - b.seq);
    return json(res, 200, { run_id: m[1], entries: all.slice(0, limit).map(withRun), has_more: all.length > limit });
  }
  const b = sub.match(/^blobs\/([0-9a-f]{64})$/);
  if (b) {
    if (!(b[1] in BLOBS)) return err(res, 404, "unknown_blob");
    return json(res, 200, { content_hash: b[1], size: BLOBS[b[1]].length, binary: false, text: BLOBS[b[1]] });
  }
  if (sub === "files/history") {
    const t = at ? Date.parse(at) : Infinity;
    const versions = run.entries.filter((e) => e.kind === "file_version" && e.payload.path === url.searchParams.get("path") && Date.parse(e.at) <= t)
      .sort(byTime).map(withRun);
    const first = versions[0]?.payload;
    return json(res, 200, { run_id: m[1], path: url.searchParams.get("path"), at, start_present: Boolean(first && first.change !== "added"),
      start_hash: first?.previous_hash ?? null, versions });
  }
  if (sub === "commits") {
    const t = at ? Date.parse(at) : Infinity;
    const all = run.entries.filter((e) => e.kind === "commit").sort(byTime);
    const next = at ? all.find((e) => Date.parse(e.at) > t) : undefined;
    return json(res, 200, { run_id: m[1], at, commits: all.filter((e) => Date.parse(e.at) <= t).map(withRun), next_at: next?.at ?? null });
  }
  if (sub === "diff") {
    const o = url.searchParams.get("old") || null, n = url.searchParams.get("new") || null;
    if ((o && !(o in BLOBS)) || (n && !(n in BLOBS))) return err(res, 404, "unknown_blob");
    const d = lineDiff(o ? BLOBS[o] : "", n ? BLOBS[n] : "");
    return json(res, 200, { run_id: m[1], old_hash: o, new_hash: n, binary: false, hunks: d.hunks, truncated: false });
  }
  if (sub === "live") {
    const after = Number(url.searchParams.get("after") ?? req.headers["last-event-id"] ?? 0);
    res.writeHead(200, { ...HEADERS, "content-type": "text/event-stream" });
    res.write("retry: 1000\n\n");
    for (const e of run.entries.filter((x) => x.seq > after).sort((a, b) => a.seq - b.seq)) {
      res.write(`id: ${e.seq}\nevent: entry\ndata: ${JSON.stringify({ type: "entry", entry: withRun(e) })}\n\n`);
    }
    run.streams.add(res);
    req.on("close", () => run.streams.delete(res));
    return;
  }
  return err(res, 404, "not_found");
}

let S = fresh();
const sse = new Set();
const sockets = new Map(); // ws -> { sandbox, session }

const json = (res, status, body, extra = {}) => {
  const text = body === undefined ? "" : JSON.stringify(body);
  res.writeHead(status, { ...HEADERS, "content-type": "application/json", ...extra });
  res.end(text);
};
const err = (res, status, code, detail) => json(res, status, detail ? { error: code, detail } : { error: code });
// Per-action step-up: refuse until the request carries an assertion (any, in the mock) in X-Histarium-Step-Up.
const STEP_UP_OPTIONS = { challenge: "Y2hhbGxlbmdl", timeout: 60000, rpId: "localhost", allowCredentials: [], userVerification: "required" };
const needsStepUp = (req, res, action) => {
  if (req.headers["x-histarium-step-up"]) return false;
  json(res, 403, { error: "step_up_required", detail: "confirm this action with your passkey", step_up: { action, options: STEP_UP_OPTIONS } });
  return true;
};
const readBody = (req) => new Promise((resolve) => { const chunks = []; req.on("data", (c) => chunks.push(c)); req.on("end", () => resolve(Buffer.concat(chunks))); });

function broadcast(kind, data) {
  const id = `${S.nextSeq}-0`;
  S.nextSeq += 1;
  for (const res of sse) res.write(`id: ${id}\nevent: ${kind}\ndata: ${JSON.stringify(data)}\n\n`);
}
const sandbox = (name) => S.sandboxes.find((s) => s.name === name);

async function api(req, res, url) {
  const method = req.method ?? "GET";
  const p = url.pathname;
  if (method !== "GET" && method !== "HEAD") {
    if (req.headers.origin !== ORIGIN) return err(res, 403, "bad_origin");
    if (req.headers["x-histarium-csrf"] !== "1") return err(res, 403, "csrf_header_missing");
  }
  if (p === "/api/auth/status") {
    return json(res, 200, { enrolled: S.enrolled, authenticated: S.authenticated, session_expires_at: ago(-3600), newest_device: null, rp_id: "localhost" });
  }
  if (p === "/api/auth/login/options") {
    return json(res, 200, { challenge: "Y2hhbGxlbmdl", timeout: 60000, rpId: "localhost", allowCredentials: [], userVerification: "required" });
  }
  if (p === "/api/auth/login/verify") { S.authenticated = true; return json(res, 200, { enrolled: true, authenticated: true, session_expires_at: ago(-3600), newest_device: null, rp_id: "localhost" }); }
  if (p === "/api/auth/logout") { S.authenticated = false; for (const r of sse) r.end(); sse.clear(); res.writeHead(204, HEADERS); return res.end(); }
  if (!S.authenticated) return err(res, 401, "unauthenticated");

  if (p === "/api/projects") return json(res, 200, { sandboxes: S.sandboxes, errors: [{ project: "broken-one", error: "workspace folder missing" }] });
  if (p === "/api/approvals") return json(res, 200, S.approvals);
  if (p === "/api/events") return json(res, 200, { events: S.events, has_more: false });
  if (p === "/api/live") {
    res.writeHead(200, { ...HEADERS, "content-type": "text/event-stream" });
    res.write("retry: 1000\n\n");
    for (const sb of S.sandboxes) res.write(`id: 3-0\nevent: sandbox\ndata: ${JSON.stringify({ type: "sandbox", sandbox: sb })}\n\n`);
    res.write(`id: 3-0\nevent: approvals\ndata: ${JSON.stringify({ type: "approvals", pending: S.approvals })}\n\n`);
    res.write(`id: 3-0\nevent: credential_notices\ndata: ${JSON.stringify({ type: "credential_notices", notices: S.notices })}\n\n`);
    res.write(`id: 3-0\nevent: system_alarms\ndata: ${JSON.stringify({ type: "system_alarms", alarms: [] })}\n\n`);
    sse.add(res);
    req.on("close", () => sse.delete(res));
    return;
  }
  let m = p.match(/^\/api\/providers\/([^/]+)\/(status|sign-in)(?:\/([^/]+)(\/code)?)?$/);
  if (m) {
    const [, provider, what, flowId, code] = m;
    const known = S.providers[provider];
    if (!known) return err(res, 404, "unknown_provider");
    if (what === "status" && method === "GET") {
      S.statusChecks.push(provider);
      return json(res, 200, { provider, ...known, checked_at: now() });
    }
    if (what === "sign-in" && !flowId && method === "POST") {
      const named = { openai: "OpenAI (ChatGPT)", anthropic: "Anthropic (Claude)", google: "Google (Antigravity CLI)" }[provider];
      if (needsStepUp(req, res, `Sign in to ${named} for the control plane`)) return;
      if (known.credential === "api_key") return err(res, 409, "api_key_configured");
      S.signIns.push(provider);
      const flow = provider === "openai"
        ? { flow_id: "f".repeat(32), provider, kind: "device_code", url: "https://auth.openai.com/codex/device", user_code: "WXYZ-6789" }
        : provider === "google"
          ? { flow_id: "b".repeat(32), provider, kind: "paste_code", url: "https://accounts.google.com/o/oauth2/v2/auth?state=s", user_code: null }
          : { flow_id: "a".repeat(32), provider, kind: "paste_code", url: "https://claude.com/cai/oauth/authorize?code=true&state=s", user_code: null };
      S.flows[flow.flow_id] = { ...flow, state: "pending" };
      return json(res, 201, { ...flow, expires_at: ago(-900) });
    }
    const flow = S.flows[flowId];
    if (!flow || flow.provider !== provider) return err(res, 404, "unknown_sign_in");
    if (!code && method === "GET") return json(res, 200, { flow_id: flowId, provider, state: flow.state, error: null });
    if (code && method === "POST") {
      const body = JSON.parse((await readBody(req)).toString() || "{}");
      S.signInCodes.push(body.code);
      if (body.code.endsWith("#s") || (provider === "google" && body.code.startsWith("4/"))) { flow.state = "succeeded"; signedIn(provider); }
      else flow.state = "failed";
      return json(res, 200, { flow_id: flowId, provider, state: flow.state, error: flow.state === "failed" ? "Anthropic refused the code (HTTP 400); start the sign-in again" : null });
    }
  }
  m = p.match(/^\/api\/approvals\/([^/]+)\/decision$/);
  if (m && method === "POST") {
    const body = JSON.parse((await readBody(req)).toString() || "{}");
    if (body.verdict === "approve" && needsStepUp(req, res, `Approve request for ${body.sandbox}`)) return;
    S.decisions.push(body);
    S.approvals = S.approvals.filter((a) => a.request_id !== m[1]);
    broadcast("approvals", { type: "approvals", pending: S.approvals });
    return json(res, 200, { request_id: m[1], outcome: "applied", state: body.verdict === "approve" ? "approved" : "denied" });
  }
  m = p.match(/^\/api\/sandboxes\/([^/]+)(?:\/(.*))?$/);
  if (m) {
    const sb = sandbox(m[1]);
    if (!sb) return err(res, 404, "unknown_sandbox");
    const rest = m[2] ?? "";
    if (rest === "" && method === "GET") return json(res, 200, sb);
    if (rest === "start" && method === "POST") {
      // Like the control plane passing on a launcher refusal: its reason code and fixed message (/__mock/set).
      if (S.startRefusal) {
        return json(res, 502, { error: "launcher_refused", detail: `launcher could not start ${sb.name}: ${S.startRefusal.message}`,
          launcher: S.startRefusal });
      }
      if (sb.access === "suspended") return err(res, 409, "access_suspended");
      // Like the control plane: a start after a security stop needs a step-up.
      if (sb.access === "cut_off" && needsStepUp(req, res, `Start ${sb.name} after a security stop (its earlier tokens stay revoked)`)) return;
      S.stopCalls.push({ route: "start" });
      sb.state = "running"; sb.access = "enabled"; return json(res, 200, sb);
    }
    if (rest === "stop" && method === "POST") {
      S.stopCalls.push({ route: "stop" });
      // Like the control plane: shutting down a frozen or cut-off sandbox destroys the frozen container: a step-up.
      if (sb.access !== "enabled" && needsStepUp(req, res, `Shut down ${sb.name} and destroy its frozen container (it cannot be resumed afterwards)`)) return;
      if (sb.access === "suspended") { sb.access = "cut_off"; sb.suspension = null; }
      sb.state = "stopped";
      for (const s of sb.sessions) endSession(s);
      return json(res, 200, stopResult(sb.name, "stop", "stopped"));
    }
    if (rest === "security-stop" && method === "POST") {
      const raw = (await readBody(req)).toString();
      S.stopCalls.push({ route: "security-stop" });
      if (raw) return err(res, 422, "invalid_request"); // no body
      if (sb.access === "enabled") {
        const at = new Date();
        sb.access = "suspended";
        sb.suspension = { causes: [{ trigger: "operator", rules: [], at: at.toISOString() }], frozen_at: at.toISOString(),
          shutdown_at: new Date(at.getTime() + sb.policy.freeze_timeout_minutes * 60_000).toISOString() };
      }
      sb.state = "frozen";
      for (const s of sb.sessions) if (s.process_state !== "exited") s.process_state = "unknown";
      // Like the control plane: the freeze closes the terminal relays (1000 with a reason, no "exited" frame).
      for (const [ws, at] of sockets) if (at.sandbox === sb.name) ws.close(4409, "access_revoked");
      return json(res, 200, stopResult(sb.name, "freeze", sb.state));
    }
    if (rest === "resume" && method === "POST") {
      if (!sb.suspension) return err(res, 409, "not_frozen");
      if (needsStepUp(req, res, `Resume ${sb.name}, frozen at ${sb.suspension.frozen_at}: Emergency freeze by the operator. Resuming continues the same processes and sessions, with their tokens`)) return;
      S.stopCalls.push({ route: "resume" });
      sb.access = "enabled"; sb.suspension = null; sb.state = "running";
      for (const s of sb.sessions) if (s.process_state === "unknown") s.process_state = "running";
      return json(res, 200, sb);
    }
    if (rest === "budget/continue" && method === "POST") {
      const u = sb.usage;
      if (!u?.reached_at) return err(res, 409, "not_over_budget");
      if (needsStepUp(req, res, `Continue ${sb.name} past its budget: it has used ${u.tokens} of ${u.tokens_allowed} tokens, ${u.tool_calls} tool calls`)) return;
      S.stopCalls.push({ route: "budget/continue" });
      sb.usage = { ...u, tokens_allowed: u.tokens + sb.policy.budget.tokens, reached_at: null, continued: u.continued + 1 };
      return json(res, 200, sb);
    }
    if (rest === "sessions" && method === "POST") {
      const body = JSON.parse((await readBody(req)).toString() || "{}");
      S.sessionOpens.push(body);
      if (sb.state !== "running") return err(res, 409, "not_running");
      if (sb.access !== "enabled") return err(res, 409, sb.access === "suspended" ? "access_suspended" : "access_cut_off");
      const id = S.nextSession === 1 ? SID3 : `f${String(S.nextSession).padStart(15, "0")}`;
      S.nextSession += 1;
      const created = session(id, sb.name, body.harness, "unknown", { started_at: now() });
      S.scrollback[id] = `${GREETING}[${id.slice(0, 6)}] `;
      sb.sessions.push(created);
      return json(res, 201, created);
    }
    m = rest.match(/^sessions\/([^/]+)\/(interrupt|stop)$/);
    if (m && method === "POST") {
      const s = sb.sessions.find((x) => x.session_id === m[1]);
      if (!s) return err(res, 404, "unknown_session");
      if (m[2] === "stop") { S.sessionStops.push(s.session_id); endSession(s); } else S.interrupts.push(s.session_id);
      return json(res, 200, m[2] === "stop" ? s : { type: "reply", command: "interrupt", session_id: s.session_id, ok: true });
    }
    if (rest === "runs" || rest.startsWith("runs/")) {
      if (sb.name !== "web-app") return rest === "runs" ? json(res, 200, { sandbox: sb.name, runs: [] }) : err(res, 404, "unknown_run");
      return runApi(req, res, url, sb, rest, method);
    }
    if (rest === "attachments" && method === "POST") {
      const raw = await readBody(req);
      const filename = url.searchParams.get("filename") ?? "file";
      const safe = filename.replace(/[^A-Za-z0-9._-]/g, "_");
      S.uploads.push({ filename: safe, size: raw.length, contentType: req.headers["content-type"] });
      return json(res, 201, { sandbox: sb.name, filename: safe, sandbox_path: `/attachments/${safe}`, size_bytes: raw.length, sha256: "0".repeat(64), uploaded_at: now() });
    }
  }
  return err(res, 404, "not_found");
}

function signedIn(provider) {
  const credential = { openai: "chatgpt_login", anthropic: "claude_sign_in", google: "google_sign_in" }[provider];
  Object.assign(S.providers[provider], { state: "ok", credential, reason: null });
  S.notices = S.notices.filter((n) => n.provider !== provider);
  broadcast("credential_notices", { type: "credential_notices", notices: S.notices });
}

function endSession(s) {
  if (s.process_state === "exited") return;
  s.process_state = "exited"; s.harness_status = "exited"; s.ended_at = now(); s.exit_code = 0;
  // Like the recorder: the session's agent ends in the live run.
  const run = S.runs.find((r) => r.summary.status === "live");
  const agent = run?.agents.find((a) => a.agent_id === s.session_id && !a.ended_at);
  if (agent) {
    agent.ended_at = now();
    pushRunEntry(run, entry(run.summary.last_seq + 1, now(), agent.agent_id, ended(agent)));
  }
}

function stopResult(name, action, observed) {
  return {
    sandbox: name, reason: "operator", requested_at: now(),
    access_cutoff: { completed: true, completed_at: now(), sessions_suspended: action === "freeze" ? 2 : 0,
      sessions_revoked: action === "freeze" ? 0 : 2, streams_closed: 1, approvals_canceled: 0 },
    process_stop: { action, observed_state: observed, observed_at: now(), confirmed: true, reason: null, message: null },
  };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", ORIGIN);
  try {
    if (url.pathname.startsWith("/__mock/")) return await control(req, res, url);
    if (url.pathname.startsWith("/api/")) return await api(req, res, url);
    if (url.pathname === "/" || url.pathname.startsWith("/static/")) {
      const rel = url.pathname === "/" ? "index.html" : url.pathname.slice("/static/".length);
      const file = path.join(STATIC, rel);
      if (!file.startsWith(STATIC) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) return err(res, 404, "not_found");
      res.writeHead(200, { ...HEADERS, "content-type": TYPES[path.extname(file)] ?? "application/octet-stream" });
      return res.end(fs.readFileSync(file));
    }
    return err(res, 404, "not_found");
  } catch (e) {
    return err(res, 500, "mock_error", String(e));
  }
});

async function control(req, res, url) {
  const p = url.pathname;
  const body = () => readBody(req).then((b) => (b.length ? JSON.parse(b.toString()) : {}));
  if (p === "/__mock/reset") { for (const run of S.runs) for (const r of run.streams) r.end(); S = fresh(); for (const r of sse) r.end(); sse.clear(); return json(res, 200, {}); }
  if (p === "/__mock/state") return json(res, 200, S);
  if (p === "/__mock/set") { Object.assign(S, await body()); return json(res, 200, {}); }
  if (p === "/__mock/emit") { const b = await body(); broadcast(b.kind, b.data); return json(res, 200, {}); }
  if (p === "/__mock/approval") {
    const op = (await body()).operation ?? { kind: "egress", host: "api.example.com", port: 443 };
    const request = { request_id: `req${S.nextSeq}`, sandbox: "web-app", session_id: SID1, operation: op, operation_digest: "a".repeat(64), created_at: now(), expires_at: ago(-300), state: "pending" };
    S.approvals.push(request);
    broadcast("approvals", { type: "approvals", pending: S.approvals });
    return json(res, 200, request);
  }
  if (p === "/__mock/budget-reached") {
    // The live run of web-app goes over its token budget: the proxy now holds its model requests.
    const sb = S.sandboxes[0];
    sb.policy = { ...sb.policy, budget: { tokens: 2000000, tool_calls: null } };
    sb.usage = { run_id: "run-live", tokens: 2104332, tool_calls: 57, tokens_allowed: 2000000, tool_calls_allowed: null, reached_at: now(), continued: 0 };
    broadcast("sandbox", { type: "sandbox", sandbox: sb });
    return json(res, 200, {});
  }
  if (p === "/__mock/run-entry") {
    // The recorder writes a new entry into the live run (a file version, a commit, a subagent starting or ending), now.
    const b = await body();
    const run = S.runs.find((r) => r.summary.status === "live");
    const seq = run.summary.last_seq + 1;
    let made;
    if (b.kind === "commit") made = commit(seq, now(), b.id ?? "d", b.message ?? "A new commit");
    else if (b.kind === "subagent") {
      // A subagent starts (agent_started), with its spawn prompt as its first message.
      const a = agentView(b.id, SID1, "subagent", b.parent ?? SID1, b.label ?? "Plan", "claude-code", now());
      run.agents.push(a);
      made = entry(seq, now(), a.agent_id, started(a));
      pushRunEntry(run, made);
      made = entry(seq + 1, now(), a.agent_id, message("user", b.prompt ?? "Plan the change"));
    } else if (b.kind === "subagent_end") {
      const a = run.agents.find((x) => x.agent_id === b.id);
      a.ended_at = now();
      made = entry(seq, now(), a.agent_id, ended(a));
    } else made = fileVersion(seq, now(), b.path, b.change ?? "added", blob(b.text ?? "new\n"), b.previous ?? null);
    pushRunEntry(run, made);
    return json(res, 200, made);
  }
  if (p === "/__mock/prompt") {
    // A UserPromptSubmit hook: like the control plane, the session view (redacted, capped) rides on the hook event.
    const b = await body();
    for (const sb of S.sandboxes) for (const s of sb.sessions) {
      if (s.session_id !== b.session) continue;
      s.last_prompt = String(b.prompt).slice(0, 200); s.harness_status = b.status ?? "working"; s.status_reported_at = now();
      broadcast("hook_event", { type: "hook_event", seq: S.nextSeq, session: s, event: {
        sandbox: sb.name, source: "sandbox_reported", received_at: now(),
        report: { type: "hook_event", session_id: s.session_id, seq: 0, kind: "prompt_submitted", reported_at: now(), harness_agent_id: null, parent_agent_id: null, payload: {} } } });
    }
    return json(res, 200, {});
  }
  if (p === "/__mock/status") {
    const b = await body();
    for (const sb of S.sandboxes) for (const s of sb.sessions) if (s.session_id === b.session) { s.harness_status = b.status; broadcast("sandbox", { type: "sandbox", sandbox: sb }); }
    return json(res, 200, {});
  }
  if (p === "/__mock/provider") { const b = await body(); Object.assign(S.providers[b.provider], b.status); return json(res, 200, {}); }
  if (p === "/__mock/notices") {
    S.notices = (await body()).notices;
    broadcast("credential_notices", { type: "credential_notices", notices: S.notices });
    return json(res, 200, {});
  }
  if (p === "/__mock/device-approve") {
    for (const flow of Object.values(S.flows)) if (flow.kind === "device_code") { flow.state = "succeeded"; signedIn(flow.provider); }
    return json(res, 200, {});
  }
  if (p === "/__mock/drop-live") { for (const r of sse) r.destroy(); sse.clear(); return json(res, 200, {}); }
  if (p === "/__mock/term-send") {
    const b = await body();
    for (const [ws, at] of sockets) if (!b.session || at.session === b.session) ws.send(Buffer.from(b.text, "latin1"));
    return json(res, 200, {});
  }
  if (p === "/__mock/exit") {
    // The harness of a session exits: the runner's "exited" frame, then the session is reported ended.
    const b = await body();
    for (const sb of S.sandboxes) for (const s of sb.sessions) if (s.session_id === b.session) { endSession(s); s.exit_code = b.code ?? 0; }
    for (const [ws, at] of sockets) {
      if (at.session !== b.session) continue;
      ws.send(JSON.stringify({ type: "exited", exit_code: b.code ?? 0, signal: null }));
      ws.close(1000);
    }
    const sb = S.sandboxes.find((x) => x.sessions.some((s) => s.session_id === b.session));
    if (sb) broadcast("sandbox", { type: "sandbox", sandbox: sb });
    return json(res, 200, {});
  }
  return err(res, 404, "not_found");
}

const wss = new WebSocketServer({ noServer: true });
server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url ?? "/", ORIGIN);
  if (req.headers.origin !== ORIGIN || !S.authenticated || !/^\/api\/sandboxes\/[^/]+\/sessions\/[^/]+\/terminal$/.test(url.pathname)) {
    socket.write("HTTP/1.1 403 Forbidden\r\n\r\n"); socket.destroy(); return;
  }
  const [, name, id] = url.pathname.match(/^\/api\/sandboxes\/([^/]+)\/sessions\/([^/]+)\/terminal$/);
  wss.handleUpgrade(req, socket, head, (ws) => {
    const sb = sandbox(name);
    const s = sb?.sessions.find((x) => x.session_id === id);
    // Like terminal_ws.py: supervisor refusals close with 4000 + status and the error code as the reason.
    if (!sb || !s) return ws.close(4404, "unknown_session");
    if (sb.access !== "enabled") return ws.close(4409, sb.access === "suspended" ? "access_suspended" : "access_cut_off");
    if (s.process_state === "exited") return ws.close(4410, "session_ended");
    S.attaches.push(id);
    sockets.set(ws, { sandbox: name, session: id });
    ws.on("close", () => sockets.delete(ws));
    ws.send(Buffer.from(S.scrollback[id] ?? GREETING, "latin1")); // scrollback replay
    ws.on("message", (data, isBinary) => {
      if (!isBinary) { S.resizes.push({ ...JSON.parse(data.toString()), session: id }); return; }
      const text = data.toString("latin1");
      S.inputs.push(text);
      S.scrollback[id] = (S.scrollback[id] ?? "") + text;
      ws.send(data); // echo
    });
  });
});

server.listen(PORT, "127.0.0.1", () => console.log(`mock operator at ${ORIGIN}`));
