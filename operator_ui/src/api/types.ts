// Wire shapes of control_plane's operator API (shared_data/operator_api.py and shared_data/sessions.py).
// Everything that arrives from the API is data: it is only ever rendered as text nodes.

export type Harness = "claude-code" | "codex" | "antigravity";
export type SandboxState = "absent" | "running" | "frozen" | "stopped" | "unknown";
/** suspended: frozen, its sessions' tokens kept but refused until Resume; cut_off: after a freeze ended in a shut down. */
export type AccessState = "enabled" | "suspended" | "cut_off";
export type FreezeTrigger = "operator" | "secret_rule" | "credential" | "unknown_rule";

/** One kind of cause of a freeze: its trigger, the sandbox's own rules (sandbox.yaml) it named, when it first froze. */
export interface FreezeCause {
  trigger: FreezeTrigger;
  rules: string[];
  at: string;
}

/** Why (every cause, oldest first) and since when a sandbox is frozen, and when Histarium shuts it down unless resumed. */
export interface Suspension {
  causes: FreezeCause[];
  frozen_at: string;
  shutdown_at: string;
}
export type SessionProcessState = "starting" | "running" | "exited" | "unknown";
export type HarnessStatus =
  | "unavailable"
  | "unknown"
  | "working"
  | "waiting_for_input"
  | "waiting_for_permission"
  | "turn_finished"
  | "turn_failed"
  | "exited";

export interface SessionView {
  session_id: string;
  sandbox: string;
  harness: Harness;
  process_state: SessionProcessState;
  harness_status: HarnessStatus;
  status_reported_at: string | null;
  started_at: string;
  ended_at: string | null;
  exit_code: number | null;
  /** The start of the last submitted prompt: sandbox-reported, redacted, at most 200 characters. Text only. */
  last_prompt?: string | null;
}

export interface SecretRuleSummary {
  name: string;
  action: "warn" | "block" | "stop_sandbox";
}

export interface PolicySummary {
  providers: string[];
  extra_domains: string[];
  secret_rules: SecretRuleSummary[];
  mcp_tools: { name: string; kind: "sandbox" | "trusted"; action?: string | null }[];
  limits: { memory_mib: number; cpus: number; pids: number };
  /** sandbox.yaml's security.freeze_timeout_minutes: a frozen sandbox not resumed by then is shut down. */
  freeze_timeout_minutes: number;
  /** sandbox.yaml's budget per run (null: the run is counted, never held). */
  budget: RunBudget | null;
  /** sandbox.yaml's recording.exclude: workspace paths the run recorder neither reads nor watches. */
  recording_exclude: string[];
}

/** A run's budget: tokens (input without cache reads, plus output) and tool calls; at least one is set. */
export interface RunBudget {
  tokens: number | null;
  tool_calls: number | null;
}

/** The live run's use, counted from the providers' own replies; allowances grow by one budget per Continue. */
export interface RunUsage {
  run_id: string;
  tokens: number;
  tool_calls: number;
  tokens_allowed: number | null;
  tool_calls_allowed: number | null;
  /** Set while the run is over its budget: the proxy holds inference until the operator continues it. */
  reached_at: string | null;
  continued: number;
}

/** A freeze or shut down the launcher has not confirmed yet; the rest describes its last attempt. */
export interface OutcomeRequest {
  outcome: "frozen" | "stopped";
  requested_at: string;
  /** Why a shut down was asked for (null for a freeze). */
  shutdown: "operator" | "after_freeze" | "freeze_timeout" | null;
  attempted_at: string | null;
  launcher_reached: boolean;
  observed_state: SandboxState | null;
  reason: string | null;
  message: string | null;
}

export interface SandboxSummary {
  name: string;
  workspace: string;
  image: string;
  harnesses: Harness[];
  state: SandboxState;
  state_observed_at: string;
  access: AccessState;
  /** Set exactly while access is suspended (frozen). */
  suspension: Suspension | null;
  outcome_request: OutcomeRequest | null;
  policy: PolicySummary;
  sessions: SessionView[];
  pending_approvals: number;
  /** The live run's use (null: no run). */
  usage?: RunUsage | null;
}

export interface ProjectList {
  sandboxes: SandboxSummary[];
  errors: { project: string; error: string }[];
}

export interface OracleOperation {
  kind: "oracle";
  provider: string;
  model: string;
  question: string;
}
export interface EgressOperation {
  kind: "egress";
  host: string;
  port: number;
}
export type ApprovalOperation = OracleOperation | EgressOperation;

export interface ApprovalRequest {
  request_id: string;
  sandbox: string;
  session_id: string;
  operation: ApprovalOperation;
  operation_digest: string;
  created_at: string;
  expires_at: string;
  state: "pending" | "approved" | "denied" | "expired" | "canceled";
}

export interface ApprovalDecisionResult {
  request_id: string;
  outcome: "applied" | "unknown_request" | "mismatch" | "expired" | "already_decided";
  state: ApprovalRequest["state"] | null;
}

export type Severity = "info" | "warning" | "critical";

export interface SecurityEvent {
  event_id: string;
  sandbox: string;
  session_id: string | null;
  source: string;
  kind: string;
  severity: Severity;
  occurred_at: string;
  summary: string;
  rule_name: string | null;
  rule_action: string | null;
}

export interface SecurityEventEntry {
  seq: number;
  event: SecurityEvent;
}

export interface SecurityEventPage {
  events: SecurityEventEntry[];
  has_more: boolean;
}

export interface StopResult {
  sandbox: string;
  reason: string;
  requested_at: string;
  access_cutoff: {
    completed: boolean;
    completed_at: string | null;
    sessions_suspended: number;
    sessions_revoked: number;
    streams_closed: number;
    approvals_canceled: number;
  };
  process_stop: {
    action: string;
    observed_state: SandboxState;
    observed_at: string;
    confirmed: boolean;
    /** The launcher's reason code and fixed message when it refused or failed. */
    reason: string | null;
    message: string | null;
  } | null;
}

export type FileChange = "added" | "modified" | "deleted";

export interface DiffLine {
  op: "context" | "add" | "remove";
  text: string;
}
export interface DiffHunk {
  old_start: number;
  old_lines: number;
  new_start: number;
  new_lines: number;
  lines: DiffLine[];
}
export interface AttachmentUploadResult {
  sandbox: string;
  filename: string;
  sandbox_path: string;
  size_bytes: number;
  sha256: string;
  uploaded_at: string;
}

export interface OperatorDevice {
  device_id: string;
  label: string;
  created_at: string;
  last_used_at: string | null;
}

/** `GET /api/notifications`: whether Web Push is configured, and the key a browser subscribes with (base64url). */
export interface NotificationStatus {
  web_push: boolean;
  public_key: string | null;
}

/** A browser push subscription as sent to the server (`PushSubscription.toJSON()` without `expirationTime`). */
export interface PushSubscriptionBody {
  endpoint: string;
  keys: { p256dh: string; auth: string };
}

export interface OperatorStatus {
  enrolled: boolean;
  authenticated: boolean;
  session_expires_at: string | null;
  /** The most recently enrolled passkey (signed in only): pointed out so a device nobody meant to add is noticed. */
  newest_device: OperatorDevice | null;
  rp_id: string;
}

export interface HookEventReport {
  type: "hook_event";
  session_id: string;
  seq: number;
  kind: string;
  reported_at: string;
}

// Provider sign-in (shared_data/operator_api.py, "Provider sign-in"). No credential value ever appears here.
export type ModelProvider = "anthropic" | "openai" | "google";
export type ProviderState = "ok" | "needs_sign_in" | "unreachable";
export type ProviderCredential = "none" | "api_key" | "claude_sign_in" | "chatgpt_login" | "google_sign_in";
export type SignInKind = "device_code" | "paste_code";

export interface ProviderStatus {
  provider: ModelProvider;
  state: ProviderState;
  credential: ProviderCredential;
  /** The flow the dialog can run; null for an operator-installed API key (no flow). */
  sign_in: SignInKind | null;
  reason: string | null;
  checked_at: string;
}

export interface SignInStart {
  flow_id: string;
  provider: ModelProvider;
  kind: SignInKind;
  /** The provider's page (built by the control plane from its config). */
  url: string;
  /** The one-time code to enter on the page (device-code flow only). */
  user_code: string | null;
  expires_at: string;
}

export interface SignInProgress {
  flow_id: string;
  provider: ModelProvider;
  state: "pending" | "succeeded" | "failed" | "expired";
  error: string | null;
}

/** A provider refused the control plane's credential during a session (not a security event). */
export interface CredentialNotice {
  provider: ModelProvider;
  credential: ProviderCredential;
  reported_at: string;
}

/** A fault of the control plane itself (never a security event); it clears when its cause does. */
export interface SystemAlarm {
  kind: "access_snapshot_unpublished" | "recording_failed" | "outcome_not_recorded" | "suspension_not_recorded"
    | "freeze_timeout_unreadable" | "refreeze_unconfirmed" | "run_not_sealed" | "commit_log_unavailable"
    | "workspace_watch_incomplete" | "workspace_listing_incomplete";
  /** The sandbox it concerns, when it concerns one. */
  sandbox: string | null;
  since: string;
  message: string;
}

export type LiveUpdate =
  | { type: "security_event"; seq: number; event: SecurityEvent }
  | { type: "hook_event"; seq: number; event: { sandbox: string; received_at: string; report: HookEventReport }; session: SessionView | null }
  | { type: "sandbox"; sandbox: SandboxSummary }
  | { type: "approvals"; pending: ApprovalRequest[] }
  | { type: "credential_notices"; notices: CredentialNotice[] }
  | { type: "system_alarms"; alarms: SystemAlarm[] };

export interface TerminalExited {
  type: "exited";
  exit_code: number | null;
  signal: number | null;
}

// Runs (shared_data/runs.py): Start to Shut down, with their recorded timelines.
export type RunStatus = "live" | "ended";
export type RunEndReason = "shut_down" | "frozen_then_shut_down" | "frozen_then_timed_out" | "sandbox_gone";

export interface RunSummary {
  sandbox: string;
  run_id: string;
  status: RunStatus;
  started_at: string;
  ended_at: string | null;
  end_reason: RunEndReason | null;
  definition_sha256: string;
  seal_digest: string | null;
  entry_counts: Record<string, number>;
  agent_count: number;
  /** The newest entry's seq (0: none yet): where the live stream resumes. */
  last_seq: number;
}

export type AgentRole = "session" | "subagent" | "utility";
export type LinkProvenance = "observed" | "inferred" | "reported";

export interface AgentView {
  agent_id: string;
  session_id: string;
  role: AgentRole;
  parent_agent_id: string | null;
  parent_tool_use_id: string | null;
  link: LinkProvenance;
  label: string | null;
  harness: Harness | null;
  started_at: string;
  ended_at: string | null;
  result_tool_use_id: string | null;
  handback_tool_use_id?: string | null;
  reported_agent_id?: string | null;
  reported_type?: string | null;
}

export interface AgentList {
  run_id: string;
  agents: AgentView[];
}

export interface FileVersionPayload {
  kind: "file_version";
  path: string;
  change: FileChange;
  size: number | null;
  content_hash: string | null;
  previous_hash: string | null;
  binary: boolean;
  symlink?: string | null;
  agent_id?: string | null;
  tool_use_id?: string | null;
  attribution?: LinkProvenance | null;
}

export interface CommitPayload {
  kind: "commit";
  commit_id: string;
  claimed_at: string;
  /** The whole author, or its start when ``author_hash`` is set (the whole text is that blob). */
  author: string;
  /** The whole message, or its start when ``message_hash`` is set (the whole text is that blob). */
  message: string;
  author_hash?: string | null;
  author_size?: number | null;
  message_hash?: string | null;
  message_size?: number | null;
  agent_id?: string | null;
  tool_use_id?: string | null;
  attribution?: LinkProvenance | null;
}

/** A timeline entry. Only the payloads the UI reads are typed; the others pass through as unknown. */
export interface TimelineEntry<P = { kind: string }> {
  seq: number;
  at: string;
  run_id: string;
  agent_id: string | null;
  kind: string;
  provenance: "observed" | "reported";
  payload: P;
}

export interface RunFile {
  path: string;
  change: FileChange;
  start_present: boolean;
  start_hash: string | null;
  present: boolean;
  content_hash: string | null;
  size: number | null;
  binary: boolean;
  symlink?: string | null;
  added?: number | null;
  removed?: number | null;
  versions: number;
  last_at: string;
  last_agent_id: string | null;
}

export interface RunFileList {
  run_id: string;
  at: string | null;
  files: RunFile[];
  last_change_at: string | null;
  next_change_at: string | null;
}

export interface RunFileHistory {
  run_id: string;
  path: string;
  at: string | null;
  start_present: boolean;
  start_hash: string | null;
  versions: TimelineEntry<FileVersionPayload>[];
}

export interface RunCommitList {
  run_id: string;
  at: string | null;
  commits: TimelineEntry<CommitPayload>[];
  next_at: string | null;
}

export interface VersionDiff {
  run_id: string;
  old_hash: string | null;
  new_hash: string | null;
  binary: boolean;
  hunks: DiffHunk[];
  truncated: boolean;
}

export interface RunList {
  sandbox: string;
  runs: RunSummary[];
}

export interface MessagePayload {
  kind: "message";
  role: "user" | "assistant" | "system";
  text: string;
  from_agent_id?: string | null;
  /** An item with no known shape, kept as `[type] {json}` (reasoning, images, server tools): never a prompt. */
  opaque?: boolean;
}

export interface ToolCallPayload {
  kind: "tool_call";
  tool_use_id: string;
  name: string;
  /** The input's JSON text (its start when ``input_hash`` is set: the whole text is that blob). */
  input: string;
  paths?: string[];
  input_hash?: string | null;
  input_size?: number | null;
}

export interface ToolResultPayload {
  kind: "tool_result";
  tool_use_id: string;
  is_error: boolean;
  content_hash: string;
  size: number;
  format: "text" | "json";
  preview: string;
}

/** A model reply in flight at a freeze: held by the proxy, then delivered on Resume or discarded at a shut down. */
export interface ResponseHeldPayload {
  kind: "response_held";
  delivered: boolean;
}

/** An agent's conversation entry: what the agent graph's detail panel lists. */
export type ConversationPayload = MessagePayload | ToolCallPayload | ToolResultPayload | ResponseHeldPayload;

export interface TimelinePage {
  run_id: string;
  entries: TimelineEntry[];
  has_more: boolean;
}

/** Stored content by hash: `text` for UTF-8, else `base64`. */
export interface RunBlob {
  content_hash: string;
  size: number;
  binary: boolean;
  text?: string | null;
  base64?: string | null;
}

/** One agent of the agent graph as it was at the graph's time (`shared_data/runs.py` GraphAgent). */
export interface GraphAgent {
  agent: AgentView; // ended_at only when it had ended by then
  last_prompt: string | null;
  last_active_at: string | null;
  file_versions: number;
  commits: number;
  security_events: number;
  side_agent_id?: string | null;
}

export interface RunGraph {
  run_id: string;
  at: string | null;
  agents: GraphAgent[];
  last_change_at: string | null;
  next_change_at: string | null;
}
