import type { Harness, HarnessStatus, RunUsage, SandboxState, SessionView } from "../api/types";

export const HARNESS_NAMES: Record<Harness, string> = {
  "claude-code": "Claude Code",
  codex: "Codex",
  antigravity: "Antigravity CLI",
};

export const harnessName = (harness: string): string => HARNESS_NAMES[harness as Harness] ?? harness;

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" });
}

export function formatClock(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString(undefined, { hour12: false });
}

/** Hours and minutes, for "New session · 14:03". */
export function formatShortTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return "";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MiB`;
}

/** "1234567 of 2000000 tokens, 12 tool calls": a run's use against its allowance where it has one (as the server says it). */
export function usageText(usage: RunUsage): string {
  const part = (used: number, allowed: number | null, what: string) =>
    allowed === null ? `${used.toLocaleString("en-US")} ${what}` : `${used.toLocaleString("en-US")} of ${allowed.toLocaleString("en-US")} ${what}`;
  return [part(usage.tokens, usage.tokens_allowed, "tokens"), part(usage.tool_calls, usage.tool_calls_allowed, "tool calls")].join(", ");
}

export function remainingSeconds(iso: string, now: number): number {
  return Math.max(0, Math.ceil((new Date(iso).getTime() - now) / 1000));
}

export function formatCountdown(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

export const shortId = (id: string): string => id.slice(0, 6);

export const STATE_LABELS: Record<SandboxState, string> = {
  absent: "not started",
  running: "running",
  frozen: "frozen",
  stopped: "shut down",
  unknown: "unknown",
};

/** What the harness reported through its hooks, or an honest "unavailable". Never inferred from output. */
export function sessionStatusText(session: SessionView): string {
  if (session.process_state === "exited") {
    return session.exit_code === null ? "exited" : `exited (code ${session.exit_code})`;
  }
  if (session.process_state === "unknown") return "runner unreachable";
  const labels: Record<HarnessStatus, string> = {
    unavailable: "status unavailable",
    unknown: "no status reported yet",
    working: "working",
    waiting_for_input: "waiting for input",
    waiting_for_permission: "waiting for permission",
    turn_finished: "turn finished",
    turn_failed: "turn failed",
    exited: "exited",
  };
  return labels[session.harness_status];
}
