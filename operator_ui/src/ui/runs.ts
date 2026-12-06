import type { RunEndReason, RunSummary } from "../api/types";

const END_REASONS: Record<RunEndReason, string> = {
  shut_down: "shut down",
  frozen_then_shut_down: "frozen, then shut down",
  frozen_then_timed_out: "frozen, then shut down after the timeout",
  sandbox_gone: "sandbox gone",
};

export const endReasonText = (reason: RunEndReason | null): string => (reason ? END_REASONS[reason] ?? reason : "");

function valid(iso: string | null): Date | null {
  if (!iso) return null;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date;
}

const day = (d: Date): string => d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
const clock = (d: Date): string => d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });

/** "Live · since 09:30" for the live run; "Nov 16, 09:30–11:02" (or across days, "Nov 16, 23:10 – Nov 17, 01:05"). */
export function runLabel(run: RunSummary): string {
  const start = valid(run.started_at);
  if (!start) return run.run_id.slice(0, 8);
  if (run.status === "live") return `Live · since ${clock(start)}`;
  const end = valid(run.ended_at);
  if (!end) return `${day(start)}, ${clock(start)}`;
  if (day(start) === day(end) && start.getFullYear() === end.getFullYear()) {
    return `${day(start)}, ${clock(start)}–${clock(end)}`;
  }
  return `${day(start)}, ${clock(start)} – ${day(end)}, ${clock(end)}`;
}

/** The run in the sandbox header: "Run 20:58" for the live run, "Run Dec 1, 20:58" for a past one. */
export function runTitle(run: RunSummary): string {
  const start = valid(run.started_at);
  if (!start) return `Run ${run.run_id.slice(0, 8)}`;
  return run.status === "live" ? `Run ${clock(start)}` : `Run ${day(start)}, ${clock(start)}`;
}

/** The live run first, then past runs newest first (the server already orders them; kept stable here). */
export function orderRuns(runs: readonly RunSummary[]): RunSummary[] {
  return [...runs].sort((a, b) => {
    if (a.status !== b.status) return a.status === "live" ? -1 : 1;
    return b.started_at.localeCompare(a.started_at);
  });
}

export function entryTotal(run: RunSummary): number {
  return Object.values(run.entry_counts).reduce((sum, n) => sum + n, 0);
}
