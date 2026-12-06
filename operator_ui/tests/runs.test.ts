import { describe, expect, it } from "vitest";
import type { RunSummary } from "../src/api/types";
import { endReasonText, entryTotal, orderRuns, runLabel, runTitle } from "../src/ui/runs";

const run = (over: Partial<RunSummary>): RunSummary => ({
  sandbox: "alpha",
  run_id: "a".repeat(32),
  status: "ended",
  started_at: "2026-11-16T09:30:00.000000Z",
  ended_at: "2026-11-16T11:02:00.000000Z",
  end_reason: "shut_down",
  definition_sha256: "0".repeat(64),
  seal_digest: "f".repeat(64),
  entry_counts: { message: 3, tool_call: 2 },
  agent_count: 1,
  last_seq: 5,
  ...over,
});

describe("runs in the menu", () => {
  it("orders the live run first, then past runs newest first", () => {
    const old = run({ run_id: "1".repeat(32), started_at: "2026-11-14T08:00:00.000000Z" });
    const recent = run({ run_id: "2".repeat(32), started_at: "2026-11-15T08:00:00.000000Z" });
    const live = run({ run_id: "3".repeat(32), status: "live", ended_at: null, end_reason: null, seal_digest: null,
      started_at: "2026-11-13T08:00:00.000000Z" });
    expect(orderRuns([old, live, recent]).map((r) => r.run_id[0])).toEqual(["3", "2", "1"]);
  });

  it("names the run in the header: its start, with the date for a past run", () => {
    expect(runTitle(run({ status: "live", ended_at: null, end_reason: null }))).toMatch(/^Run \d\d:\d\d$/);
    expect(runTitle(run({}))).toMatch(/^Run [A-Z][a-z]+ \d+, \d\d:\d\d$/);
  });

  it("labels live and past runs with their time ranges", () => {
    expect(runLabel(run({ status: "live", ended_at: null, end_reason: null }))).toMatch(/^Live · since \d\d:\d\d$/);
    expect(runLabel(run({}))).toMatch(/^.+, \d\d:\d\d–\d\d:\d\d$/);
    expect(runLabel(run({ ended_at: "2026-11-18T01:05:00.000000Z" }))).toMatch(/ – /);
  });

  it("describes how a run ended and counts its entries", () => {
    expect(endReasonText("frozen_then_shut_down")).toBe("frozen, then shut down");
    expect(endReasonText("frozen_then_timed_out")).toBe("frozen, then shut down after the timeout");
    expect(endReasonText(null)).toBe("");
    expect(entryTotal(run({}))).toBe(5);
  });
});
