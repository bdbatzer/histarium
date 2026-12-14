import { describe, expect, it } from "vitest";
import type { RunUsage } from "../src/api/types";
import { usageText } from "../src/ui/format";

const usage = (over: Partial<RunUsage> = {}): RunUsage => ({
  run_id: "run-1",
  tokens: 1234567,
  tool_calls: 12,
  tokens_allowed: 2000000,
  tool_calls_allowed: null,
  reached_at: null,
  continued: 0,
  ...over,
});

describe("usageText", () => {
  it("shows use against an allowance only where there is one", () => {
    expect(usageText(usage())).toBe("1,234,567 of 2,000,000 tokens, 12 tool calls");
    expect(usageText(usage({ tokens_allowed: null, tool_calls_allowed: 50 }))).toBe("1,234,567 tokens, 12 of 50 tool calls");
  });
});
