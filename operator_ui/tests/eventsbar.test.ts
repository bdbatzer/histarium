import { describe, expect, it } from "vitest";
import type { SecurityEventEntry } from "../src/api/types";
import { barSummary, parseEventsBar, serializeEventsBar, toggleEventsBar } from "../src/ui/eventsbar";

const entry = (seq: number, severity: "info" | "warning" | "critical", summary = `event ${seq}`): SecurityEventEntry =>
  ({ seq, event: { severity, summary, sandbox: "web-app", kind: "secret_rule_match", occurred_at: "2026-12-02T10:00:00Z" } }) as unknown as SecurityEventEntry;

describe("the collapsed security bar", () => {
  it("is collapsed with nothing seen by default, and reads back what it stored", () => {
    expect(parseEventsBar(null)).toEqual({ collapsed: true, seen: 0 });
    expect(parseEventsBar("not json")).toEqual({ collapsed: true, seen: 0 });
    expect(parseEventsBar('{"collapsed":"no","seen":-4}')).toEqual({ collapsed: true, seen: 0 });
    const state = { collapsed: false, seen: 42 };
    expect(parseEventsBar(serializeEventsBar(state))).toEqual(state);
  });

  it("counts the events newer than the last seen one and turns red only for an unseen warning or worse", () => {
    const events = [entry(5, "info"), entry(4, "warning"), entry(3, "info")]; // newest first
    expect(barSummary(events, 3)).toMatchObject({ unseen: 2, alarm: true });
    expect(barSummary(events, 4)).toMatchObject({ unseen: 1, alarm: false }); // the warning was seen
    expect(barSummary(events, 5)).toMatchObject({ unseen: 0, alarm: false });
    expect(barSummary([entry(9, "critical")], 0).alarm).toBe(true);
    expect(barSummary(events, 0).latest?.seq).toBe(5);
    expect(barSummary([], 0)).toEqual({ unseen: 0, alarm: false, latest: undefined });
  });

  it("collapsing or expanding marks everything shown so far as seen", () => {
    const events = [entry(7, "critical"), entry(6, "info")];
    expect(toggleEventsBar({ collapsed: true, seen: 2 }, false, events)).toEqual({ collapsed: false, seen: 7 });
    expect(toggleEventsBar({ collapsed: false, seen: 7 }, true, [])).toEqual({ collapsed: true, seen: 7 });
  });
});
