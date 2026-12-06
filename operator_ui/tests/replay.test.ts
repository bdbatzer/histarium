import { afterEach, describe, expect, it, vi } from "vitest";
import type { AgentView, RunFile } from "../src/api/types";
import { parseEntryFrame, RunLiveStream } from "../src/api/runlive";
import type { EventSourceLike } from "../src/api/live";
import {
  agentLabel,
  atTimeLoader,
  changeMark,
  commitSummary,
  countsText,
  isCurrent,
  narrow,
  type Window,
} from "../src/ui/replay";

/** A fake "state at t" server: each answer covers t's 1000 ms bucket; requests resolve when the test says so. */
function fakeServer() {
  const pending: { at: number | null; resolve: (w: Window & { at: number | null }) => void; reject: (e: unknown) => void }[] = [];
  const shown: (number | null)[] = [];
  const failed: unknown[] = [];
  const loader = atTimeLoader<Window & { at: number | null }>({
    load: (at) => new Promise((resolve, reject) => pending.push({ at, resolve, reject })),
    windowOf: (d) => ({ last: d.last, next: d.next }),
    show: (d) => shown.push(d.at),
    fail: (e) => failed.push(e),
    throttleMs: 100,
  });
  const answer = (index: number) => {
    const request = pending[index]!;
    const at = request.at;
    const last = at === null ? 0 : Math.floor(at / 1000) * 1000;
    request.resolve({ at, last, next: at === null ? null : last + 1000 });
  };
  return { loader, pending, shown, failed, answer };
}

const settle = () => vi.advanceTimersByTimeAsync(0);

describe("loading the state at the player's time while it moves", () => {
  afterEach(() => vi.useRealTimers());

  it("asks at most every 100 ms while the scrubber is dragged, always for the latest time", async () => {
    vi.useFakeTimers();
    const s = fakeServer();
    s.loader.want(500);
    await settle();
    expect(s.pending.map((p) => p.at)).toEqual([500]); // the first load at once
    s.answer(0);
    await settle();
    expect(s.shown).toEqual([500]);
    // A drag across many buckets: an input event every 16 ms for 400 ms.
    for (let t = 0; t < 25; t += 1) {
      s.loader.want(2000 + t * 1000);
      await vi.advanceTimersByTimeAsync(16);
    }
    const asked = s.pending.slice(1).map((p) => p.at);
    expect(asked.length).toBeGreaterThanOrEqual(3); // continuous: not only on release
    expect(asked.length).toBeLessThanOrEqual(5); // throttled
    await vi.advanceTimersByTimeAsync(200);
    expect(s.pending.at(-1)!.at).toBe(2000 + 24 * 1000); // the last position is always asked for
    // Answers out of order: the newest wins, an older one arriving later is dropped.
    s.answer(s.pending.length - 1);
    await settle();
    s.answer(1);
    await settle();
    expect(s.shown.at(-1)).toBe(2000 + 24 * 1000);
    expect(s.shown).toHaveLength(2);
  });

  it("fetches nothing while the time stays in the shown answer's window, and drops an answer for a time left", async () => {
    vi.useFakeTimers();
    const s = fakeServer();
    s.loader.want(1500);
    await settle();
    s.answer(0);
    await settle();
    s.loader.want(1700);
    s.loader.want(1999);
    await vi.advanceTimersByTimeAsync(500);
    expect(s.pending).toHaveLength(1);
    // Out to 5500 (a request goes), then back to 1600 before it answers: that answer is stale.
    s.loader.want(5500);
    await vi.advanceTimersByTimeAsync(150);
    expect(s.pending.map((p) => p.at)).toEqual([1500, 5500]);
    s.loader.want(1600);
    s.answer(1);
    await settle();
    expect(s.shown).toEqual([1500]);
  });

  it("refetches when a live entry makes the followed answer stale, also one that arrived while a request was out", async () => {
    vi.useFakeTimers();
    const s = fakeServer();
    s.loader.want(null);
    await settle();
    s.loader.entry(42); // arrives while the first request is out: its answer may not have it
    s.answer(0);
    await settle();
    await vi.advanceTimersByTimeAsync(100);
    expect(s.pending).toHaveLength(2);
    s.answer(1);
    await vi.advanceTimersByTimeAsync(500);
    expect(s.pending).toHaveLength(2); // current again
    s.loader.entry(43);
    await vi.advanceTimersByTimeAsync(100);
    expect(s.pending).toHaveLength(3);
  });

  it("does not retry a failed request in a loop, and ignores everything after dispose", async () => {
    vi.useFakeTimers();
    const s = fakeServer();
    s.loader.want(1000);
    await settle();
    s.pending[0]!.reject(new Error("boom"));
    await vi.advanceTimersByTimeAsync(1000);
    expect(s.failed).toHaveLength(1);
    expect(s.pending).toHaveLength(1);
    s.loader.want(3000);
    await vi.advanceTimersByTimeAsync(100);
    expect(s.pending).toHaveLength(2);
    s.loader.dispose();
    s.answer(1);
    s.loader.want(9000);
    await vi.advanceTimersByTimeAsync(1000);
    expect(s.shown).toEqual([]);
    expect(s.pending).toHaveLength(2);
  });
});

const file = (over: Partial<RunFile>): RunFile => ({
  path: "a.txt", change: "modified", start_present: true, start_hash: "1".repeat(64), present: true,
  content_hash: "2".repeat(64), size: 10, binary: false, added: 2, removed: 1, versions: 1,
  last_at: "2026-11-16T09:00:00Z", last_agent_id: null, ...over,
});

describe("time windows", () => {
  it("an answer at t holds from its last change up to the next one", () => {
    const w = { last: 100, next: 200 };
    expect(isCurrent(w, 150)).toBe(true);
    expect(isCurrent(w, 99)).toBe(false);
    expect(isCurrent(w, 200)).toBe(false);
    expect(isCurrent({ last: null, next: null }, 5)).toBe(true);
    expect(isCurrent({ last: 100, next: null }, null)).toBe(true); // "now" until something new arrives
    expect(isCurrent(narrow({ last: 100, next: null }, 300), null)).toBe(false);
    expect(narrow(w, 150).next).toBe(150);
    expect(narrow(w, 250).next).toBe(200);
  });
});

describe("labels", () => {
  it("names agents, changes, counts and stored limits", () => {
    const agent = (over: Partial<AgentView>): AgentView => ({
      agent_id: "x", session_id: "s", role: "session", parent_agent_id: null, parent_tool_use_id: null, link: "observed",
      label: null, harness: "codex", started_at: "", ended_at: null, result_tool_use_id: null, ...over,
    });
    expect(agentLabel(agent({}))).toBe("Codex session");
    expect(agentLabel(agent({ role: "subagent", label: "Explore" }))).toBe("Explore");
    expect(agentLabel(agent({ role: "utility" }))).toBe("side requests");
    expect(agentLabel(undefined)).toBe("unknown agent");
    expect(changeMark(file({}))).toBe("M");
    expect(changeMark(file({ change: "deleted", start_present: false, present: false }))).toBe("A→D");
    expect(countsText(file({}))).toEqual({ added: 2, removed: 1 });
    expect(countsText(file({ added: null, removed: null, binary: true }))).toBe("binary");
    expect(commitSummary("Fix it\n\nbody")).toBe("Fix it");
  });
});

class FakeSource implements EventSourceLike {
  readyState = 1;
  onopen: ((ev: unknown) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  listeners: Record<string, ((ev: { data: string; lastEventId: string }) => void)[]> = {};
  closed = false;
  constructor(readonly url: string) {}
  addEventListener(type: string, listener: (ev: { data: string; lastEventId: string }) => void): void {
    (this.listeners[type] ??= []).push(listener);
  }
  emit(type: string, data: unknown): void {
    for (const l of this.listeners[type] ?? []) l({ data: JSON.stringify(data), lastEventId: "" });
  }
  close(): void {
    this.closed = true;
  }
}

describe("the live run stream", () => {
  const entry = (seq: number) => ({ type: "entry", entry: { seq, at: "2026-11-16T09:00:00Z", kind: "commit", payload: {} } });

  it("starts after the newest entry, drops repeats and reconnects after an HTTP error with the cursor", () => {
    const sources: FakeSource[] = [];
    const scheduled: (() => void)[] = [];
    const seen: number[] = [];
    const stream = new RunLiveStream("/api/x/live", 7, (e) => seen.push(e.seq), (url) => {
      const s = new FakeSource(url);
      sources.push(s);
      return s;
    }, (fn) => (scheduled.push(fn), 0 as unknown as ReturnType<typeof setTimeout>));
    expect(sources[0]!.url).toBe("/api/x/live?after=7");
    sources[0]!.emit("entry", entry(7));
    sources[0]!.emit("entry", entry(8));
    sources[0]!.emit("entry", { nope: true });
    expect(seen).toEqual([8]);
    sources[0]!.readyState = 2;
    sources[0]!.onerror?.({});
    scheduled[0]!();
    expect(sources[1]!.url).toBe("/api/x/live?after=8");
    sources[1]!.emit("sealed", {});
    expect(sources[1]!.closed).toBe(true);
    stream.stop();
    expect(parseEntryFrame("not json")).toBeNull();
  });
});
