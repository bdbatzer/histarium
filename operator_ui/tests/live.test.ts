import { describe, expect, it, vi } from "vitest";
import { LiveStream, parseLiveFrame, type EventSourceLike } from "../src/api/live";
import type { LiveUpdate } from "../src/api/types";

class FakeSource implements EventSourceLike {
  readyState = 0;
  onopen: ((ev: unknown) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  closed = false;
  listeners = new Map<string, (ev: { data: string; lastEventId: string }) => void>();
  constructor(readonly url: string) {}
  addEventListener(type: string, listener: (ev: { data: string; lastEventId: string }) => void) {
    this.listeners.set(type, listener);
  }
  close() {
    this.closed = true;
    this.readyState = 2;
  }
  emit(type: string, payload: unknown, lastEventId: string) {
    this.listeners.get(type)?.({ data: JSON.stringify(payload), lastEventId });
  }
}

function harness() {
  const sources: FakeSource[] = [];
  const updates: LiveUpdate[] = [];
  const states: string[] = [];
  const timers: { fn: () => void; ms: number }[] = [];
  const onOpen = vi.fn();
  const stream = new LiveStream(
    { onUpdate: (u) => updates.push(u), onState: (s) => states.push(s), onOpen },
    (url) => {
      const source = new FakeSource(url);
      sources.push(source);
      return source;
    },
    ((fn: () => void, ms: number) => {
      timers.push({ fn, ms });
      return timers.length as unknown as ReturnType<typeof setTimeout>;
    }) as never,
  );
  return { stream, sources, updates, states, timers, onOpen };
}

describe("LiveStream", () => {
  it("reports connecting then live, and delivers parsed frames", () => {
    const h = harness();
    h.stream.start();
    expect(h.states).toEqual(["connecting"]);
    h.sources[0]!.onopen?.({});
    expect(h.states.at(-1)).toBe("live");
    expect(h.onOpen).toHaveBeenCalledOnce();
    h.sources[0]!.emit("approvals", { type: "approvals", pending: [] }, "1-2");
    expect(h.updates).toEqual([{ type: "approvals", pending: [] }]);
  });

  it("shows connection lost on an error and leaves the browser to retry while it is still connecting", () => {
    const h = harness();
    h.stream.start();
    h.sources[0]!.onopen?.({});
    h.sources[0]!.readyState = 0; // CONNECTING: the browser retries (and sends Last-Event-ID) by itself
    h.sources[0]!.onerror?.({});
    expect(h.states.at(-1)).toBe("lost");
    expect(h.timers).toHaveLength(0);
    expect(h.sources).toHaveLength(1);
    h.sources[0]!.onopen?.({});
    expect(h.states.at(-1)).toBe("live");
  });

  it("reconnects itself after the browser gives up, resuming from the last event id with backoff", () => {
    const h = harness();
    h.stream.start();
    h.sources[0]!.onopen?.({});
    h.sources[0]!.emit("security_event", { type: "security_event", seq: 5, event: {} }, "5-9");
    h.sources[0]!.readyState = 2; // CLOSED (an HTTP error)
    h.sources[0]!.onerror?.({});
    expect(h.states.at(-1)).toBe("lost");
    expect(h.timers).toHaveLength(1);
    const first = h.timers[0]!;
    first.fn();
    expect(h.sources[1]!.url).toBe("/api/live?after=5-9");
    // fails again: the delay grows
    h.sources[1]!.readyState = 2;
    h.sources[1]!.onerror?.({});
    expect(h.timers[1]!.ms).toBeGreaterThan(first.ms);
    h.timers[1]!.fn();
    h.sources[2]!.onopen?.({});
    h.sources[2]!.readyState = 2;
    h.sources[2]!.onerror?.({});
    expect(h.timers[2]!.ms).toBe(first.ms); // a successful open resets the backoff
  });

  it("ignores frames and errors from a replaced connection, and stops cleanly", () => {
    const h = harness();
    h.stream.start();
    const old = h.sources[0]!;
    old.readyState = 2;
    old.onerror?.({});
    h.timers[0]!.fn();
    old.emit("approvals", { type: "approvals", pending: [] }, "1-1");
    expect(h.updates).toHaveLength(0);
    h.stream.stop();
    expect(h.sources[1]!.closed).toBe(true);
    h.sources[1]!.onerror?.({});
    expect(h.timers).toHaveLength(1);
  });

  it("does not use a malformed last event id in the URL", () => {
    const h = harness();
    h.stream.start();
    h.sources[0]!.emit("approvals", { type: "approvals", pending: [] }, "../../x");
    h.sources[0]!.readyState = 2;
    h.sources[0]!.onerror?.({});
    h.timers[0]!.fn();
    expect(h.sources[1]!.url).toBe("/api/live");
  });
});

describe("parseLiveFrame", () => {
  it("accepts only frames whose type matches the SSE event name", () => {
    expect(parseLiveFrame("sandbox", '{"type":"sandbox","sandbox":{}}')).not.toBeNull();
    expect(parseLiveFrame("sandbox", '{"type":"approvals","pending":[]}')).toBeNull();
    expect(parseLiveFrame("sandbox", "not json")).toBeNull();
    expect(parseLiveFrame("sandbox", "null")).toBeNull();
    expect(parseLiveFrame("other", '{"type":"other"}')).toBeNull();
  });
});
