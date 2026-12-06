import { afterEach, describe, expect, it, vi } from "vitest";
import { b64urlToBytes, bytesToB64url } from "../src/api/webauthn";
import {
  binaryStringToBytes,
  chunkInput,
  closeState,
  shouldReattach,
  exitedDetail,
  outputSettle,
  resizeFrame,
  terminalUrl,
} from "../src/terminal/connection";
import { keyBytes } from "../src/terminal/registry";

describe("terminal framing", () => {
  it("builds resize control frames and refuses sizes the server would close on", () => {
    expect(JSON.parse(resizeFrame(80, 24)!)).toEqual({ type: "resize", cols: 80, rows: 24 });
    expect(resizeFrame(19, 24)).toBeNull();
    expect(resizeFrame(80, 4)).toBeNull();
    expect(resizeFrame(1001, 24)).toBeNull();
    expect(resizeFrame(80, 501)).toBeNull();
    expect(resizeFrame(80.5, 24)).toBeNull();
    expect(resizeFrame(NaN, 24)).toBeNull();
    expect(new TextEncoder().encode(resizeFrame(1000, 500)!).length).toBeLessThanOrEqual(1024);
  });

  it("splits input into frames of at most 64 KiB", () => {
    const chunks = chunkInput(new Uint8Array(64 * 1024 * 2 + 10));
    expect(chunks.map((c) => c.length)).toEqual([65536, 65536, 10]);
    expect(chunkInput(new Uint8Array(0))).toEqual([]);
  });

  it("converts xterm binary strings to bytes", () => {
    expect([...binaryStringToBytes("\x00\xff\x7f")]).toEqual([0, 255, 127]);
  });

  it("maps close codes to pane states", () => {
    expect(closeState(1000, "closed")).toMatchObject({ kind: "failed", retry: true }); // only an exited frame ends
    expect(closeState(4410, "session_ended")).toMatchObject({ kind: "ended" });
    expect(closeState(4404, "unknown_session")).toMatchObject({ kind: "ended" });
    expect(closeState(4409, "not_running")).toMatchObject({ kind: "failed", retry: false });
    expect(closeState(4503, "runner_unavailable")).toMatchObject({ kind: "failed", retry: true });
    expect(closeState(1008, "signed out")).toMatchObject({ kind: "failed", retry: false, detail: "You were signed out." });
    expect(closeState(1006, "")).toMatchObject({ kind: "failed", retry: true });
  });

  it("never shows a terminal the freeze or the runner closed as an ended session", () => {
    const frozen = closeState(4409, "access_revoked");
    expect(frozen).toMatchObject({ kind: "failed", retry: false }); // reattached on Resume, not retried while frozen
    expect(frozen.kind === "failed" && frozen.detail).toMatch(/Resume reconnects it/);
    expect(shouldReattach(true, false, false, frozen.kind)).toBe(true);
    for (const reason of ["runner_disconnected", "slow_consumer"]) {
      expect(closeState(4503, reason)).toMatchObject({ kind: "failed", retry: true });
    }
    expect(closeState(4502, "runner_protocol")).toMatchObject({ kind: "failed", retry: true });
    // The old wording of a runner-side close no longer exists, and a 1000 with any reason is not "ended".
    expect(closeState(1000, "runner closed the terminal").kind).toBe("failed");
  });

  it("describes exits", () => {
    expect(exitedDetail({ exit_code: 0, signal: null })).toContain("code 0");
    expect(exitedDetail({ exit_code: null, signal: 9 })).toContain("signal 9");
  });

  it("builds the terminal URL with encoded segments and the right scheme", () => {
    expect(terminalUrl({ protocol: "https:", host: "h.ts.net" }, "web-app", "abc")).toBe("wss://h.ts.net/api/sandboxes/web-app/sessions/abc/terminal");
    expect(terminalUrl({ protocol: "http:", host: "localhost:8090" }, "a/b", "c d")).toBe("ws://localhost:8090/api/sandboxes/a%2Fb/sessions/c%20d/terminal");
  });

  it("sends arrow keys as normal or application sequences", () => {
    expect(keyBytes("up", false)).toBe("\x1b[A");
    expect(keyBytes("up", true)).toBe("\x1bOA");
    expect(keyBytes("down", false)).toBe("\x1b[B");
    expect(keyBytes("send", false)).toBe("\r");
    expect(keyBytes("esc", false)).toBe("\x1b");
    expect(keyBytes("tab", false)).toBe("\t");
  });
});

describe("sending the size again once output settles (Claude Code drew at its start size)", () => {
  afterEach(() => vi.useRealTimers());

  it("fires once per connection when the first output has been quiet, not before any output", () => {
    vi.useFakeTimers();
    const onSettle = vi.fn();
    const settle = outputSettle(onSettle, 300, 2000);
    settle.output(); // before arm: nothing
    vi.advanceTimersByTime(1000);
    settle.arm();
    vi.advanceTimersByTime(5000);
    expect(onSettle).not.toHaveBeenCalled(); // no output yet
    settle.output();
    vi.advanceTimersByTime(200);
    settle.output(); // still drawing
    vi.advanceTimersByTime(299);
    expect(onSettle).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(onSettle).toHaveBeenCalledTimes(1);
    settle.output(); // later output (typing, a running turn) does not send it again
    vi.advanceTimersByTime(5000);
    expect(onSettle).toHaveBeenCalledTimes(1);
    settle.arm(); // a reconnect: once more
    settle.output();
    vi.advanceTimersByTime(300);
    expect(onSettle).toHaveBeenCalledTimes(2);
  });

  it("fires at the latest maxMs after output began, and never after cancel", () => {
    vi.useFakeTimers();
    const onSettle = vi.fn();
    const settle = outputSettle(onSettle, 300, 2000);
    settle.arm();
    for (let t = 0; t < 1900; t += 100) {
      settle.output();
      vi.advanceTimersByTime(100);
    }
    expect(onSettle).not.toHaveBeenCalled();
    settle.output();
    vi.advanceTimersByTime(100);
    expect(onSettle).toHaveBeenCalledTimes(1);
    settle.arm();
    settle.output();
    settle.cancel();
    vi.advanceTimersByTime(5000);
    expect(onSettle).toHaveBeenCalledTimes(1);
  });
});

describe("base64url", () => {
  it("round-trips bytes", () => {
    const bytes = new Uint8Array([0, 250, 251, 252, 253, 254, 255, 1, 2]);
    const text = bytesToB64url(bytes.buffer);
    expect(text).not.toMatch(/[+/=]/);
    expect([...b64urlToBytes(text)]).toEqual([...bytes]);
  });
});
