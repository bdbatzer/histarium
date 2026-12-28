import { render } from "preact";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SandboxSummary, SessionView, Suspension } from "../src/api/types";
import { Controller, sessionStorageKey } from "../src/state/controller";
import {
  listedSessions,
  MOUNTED_TERMINALS,
  nextSelection,
  parseStoredSession,
  sessionTitle,
  statusDot,
  stepSelection,
  terminalKey,
  touchRecent,
} from "../src/state/sessions";
import { commandFor, PrefixKeys } from "../src/terminal/prefix";
import { HARNESS_ICONS, HarnessIcon } from "../src/ui/icons";

const A = "aaaaaaaa00000001";
const B = "bbbbbbbb00000002";
const C = "cccccccc00000003";
const D = "dddddddd00000004";

const session = (id: string, minute: number, extra: Partial<SessionView> = {}): SessionView => ({
  session_id: id,
  sandbox: "alpha",
  harness: "claude-code",
  process_state: "running",
  harness_status: "working",
  status_reported_at: null,
  started_at: `2026-11-15T10:${String(minute).padStart(2, "0")}:00.000000+00:00`,
  ended_at: null,
  exit_code: null,
  last_prompt: null,
  ...extra,
});
const ended = (id: string, minute: number): SessionView =>
  session(id, minute, { process_state: "exited", harness_status: "exited", ended_at: "2026-11-15T11:00:00.000000+00:00", exit_code: 0 });

const FROZEN: Suspension = {
  causes: [{ trigger: "operator", rules: [], at: "2026-11-15T10:00:00+00:00" }],
  frozen_at: "2026-11-15T10:00:00+00:00",
  shutdown_at: "2026-11-15T11:00:00+00:00",
};
const sandbox = (sessions: SessionView[], extra: Partial<SandboxSummary> = {}): SandboxSummary => ({
  name: "alpha",
  workspace: "alpha",
  image: "histarium-sandbox-base:latest",
  harnesses: ["claude-code"],
  state: "running",
  state_observed_at: "2026-11-15T10:00:00.000000+00:00",
  access: "enabled",
  suspension: null,
  outcome_request: null,
  policy: { providers: ["anthropic"], extra_domains: [], secret_rules: [], mcp_tools: [], limits: { memory_mib: 1, cpus: 1, pids: 1 }, freeze_timeout_minutes: 60, budget: null, recording_exclude: [] },
  sessions,
  pending_approvals: 0,
  ...extra,
});

describe("the session list rules", () => {
  it("lists live sessions only, newest first", () => {
    const listed = listedSessions(sandbox([session(A, 1), ended(B, 5), session(C, 3), session(D, 2, { process_state: "unknown" })]));
    expect(listed.map((s) => s.session_id)).toEqual([C, D, A]); // frozen ("unknown") sessions stay listed
    expect(listedSessions(sandbox([session(A, 1), session(C, 3)]), { [C]: true }).map((s) => s.session_id)).toEqual([A]);
  });

  it("keeps the selection, or moves to the neighbour of a session that went away", () => {
    expect(nextSelection([A, B, C], B, [A, B, C])).toBe(B);
    expect(nextSelection([A, C], B, [A, B, C])).toBe(C); // the one below
    expect(nextSelection([A, B], C, [A, B, C])).toBe(B); // the last went: the one above
    expect(nextSelection([D], C, [A, B, C])).toBe(D); // nothing near it left: the newest
    expect(nextSelection([], C, [C])).toBeNull();
    expect(nextSelection([A, B], null, [])).toBe(A);
  });

  it("steps through the list with wrapping", () => {
    expect(stepSelection([A, B, C], A, 1)).toBe(B);
    expect(stepSelection([A, B, C], A, -1)).toBe(C);
    expect(stepSelection([A, B, C], C, 1)).toBe(A);
    expect(stepSelection([A, B], null, -1)).toBe(B);
    expect(stepSelection([], null, 1)).toBeNull();
  });

  it("keeps at most a few terminals mounted, most recent first", () => {
    let recent: string[] = [];
    for (const id of [A, B, C, D]) recent = touchRecent(recent, terminalKey("alpha", id));
    expect(recent).toEqual([D, C, B].map((id) => `alpha/${id}`));
    expect(recent).toHaveLength(MOUNTED_TERMINALS);
    expect(touchRecent(recent, "alpha/" + B)[0]).toBe("alpha/" + B);
  });

  it("titles a row with the prompt, or New session and its start time", () => {
    expect(sessionTitle(session(A, 1, { last_prompt: "  fix the tests  " }))).toBe("fix the tests");
    expect(sessionTitle(session(A, 1))).toMatch(/^New session · \d\d:\d\d$/);
    expect(sessionTitle(session(A, 1, { last_prompt: "" }))).toMatch(/^New session/);
  });

  it("maps hook status to a dot, never guessing", () => {
    expect(statusDot(session(A, 1, { harness_status: "working" }))).toBe("working");
    expect(statusDot(session(A, 1, { harness_status: "waiting_for_input" }))).toBe("waiting");
    expect(statusDot(session(A, 1, { harness_status: "waiting_for_permission" }))).toBe("waiting");
    expect(statusDot(session(A, 1, { harness_status: "turn_finished" }))).toBe("finished");
    expect(statusDot(session(A, 1, { harness_status: "turn_failed" }))).toBe("failed");
    expect(statusDot(session(A, 1, { harness_status: "unavailable" }))).toBe("unavailable");
    expect(statusDot(session(A, 1, { harness_status: "unknown" }))).toBe("unavailable");
    expect(statusDot(session(A, 1, { process_state: "unknown" }))).toBe("unavailable");
  });

  it("accepts a stored selection only if it is a session id", () => {
    expect(parseStoredSession(A)).toBe(A);
    for (const bad of [null, "", "../../x", "<b>", "A".repeat(16), "a".repeat(80)]) expect(parseStoredSession(bad)).toBeNull();
  });
});

describe("harness icons", () => {
  const iconOf = (harness: string) => {
    const host = document.createElement("div");
    render(<HarnessIcon harness={harness} />, host);
    return host.querySelector("svg")?.getAttribute("data-icon");
  };

  it("has one inline SVG per harness, Claude Code first, and a generic fallback", () => {
    expect(Object.keys(HARNESS_ICONS)[0]).toBe("claude-code");
    for (const harness of Object.keys(HARNESS_ICONS)) expect(iconOf(harness)).toBe(harness);
    expect(iconOf("some-new-cli")).toBe("generic");
  });
});

describe("prefix keys", () => {
  const key = (k: string, extra: Partial<KeyboardEventInit> = {}) => new KeyboardEvent("keydown", { key: k, cancelable: true, ...extra });

  it("switch with up and down, open with c; nothing closes a session or splits", () => {
    expect(commandFor(key("ArrowUp"))).toEqual({ kind: "step", step: -1 });
    expect(commandFor(key("ArrowDown"))).toEqual({ kind: "step", step: 1 });
    expect(commandFor(key("c"))).toEqual({ kind: "new" });
    for (const k of ["x", "%", '"', "ArrowLeft", "ArrowRight"]) expect(commandFor(key(k))).toBeNull();
  });

  it("consumes the prefix and the next key, then lets keys through again", () => {
    const run = vi.fn();
    const prefix = new PrefixKeys(run);
    expect(prefix.handle(key(" ", { ctrlKey: true, code: "Space" }))).toBe(true);
    expect(prefix.handle(key("ArrowDown"))).toBe(true);
    expect(run).toHaveBeenCalledWith({ kind: "step", step: 1 });
    expect(prefix.handle(key("ArrowDown"))).toBe(false);
  });
});

describe("the controller keeps the selection in step with the server", () => {
  const key = sessionStorageKey("localhost", "alpha");
  const controllerWith = (summary: SandboxSummary) => {
    const controller = new Controller();
    controller.store.set({ status: { enrolled: true, authenticated: true, session_expires_at: null, rp_id: "localhost", newest_device: null } });
    const api = controller.api as unknown as Record<string, unknown>;
    api.projects = vi.fn(async () => ({ sandboxes: [summary], errors: [] }));
    api.providerStatus = vi.fn(async (provider: string) => ({ provider, state: "ok", credential: "chatgpt_login", sign_in: "device_code", reason: null, checked_at: "" }));
    return controller;
  };

  beforeEach(() => localStorage.clear());

  it("shows the newest live session at first, and remembers a selection per sandbox", async () => {
    const controller = controllerWith(sandbox([session(A, 1), session(B, 2)]));
    await controller.refreshProjects();
    expect(controller.currentOf("alpha")).toBe(B);
    expect(controller.store.get().recent).toEqual([`alpha/${B}`]);
    controller.selectSession("alpha", A, false);
    expect(localStorage.getItem(key)).toBe(A);
    expect(controller.store.get().recent).toEqual([`alpha/${A}`, `alpha/${B}`]);
  });

  it("restores a stored selection that is still live, and ignores one that ended or is malformed", async () => {
    localStorage.setItem(key, A);
    const restored = controllerWith(sandbox([session(A, 1), session(B, 2)]));
    await restored.refreshProjects();
    expect(restored.currentOf("alpha")).toBe(A);
    localStorage.setItem(key, A);
    const gone = controllerWith(sandbox([ended(A, 1), session(B, 2)]));
    await gone.refreshProjects();
    expect(gone.currentOf("alpha")).toBe(B);
    localStorage.setItem(key, "<script>");
    const bad = controllerWith(sandbox([session(A, 1), session(B, 2)]));
    await bad.refreshProjects();
    expect(bad.currentOf("alpha")).toBe(B);
  });

  it("when the shown session ends, shows its neighbour and notes why; frozen sessions stay", async () => {
    const controller = controllerWith(sandbox([session(A, 1), session(B, 2), session(C, 3)]));
    await controller.refreshProjects();
    controller.selectSession("alpha", B, false);
    controller.applyLive({ type: "sandbox", sandbox: sandbox([session(A, 1), { ...session(B, 2), process_state: "unknown" }, session(C, 3)], { state: "frozen", access: "suspended", suspension: FROZEN }) });
    expect(controller.currentOf("alpha")).toBe(B);
    controller.applyLive({ type: "sandbox", sandbox: sandbox([session(A, 1), ended(B, 2), session(C, 3)]) });
    expect(controller.currentOf("alpha")).toBe(A); // below B in the newest-first list
    expect(controller.store.get().notice?.text).toContain("session ended");
    expect(controller.store.get().recent).not.toContain(`alpha/${B}`); // its terminal is unmounted
  });

  it("a session whose harness exited leaves the list at once", async () => {
    const controller = controllerWith(sandbox([session(A, 1), session(B, 2)]));
    await controller.refreshProjects();
    controller.sessionExited("alpha", B, "The harness exited with code 0.");
    expect(controller.listed("alpha")).toEqual([A]);
    expect(controller.currentOf("alpha")).toBe(A);
    expect(controller.store.get().notice?.text).toContain("exited with code 0");
  });

  it("Close notes nothing; a new session is shown at once; the prefix switches and opens", async () => {
    const controller = controllerWith(sandbox([session(A, 1), session(B, 2)]));
    await controller.refreshProjects();
    controller.store.set({ selected: "alpha" });
    const api = controller.api as unknown as Record<string, unknown>;
    api.stopSession = vi.fn(async () => ended(B, 2));
    await controller.closeSession("alpha", B);
    expect(controller.listed("alpha")).toEqual([A]);
    expect(controller.store.get().notice).toBeNull();
    api.openSession = vi.fn(async () => session(C, 9));
    const press = (k: string, extra: Partial<KeyboardEventInit> = {}) =>
      controller.prefix.handle(new KeyboardEvent("keydown", { key: k, cancelable: true, ...extra }));
    press(" ", { ctrlKey: true, code: "Space" });
    press("c"); // one harness: opens at once
    await vi.waitFor(() => expect(controller.currentOf("alpha")).toBe(C));
    expect(controller.listed("alpha")).toEqual([C, A]);
    press(" ", { ctrlKey: true, code: "Space" });
    press("ArrowDown");
    expect(controller.currentOf("alpha")).toBe(A);
  });

  it("with several harnesses, New session asks which one", async () => {
    const controller = controllerWith(sandbox([session(A, 1)], { harnesses: ["claude-code", "codex"] }));
    await controller.refreshProjects();
    const open = vi.fn(async () => session(B, 2));
    (controller.api as unknown as Record<string, unknown>).openSession = open;
    controller.requestNewSession("alpha");
    expect(controller.store.get().harnessPickFor).toBe("alpha");
    expect(open).not.toHaveBeenCalled();
    await controller.newSession("alpha", "codex");
    expect(open).toHaveBeenCalledWith("alpha", "codex", 120, 40);
    expect(controller.store.get().harnessPickFor).toBeNull();
  });

  it("no new session while frozen (suspended) or cut off", async () => {
    const controller = controllerWith(sandbox([session(A, 1)], { state: "frozen", access: "suspended", suspension: FROZEN }));
    await controller.refreshProjects();
    const open = vi.fn();
    (controller.api as unknown as Record<string, unknown>).openSession = open;
    controller.requestNewSession("alpha");
    expect(open).not.toHaveBeenCalled();
    expect(controller.store.get().notice?.text).toMatch(/running sandbox with access/);
  });
});
