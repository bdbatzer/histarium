import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ProviderStatus, SandboxSummary, SessionView } from "../src/api/types";
import { Controller } from "../src/state/controller";
import { noticeFor, noticeText, problemText, problemTitle, PROVIDER_BY_HARNESS } from "../src/ui/provider";

const status = (extra: Partial<ProviderStatus>): ProviderStatus => ({
  provider: "openai",
  state: "ok",
  credential: "chatgpt_login",
  sign_in: "device_code",
  reason: null,
  checked_at: "2026-12-02T10:00:00+00:00",
  ...extra,
});

const view = (id: string): SessionView => ({
  session_id: id,
  sandbox: "alpha",
  harness: "codex",
  process_state: "running",
  harness_status: "unknown",
  status_reported_at: null,
  started_at: "2026-12-02T10:00:00+00:00",
  ended_at: null,
  exit_code: null,
});

const alpha: SandboxSummary = {
  name: "alpha",
  workspace: "alpha",
  image: "histarium-sandbox-base:latest",
  harnesses: ["claude-code", "codex"],
  state: "running",
  state_observed_at: "2026-12-02T10:00:00+00:00",
  access: "enabled",
  suspension: null,
  outcome_request: null,
  policy: { providers: ["anthropic", "openai"], extra_domains: [], secret_rules: [], mcp_tools: [], limits: { memory_mib: 1, cpus: 1, pids: 1 }, freeze_timeout_minutes: 60, budget: null, recording_exclude: [] },
  sessions: [],
  pending_approvals: 0,
};

describe("provider helpers", () => {
  it("maps harnesses to the providers the control plane checks", () => {
    expect(PROVIDER_BY_HARNESS["claude-code"]).toBe("anthropic");
    expect(PROVIDER_BY_HARNESS.codex).toBe("openai");
    expect(PROVIDER_BY_HARNESS.antigravity).toBe("google");
    expect(problemTitle(status({ state: "needs_sign_in", provider: "google", credential: "none", sign_in: "paste_code",
      reason: "not signed in" }))).toBe("Sign in to Google");
  });

  it("explains each problem without offering a flow for an API key", () => {
    const unreachable = status({ state: "unreachable", reason: "DNS lookup for chatgpt.com failed" });
    expect(problemTitle(unreachable)).toBe("OpenAI can't be reached");
    expect(problemText(unreachable, true)).toMatch(/DNS lookup for chatgpt.com failed.*The session was not started.*not a security event/);
    const key = status({ state: "needs_sign_in", credential: "api_key", sign_in: null, reason: "the API key was refused" });
    expect(problemTitle(key)).toBe("OpenAI API key refused");
    expect(problemText(key, false)).toMatch(/Replace it in \/etc\/histarium\/credentials/);
    const signIn = status({ state: "needs_sign_in", provider: "anthropic", credential: "none", sign_in: "paste_code", reason: "not signed in" });
    expect(problemTitle(signIn)).toBe("Sign in to Anthropic");
    expect(problemText(signIn, true)).toMatch(/never reaches this browser or a sandbox/);
  });

  it("marks sessions of the provider that refused the credential", () => {
    const notices = [{ provider: "openai" as const, credential: "chatgpt_login" as const, reported_at: "" }];
    expect(noticeFor(notices, "claude-code")).toBeUndefined();
    const notice = noticeFor(notices, "codex");
    expect(notice && noticeText(notice)).toBe("OpenAI sign-in expired: sign in again");
    expect(noticeText({ provider: "anthropic", credential: "api_key", reported_at: "" })).toMatch(/refused the API key/);
  });
});

describe("New session checks the provider first", () => {
  let controller: Controller;
  let api: Record<string, ReturnType<typeof vi.fn>>;

  beforeEach(async () => {
    vi.useRealTimers();
    controller = new Controller();
    api = controller.api as unknown as Record<string, ReturnType<typeof vi.fn>>;
    api.projects = vi.fn(async () => ({ sandboxes: [alpha], errors: [] }));
    api.openSession = vi.fn(async () => view("cccccccc00000001"));
    api.runs = vi.fn(async () => ({ sandbox: "alpha", runs: [] }));
    await controller.refreshProjects();
  });

  it("ok opens the session at once", async () => {
    api.providerStatus = vi.fn(async () => status({}));
    await controller.newSession("alpha", "codex");
    expect(api.providerStatus).toHaveBeenCalledWith("openai");
    expect(api.openSession).toHaveBeenCalledWith("alpha", "codex", 120, 40);
    expect(controller.store.get().provider).toBeNull();
  });

  it("unreachable shows the dialog and starts nothing", async () => {
    api.providerStatus = vi.fn(async () => status({ state: "unreachable", reason: "cannot connect to chatgpt.com" }));
    await controller.newSession("alpha", "codex");
    expect(api.openSession).not.toHaveBeenCalled();
    expect(controller.store.get().provider?.stage).toBe("problem");
    expect(controller.store.get().provider?.status?.reason).toBe("cannot connect to chatgpt.com");
  });

  it("a finished device-code sign-in opens the session that was asked for", async () => {
    vi.useFakeTimers();
    api.providerStatus = vi.fn(async () => status({ state: "needs_sign_in", credential: "none", reason: "not signed in" }));
    api.startSignIn = vi.fn(async () => ({ flow_id: "f".repeat(32), provider: "openai", kind: "device_code",
      url: "https://auth.openai.com/codex/device", user_code: "ABCD-1234", expires_at: "" }));
    let state = "pending";
    api.signInProgress = vi.fn(async () => ({ flow_id: "f".repeat(32), provider: "openai", state, error: null }));
    await controller.newSession("alpha", "codex");
    expect(api.openSession).not.toHaveBeenCalled();
    await controller.startSignIn();
    expect(controller.store.get().provider?.flow?.user_code).toBe("ABCD-1234");
    await vi.advanceTimersByTimeAsync(2100);
    expect(api.signInProgress).toHaveBeenCalledTimes(1);
    state = "succeeded";
    await vi.advanceTimersByTimeAsync(2100);
    await vi.waitFor(() => expect(api.openSession).toHaveBeenCalledWith("alpha", "codex", 120, 40));
    expect(controller.store.get().provider).toBeNull();
    vi.useRealTimers();
  });

  it("a failed pasted code keeps the dialog open with the reason", async () => {
    api.providerStatus = vi.fn(async () => status({ provider: "anthropic", state: "needs_sign_in", credential: "none",
      sign_in: "paste_code", reason: "not signed in" }));
    api.startSignIn = vi.fn(async () => ({ flow_id: "a".repeat(32), provider: "anthropic", kind: "paste_code",
      url: "https://claude.com/cai/oauth/authorize?x=1", user_code: null, expires_at: "" }));
    api.submitSignInCode = vi.fn(async () => ({ flow_id: "a".repeat(32), provider: "anthropic", state: "failed",
      error: "Anthropic refused the code (HTTP 400)" }));
    await controller.newSession("alpha", "claude-code");
    await controller.startSignIn();
    await controller.submitSignInCode("bad#state");
    const dialog = controller.store.get().provider;
    expect(dialog?.stage).toBe("problem");
    expect(dialog?.error).toMatch(/refused the code/);
    expect(api.openSession).not.toHaveBeenCalled();
  });

  it("closing the dialog stops polling", async () => {
    vi.useFakeTimers();
    api.providerStatus = vi.fn(async () => status({ state: "needs_sign_in", credential: "none", reason: "not signed in" }));
    api.startSignIn = vi.fn(async () => ({ flow_id: "f".repeat(32), provider: "openai", kind: "device_code",
      url: "https://auth.openai.com/codex/device", user_code: "ABCD-1234", expires_at: "" }));
    api.signInProgress = vi.fn();
    await controller.newSession("alpha", "codex");
    await controller.startSignIn();
    controller.closeProviderDialog();
    await vi.advanceTimersByTimeAsync(5000);
    expect(api.signInProgress).not.toHaveBeenCalled();
    vi.useRealTimers();
  });

  it("live frames carry the credential notices", () => {
    controller.applyLive({ type: "credential_notices", notices: [{ provider: "openai", credential: "chatgpt_login", reported_at: "" }] });
    expect(controller.store.get().credentialNotices).toHaveLength(1);
  });

  it("live frames replace the system alarms (shown until the control plane clears them)", () => {
    const alarm = { kind: "access_snapshot_unpublished" as const, sandbox: null, since: "2026-12-03T10:00:00+00:00", message: "x" };
    controller.applyLive({ type: "system_alarms", alarms: [alarm] });
    expect(controller.store.get().systemAlarms).toEqual([alarm]);
    controller.applyLive({ type: "system_alarms", alarms: [] });
    expect(controller.store.get().systemAlarms).toEqual([]);
  });
});
