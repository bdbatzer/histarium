import { describe, expect, it } from "vitest";
import type { AccessState, OutcomeRequest, SandboxState, SandboxSummary, Suspension } from "../src/api/types";
import { freezeCauseText, freezeCountdown, hasContainer, headerSlots } from "../src/ui/header";
import { shouldReattach } from "../src/terminal/connection";

const FROZEN_AT = "2026-12-04T10:00:00.000000+00:00";
const SHUTDOWN_AT = "2026-12-04T11:00:00.000000+00:00";
const operatorFreeze: Suspension = { causes: [{ trigger: "operator", rules: [], at: FROZEN_AT }], frozen_at: FROZEN_AT, shutdown_at: SHUTDOWN_AT };
const cause = (trigger: Suspension["causes"][number]["trigger"], rules: string[] = []): Suspension =>
  ({ ...operatorFreeze, causes: [{ trigger, rules, at: FROZEN_AT }] });

const sandbox = (state: SandboxState, access: AccessState = "enabled", request: OutcomeRequest | null = null,
  suspension: Suspension | null = access === "suspended" ? operatorFreeze : null): SandboxSummary => ({
  name: "alpha",
  workspace: "alpha",
  image: "histarium-sandbox-base:latest",
  harnesses: ["claude-code"],
  state,
  state_observed_at: "2026-11-15T10:00:00.000000+00:00",
  access,
  suspension,
  outcome_request: request,
  policy: { providers: ["anthropic"], extra_domains: [], secret_rules: [], mcp_tools: [], limits: { memory_mib: 1, cpus: 1, pids: 1 }, freeze_timeout_minutes: 60, budget: null, recording_exclude: [] },
  sessions: [],
  pending_approvals: 0,
});

describe("header slots", () => {
  const idle = () => false;
  const cases: [SandboxState, AccessState, string, boolean, string][] = [
    ["absent", "enabled", "Start", false, "Emergency freeze"],
    ["stopped", "enabled", "Start", false, "Emergency freeze"],
    ["running", "enabled", "Shut down", false, "Emergency freeze"],
    ["unknown", "enabled", "Shut down", false, "Emergency freeze"],
    ["frozen", "suspended", "Shut down", false, "Resume"],
    ["running", "suspended", "Shut down", false, "Resume"],
    ["stopped", "cut_off", "Start", false, "Emergency freeze"], // one action: Start, which asks for the passkey
    ["absent", "cut_off", "Start", false, "Emergency freeze"],
  ];
  it.each(cases)("%s / %s: lifecycle %s (disabled %s), security %s", (state, access, lifecycle, disabled, security) => {
    const slots = headerSlots(sandbox(state, access), idle);
    expect(slots.lifecycle.label).toBe(lifecycle);
    expect(slots.lifecycle.disabled).toBe(disabled);
    expect(slots.security.label).toBe(security);
    expect(slots.lifecycle.icon).toBe("power"); // icon-only buttons; the label is the accessible name
    expect(slots.security.icon).toBe(security === "Resume" ? "play" : "pause");
    expect(slots.hint === null).toBe(access === "enabled"); // a hint only while frozen or cut off (or a request is pending)
    expect(slots.lifecycle.title.length + slots.security.title.length).toBeGreaterThan(40);
    expect(hasContainer(state)).toBe(lifecycle === "Shut down");
  });

  it("says that a Start after a security stop needs the passkey, in visible text, and marks the destructive Shut down", () => {
    const cut = headerSlots(sandbox("stopped", "cut_off"), idle);
    expect(cut.hint).toBe("Cut off after a security stop: Start asks for your passkey, and earlier tokens stay revoked.");
    expect(cut.lifecycle.title).toMatch(/needs a passkey confirmation/);
    expect(headerSlots(sandbox("frozen", "suspended"), idle).lifecycle.variant).toBe("stop");
    expect(headerSlots(sandbox("frozen", "suspended"), idle).lifecycle.title).toMatch(/revokes its sessions for good/);
    expect(headerSlots(sandbox("running"), idle).lifecycle.variant).toBe("plain");
    expect(headerSlots(sandbox("running"), (k) => k === "stop").lifecycle).toMatchObject({ label: "Shutting down…", disabled: true });
    expect(headerSlots(sandbox("frozen", "suspended"), (k) => k === "resume").security).toMatchObject({ label: "Resuming…", disabled: true });
  });

  const attempt = { requested_at: "2026-12-03T10:00:00.000000+00:00", attempted_at: "2026-12-03T10:00:01.000000+00:00", shutdown: null };

  it("says Frozen only when the launcher observed it frozen, with its cause and its shut down time", () => {
    const frozen = headerSlots(sandbox("frozen", "suspended"), idle).hint;
    expect(frozen).toMatch(/^Frozen \(Emergency freeze, \d\d:\d\d\); its sessions are suspended\. Resume continues the same processes/);
    expect(frozen).toMatch(/Histarium shuts it down at \d\d:\d\d unless it is resumed\.$/);
    const refused: OutcomeRequest = { ...attempt, outcome: "frozen", launcher_reached: true, observed_state: "running",
      reason: "state_not_reached", message: "the container did not reach the requested state" };
    const hint = headerSlots(sandbox("running", "suspended", refused), idle).hint;
    expect(hint).toMatch(/^Freeze requested, not confirmed: the launcher reports it running \(the container did not reach the requested state\)\. Histarium keeps asking\. Its sessions are suspended; Resume is unavailable until the freeze is confirmed, so Shut down is the way out\./);
    expect(headerSlots(sandbox("running", "suspended"), idle).hint).toMatch(/reports the sandbox running, not frozen/);
    expect(headerSlots(sandbox("unknown", "suspended"), idle).hint).not.toMatch(/^Frozen/);
  });

  it("disables Resume while a freeze is unconfirmed, with the reason inline", () => {
    const refused: OutcomeRequest = { ...attempt, outcome: "frozen", launcher_reached: true, observed_state: "running",
      reason: null, message: null };
    const slots = headerSlots(sandbox("running", "suspended", refused), idle);
    expect(slots.security).toMatchObject({ action: "resume", disabled: true });
    expect(slots.hint).toMatch(/Resume is unavailable until the freeze is confirmed, so Shut down is the way out/);
    expect(slots.lifecycle).toMatchObject({ action: "stop", disabled: false }); // the way out
    expect(headerSlots(sandbox("frozen", "suspended"), idle).security.disabled).toBe(false); // confirmed: resume works
    expect(headerSlots(sandbox("unknown", "suspended"), idle).security.disabled).toBe(true); // not observed frozen
  });

  it("shows an unconfirmed shut down and an unreachable launcher", () => {
    const unreached: OutcomeRequest = { ...attempt, outcome: "stopped", shutdown: "operator", launcher_reached: false,
      observed_state: null, reason: null, message: null };
    expect(headerSlots(sandbox("running", "enabled", unreached), idle).hint).toBe(
      "Shut down requested, not confirmed: the launcher could not be reached. Histarium keeps asking. The run stays open and recording.");
    const waiting: OutcomeRequest = { ...unreached, attempted_at: null, launcher_reached: true };
    expect(headerSlots(sandbox("running", "enabled", waiting), idle).hint).toMatch(/waiting for the launcher's answer/);
  });
});

describe("what froze a sandbox and when it is shut down", () => {
  it("names the cause in Histarium's words and the definition's rule names", () => {
    expect(freezeCauseText(operatorFreeze)).toBe("Emergency freeze");
    expect(freezeCauseText(cause("secret_rule", ["prod-db"]))).toBe("secret rule prod-db");
    expect(freezeCauseText(cause("credential"))).toBe("one of Histarium's own credentials in a request");
    expect(freezeCauseText(cause("unknown_rule"))).toBe("a rule this sandbox's definition does not have");
    const both: Suspension = { ...operatorFreeze, causes: [...operatorFreeze.causes, { trigger: "secret_rule", rules: ["prod-db"], at: SHUTDOWN_AT }] };
    expect(freezeCauseText(both)).toBe("Emergency freeze, then secret rule prod-db"); // every cause is named
  });

  it("counts down to the freeze timeout as visible text", () => {
    const at = (iso: string) => new Date(iso).getTime();
    expect(freezeCountdown(operatorFreeze, at("2026-12-04T10:00:00Z"))).toBe("shut down in 1 h 00 min");
    expect(freezeCountdown(operatorFreeze, at("2026-12-04T10:15:30Z"))).toBe("shut down in 45 min");
    expect(freezeCountdown(operatorFreeze, at("2026-12-04T10:59:31Z"))).toBe("shut down in under a minute");
    expect(freezeCountdown(operatorFreeze, at("2026-12-04T11:00:00Z"))).toBe("shutting down");
    const long = { ...operatorFreeze, shutdown_at: "2026-12-05T10:05:00.000000+00:00" };
    expect(freezeCountdown(long, at("2026-12-04T10:00:00Z"))).toBe("shut down in 24 h 05 min");
  });
});

describe("terminals after a Resume", () => {
  it("attach again when the sandbox stops being read-only, unless the harness exited or the pane is live", () => {
    expect(shouldReattach(true, false, false, "ended")).toBe(true); // the freeze closed it
    expect(shouldReattach(true, false, false, "failed")).toBe(true);
    expect(shouldReattach(true, false, true, "ended")).toBe(false); // the harness exited
    expect(shouldReattach(true, false, false, "live")).toBe(false);
    expect(shouldReattach(false, false, false, "ended")).toBe(false); // it was never frozen
    expect(shouldReattach(false, true, false, "ended")).toBe(false); // freezing now
  });
});
