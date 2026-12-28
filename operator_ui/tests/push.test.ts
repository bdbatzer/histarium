import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SandboxSummary, SessionView } from "../src/api/types";
import { Controller } from "../src/state/controller";
import { base64UrlBytes, parseOpenTarget, subscriptionBody, type OpenTarget, type PushBrowser } from "../src/ui/push";

const SESSION = "cccccccc00000001";
const KEY = "B".repeat(87);

const view = (id: string): SessionView => ({
  session_id: id,
  sandbox: "alpha",
  harness: "codex",
  process_state: "running",
  harness_status: "waiting_for_permission",
  status_reported_at: null,
  started_at: "2026-12-12T10:00:00+00:00",
  ended_at: null,
  exit_code: null,
});

const sandbox = (name: string, sessions: SessionView[] = []): SandboxSummary => ({
  name,
  workspace: name,
  image: "histarium-sandbox-base:latest",
  harnesses: ["codex"],
  state: "running",
  state_observed_at: "2026-12-12T10:00:00+00:00",
  access: "enabled",
  suspension: null,
  outcome_request: null,
  policy: { providers: ["openai"], extra_domains: [], secret_rules: [], mcp_tools: [], limits: { memory_mib: 1, cpus: 1, pids: 1 }, freeze_timeout_minutes: 60, budget: null, recording_exclude: [] },
  sessions,
  pending_approvals: 0,
});

function fakeSubscription(endpoint = "https://fcm.googleapis.com/fcm/send/abc"): PushSubscription {
  return {
    endpoint,
    toJSON: () => ({ endpoint, keys: { p256dh: `${"A".repeat(87)}=`, auth: "C".repeat(22) } }),
    unsubscribe: vi.fn(async () => true),
  } as unknown as PushSubscription;
}

class FakePush implements PushBrowser {
  subscription: PushSubscription | null = null;
  keyMatches = true;
  opener: ((target: OpenTarget) => void) | null = null;
  supported = () => true;
  current = vi.fn(async () => this.subscription);
  subscribe = vi.fn(async () => (this.subscription = fakeSubscription()));
  matches = () => this.keyMatches;
  clearShown = vi.fn(async () => undefined);
  onOpen(handler: (target: OpenTarget) => void): void {
    this.opener = handler;
  }
}

describe("push helpers", () => {
  it("reads only a well-formed target from a notification's URL", () => {
    expect(parseOpenTarget(`?sandbox=alpha&session=${SESSION}`)).toEqual({ sandbox: "alpha", session: SESSION });
    expect(parseOpenTarget("?sandbox=alpha&session=../x")).toEqual({ sandbox: "alpha", session: null });
    expect(parseOpenTarget("?sandbox=Alpha")).toBeNull();
    expect(parseOpenTarget("?session=" + SESSION)).toBeNull();
    expect(parseOpenTarget("")).toBeNull();
  });

  it("decodes the server's key and sends the subscription keys without padding", () => {
    expect(Array.from(base64UrlBytes("AQID_-8"))).toEqual([1, 2, 3, 255, 239]);
    const body = subscriptionBody(fakeSubscription());
    expect(body?.keys.p256dh).toBe("A".repeat(87));
    expect(body?.keys.auth).toBe("C".repeat(22));
  });

  it("the service worker shows fixed texts and opens only validated targets", () => {
    const worker = readFileSync(join(__dirname, "..", "public", "sw.js"), "utf8");
    for (const kind of ["approval_needed", "turn_finished", "turn_failed", "security_stop", "test"]) expect(worker).toContain(`${kind}:`);
    expect(worker).not.toMatch(/notice\.(summary|prompt|message|text)/); // nothing from the payload is shown
    expect(worker).not.toContain("addEventListener(\"fetch\""); // no caching, no request handling
  });
});

describe("notifications in the controller", () => {
  let controller: Controller;
  let push: FakePush;
  let api: Record<string, ReturnType<typeof vi.fn>>;

  beforeEach(async () => {
    push = new FakePush();
    controller = new Controller(undefined, push);
    api = controller.api as unknown as Record<string, ReturnType<typeof vi.fn>>;
    api.projects = vi.fn(async () => ({ sandboxes: [sandbox("alpha", [view(SESSION)]), sandbox("beta")], errors: [] }));
    api.runs = vi.fn(async () => ({ sandbox: "alpha", runs: [] }));
    api.notifications = vi.fn(async () => ({ web_push: true, public_key: KEY }));
    api.subscribePush = vi.fn(async () => null);
    api.unsubscribePush = vi.fn(async () => null);
    await controller.refreshProjects();
  });

  it("stays off and offers nothing when the server sends no Web Push", async () => {
    api.notifications = vi.fn(async () => ({ web_push: false, public_key: null }));
    await controller.initPush();
    expect(controller.store.get().push).toEqual({ supported: true, server: false, on: false });
  });

  it("re-registers an existing subscription, and drops one made for another key", async () => {
    push.subscription = fakeSubscription();
    await controller.initPush();
    expect(api.subscribePush).toHaveBeenCalledOnce();
    expect(controller.store.get().push.on).toBe(true);

    push.keyMatches = false;
    const stale = push.subscription;
    await controller.initPush();
    expect(stale.unsubscribe).toHaveBeenCalled();
    expect(controller.store.get().push.on).toBe(false);
  });

  it("turns notifications on and off for this device", async () => {
    await controller.initPush();
    await controller.setPush(true);
    expect(push.subscribe).toHaveBeenCalledWith(KEY);
    expect(api.subscribePush).toHaveBeenCalledWith({
      endpoint: "https://fcm.googleapis.com/fcm/send/abc",
      keys: { p256dh: "A".repeat(87), auth: "C".repeat(22) },
    });
    expect(controller.store.get().push.on).toBe(true);
    await controller.setPush(false);
    expect(api.unsubscribePush).toHaveBeenCalledWith("https://fcm.googleapis.com/fcm/send/abc");
    expect(controller.store.get().push.on).toBe(false);
  });

  it("a refused permission leaves it off with the reason", async () => {
    push.subscribe = vi.fn(async () => {
      throw new Error("notifications are not allowed for this site in the browser");
    });
    await controller.setPush(true);
    expect(controller.store.get().push.on).toBe(false);
    expect(controller.store.get().notice?.text).toMatch(/not allowed/);
  });

  it("a tapped notification opens the sandbox's Terminals with that session", async () => {
    await controller.initPush();
    controller.select("beta");
    push.opener?.({ sandbox: "alpha", session: SESSION });
    const s = controller.store.get();
    expect(s.selected).toBe("alpha");
    expect(s.tab).toBe("terminals");
    expect(s.current.alpha).toBe(SESSION);
    push.opener?.({ sandbox: "gone", session: null }); // an unknown sandbox changes nothing
    expect(controller.store.get().selected).toBe("alpha");
  });
});
