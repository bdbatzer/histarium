import { describe, expect, it } from "vitest";
import { ApiClient, ApiError } from "../src/api/client";
import { Controller, describeError, LAUNCHER_JOURNAL } from "../src/state/controller";

// What the control plane answers when the host launcher refuses a start (control_plane/src/operator_app/api_support.py).
const REFUSED = {
  error: "launcher_refused",
  detail: "launcher could not start alpha: the operator container is attached to a sandbox network",
  launcher: { reason: "operator_on_sandbox_network", message: "the operator container is attached to a sandbox network" },
};

function answering(status: number, body: unknown) {
  return async () => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

describe("a launcher refusal", () => {
  it("is read into the error with its reason code and message", async () => {
    const client = new ApiClient({}, answering(502, REFUSED));
    const error = await client.post("/api/sandboxes/alpha/start").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).launcher).toEqual(REFUSED.launcher);
    expect(describeError(error)).toBe("the operator container is attached to a sandbox network (operator_on_sandbox_network)");
  });

  it("ignores a malformed launcher field", async () => {
    const client = new ApiClient({}, answering(502, { ...REFUSED, launcher: { reason: 5 } }));
    const error = (await client.post("/api/sandboxes/alpha/start").catch((e: unknown) => e)) as ApiError;
    expect(error.launcher).toBeNull();
    expect(describeError(error)).toBe(`launcher_refused: ${REFUSED.detail}`);
  });

  it("shows the reason, the message and where the details are", async () => {
    const controller = new Controller(new ApiClient({}, answering(502, REFUSED)));
    await controller.startSandbox("alpha");
    const notice = controller.store.get().notice;
    expect(notice?.kind).toBe("error");
    expect(notice?.text).toBe("Start failed: the operator container is attached to a sandbox network (operator_on_sandbox_network)");
    expect(notice?.command).toBe(LAUNCHER_JOURNAL);
    expect(LAUNCHER_JOURNAL).toBe("sudo journalctl -u histarium-launcher");
  });

  it("other failures point nowhere else", async () => {
    const controller = new Controller(new ApiClient({}, answering(503, { error: "launcher_unavailable", detail: "no socket" })));
    await controller.startSandbox("alpha");
    expect(controller.store.get().notice).toEqual({ kind: "error", text: "Start failed: launcher_unavailable: no socket" });
  });
});
