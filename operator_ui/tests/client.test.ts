import { describe, expect, it, vi } from "vitest";
import { ApiClient, ApiError, buildUrl } from "../src/api/client";

type Call = { url: string; init: RequestInit };

function fakeFetch(...responses: { status: number; body?: unknown }[]) {
  const calls: Call[] = [];
  let i = 0;
  const impl = async (url: string, init: RequestInit = {}) => {
    calls.push({ url, init });
    const next = responses[Math.min(i, responses.length - 1)]!;
    i += 1;
    const text = next.body === undefined ? "" : JSON.stringify(next.body);
    return new Response(text, { status: next.status, headers: { "content-type": "application/json" } });
  };
  return { impl, calls };
}

const headerOf = (call: Call, name: string) => (call.init.headers as Record<string, string>)[name];

describe("ApiClient requests", () => {
  it("sends the CSRF header and same-origin credentials on every request, GET included", async () => {
    const { impl, calls } = fakeFetch({ status: 200, body: { ok: 1 } });
    const client = new ApiClient({}, impl);
    await client.get("/api/projects");
    await client.post("/api/sandboxes/a/start");
    for (const call of calls) {
      expect(headerOf(call, "X-Histarium-CSRF")).toBe("1");
      expect(call.init.credentials).toBe("same-origin");
    }
    expect(calls[1]!.init.method).toBe("POST");
  });

  it("sends JSON bodies as application/json and no content type without a body", async () => {
    const { impl, calls } = fakeFetch({ status: 200, body: {} });
    const client = new ApiClient({}, impl);
    await client.post("/api/x", { detail: "x" });
    await client.post("/api/y");
    expect(headerOf(calls[0]!, "Content-Type")).toBe("application/json");
    expect(calls[0]!.init.body).toBe('{"detail":"x"}');
    expect(headerOf(calls[1]!, "Content-Type")).toBeUndefined();
  });

  it("sends raw bodies with their own content type", async () => {
    const { impl, calls } = fakeFetch({ status: 201, body: {} });
    const client = new ApiClient({}, impl);
    const blob = new Blob(["abc"]);
    await client.request("POST", "/api/up", { body: blob, contentType: "application/octet-stream", query: { filename: "a b.txt" } });
    expect(calls[0]!.url).toBe("/api/up?filename=a+b.txt");
    expect(headerOf(calls[0]!, "Content-Type")).toBe("application/octet-stream");
    expect(headerOf(calls[0]!, "X-Histarium-CSRF")).toBe("1");
  });

  it("turns error answers into ApiError with the server's code and detail", async () => {
    const { impl } = fakeFetch({ status: 409, body: { error: "not_running", detail: "sandbox is stopped" } });
    const client = new ApiClient({}, impl);
    await expect(client.get("/api/x")).rejects.toMatchObject({ status: 409, code: "not_running", detail: "sandbox is stopped" });
  });

  it("tolerates empty and non-JSON error bodies", async () => {
    const empty = new ApiClient({}, async () => new Response("", { status: 502 }));
    await expect(empty.get("/x")).rejects.toMatchObject({ status: 502, code: "http_502" });
    const html = new ApiClient({}, async () => new Response("<html>", { status: 500 }));
    await expect(html.get("/x")).rejects.toBeInstanceOf(ApiError);
  });

  it("reports a 401 through the hook", async () => {
    const onUnauthenticated = vi.fn();
    const client = new ApiClient({ onUnauthenticated }, fakeFetch({ status: 401, body: { error: "unauthenticated" } }).impl);
    await expect(client.get("/api/projects")).rejects.toMatchObject({ status: 401 });
    expect(onUnauthenticated).toHaveBeenCalledOnce();
  });

  it("does not trigger the 401 hook for raw auth calls", async () => {
    const onUnauthenticated = vi.fn();
    const client = new ApiClient({ onUnauthenticated }, fakeFetch({ status: 401, body: { error: "unauthenticated" } }).impl);
    await expect(client.request("GET", "/api/auth/status", { raw: true })).rejects.toBeInstanceOf(ApiError);
    expect(onUnauthenticated).not.toHaveBeenCalled();
  });

  it("builds query strings without undefined values", () => {
    expect(buildUrl("/a", { x: 1, y: undefined, z: "q r" })).toBe("/a?x=1&z=q+r");
    expect(buildUrl("/a", {})).toBe("/a");
    expect(buildUrl("/a", { kind: ["message", "tool_call"], after: 0 })).toBe("/a?kind=message&kind=tool_call&after=0");
  });
});

describe("step-up retry", () => {
  const challenge = { action: "Resume a, frozen at 2026-12-04 10:00:00 UTC: Emergency freeze by the operator", options: { challenge: "abc", userVerification: "required" } };
  const stepUpNeeded = {
    status: 403,
    body: { error: "step_up_required", detail: "confirm this action with your passkey", step_up: challenge },
  };
  const assertion = { id: "cred", response: { clientDataJSON: "e30" } };

  it("asserts for the action the server described, then retries once with the assertion", async () => {
    const { impl, calls } = fakeFetch(stepUpNeeded, { status: 200, body: { done: true } });
    const stepUp = vi.fn(async () => assertion);
    const client = new ApiClient({ stepUp }, impl);
    await expect(client.post("/api/sandboxes/a/resume")).resolves.toEqual({ done: true });
    expect(stepUp).toHaveBeenCalledWith(challenge);
    expect(calls).toHaveLength(2);
    expect(calls[1]!.url).toBe(calls[0]!.url);
    expect(calls[1]!.init.body).toBe(calls[0]!.init.body);
    expect(headerOf(calls[1]!, "X-Histarium-CSRF")).toBe("1");
    expect(headerOf(calls[0]!, "X-Histarium-Step-Up")).toBeUndefined();
    const sent = headerOf(calls[1]!, "X-Histarium-Step-Up")!;
    expect(sent).not.toMatch(/[+/=]/);
    expect(JSON.parse(atob(sent.replace(/-/g, "+").replace(/_/g, "/")))).toEqual(assertion);
  });

  it("does not retry when the step-up is declined or fails", async () => {
    const { impl, calls } = fakeFetch(stepUpNeeded, { status: 200, body: {} });
    const client = new ApiClient({ stepUp: async () => null }, impl);
    await expect(client.post("/api/x", {})).rejects.toMatchObject({ code: "step_up_declined" });
    expect(calls).toHaveLength(1);
    const thrower = new ApiClient({ stepUp: async () => Promise.reject(new Error("no passkey")) }, fakeFetch(stepUpNeeded).impl);
    await expect(thrower.post("/api/x", {})).rejects.toMatchObject({ code: "step_up_declined" });
  });

  it("does not loop if the retry is refused with step_up_required again", async () => {
    const { impl, calls } = fakeFetch(stepUpNeeded, stepUpNeeded, { status: 200, body: {} });
    const stepUp = vi.fn(async () => assertion);
    const client = new ApiClient({ stepUp }, impl);
    await expect(client.post("/api/x", {})).rejects.toMatchObject({ status: 403, code: "step_up_required" });
    expect(calls).toHaveLength(2);
    expect(stepUp).toHaveBeenCalledOnce();
  });

  it("does not run step-up for other 403s, or without server options", async () => {
    const bare = new ApiClient({ stepUp: vi.fn(async () => assertion) }, fakeFetch({ status: 403, body: { error: "step_up_required" } }).impl);
    await expect(bare.post("/api/x", {})).rejects.toMatchObject({ code: "step_up_required" });
    const stepUp = vi.fn(async () => assertion);
    const client = new ApiClient({ stepUp }, fakeFetch({ status: 403, body: { error: "harness_not_allowed" } }).impl);
    await expect(client.post("/api/x", {})).rejects.toMatchObject({ code: "harness_not_allowed" });
    expect(stepUp).not.toHaveBeenCalled();
  });

  it("gives concurrent actions one prompt each, one after the other", async () => {
    const releases: ((credential: unknown) => void)[] = [];
    const stepUp = vi.fn(() => new Promise<unknown>((resolve) => releases.push(resolve)));
    const impl = async (_url: string, init: RequestInit = {}) => {
      const asserted = (init.headers as Record<string, string>)["X-Histarium-Step-Up"];
      if (!asserted) return new Response(JSON.stringify(stepUpNeeded.body), { status: 403 });
      return new Response("{}", { status: 200 });
    };
    const client = new ApiClient({ stepUp }, impl);
    const a = client.post("/api/a", {});
    const b = client.post("/api/b", {});
    await new Promise((r) => setTimeout(r, 0));
    expect(stepUp).toHaveBeenCalledTimes(1); // the second prompt waits for the first
    releases[0]!(assertion);
    await a;
    await new Promise((r) => setTimeout(r, 0));
    expect(stepUp).toHaveBeenCalledTimes(2);
    releases[1]!(assertion);
    await b;
  });

  it("skips step-up for raw requests", async () => {
    const stepUp = vi.fn(async () => assertion);
    const client = new ApiClient({ stepUp }, fakeFetch(stepUpNeeded).impl);
    await expect(client.request("POST", "/api/auth/x", { raw: true })).rejects.toMatchObject({ code: "step_up_required" });
    expect(stepUp).not.toHaveBeenCalled();
  });
});
