import { describe, expect, it } from "vitest";
import type { AgentView, GraphAgent, SessionView } from "../src/api/types";
import {
  agentEnd,
  aliveTree,
  allTree,
  durationText,
  listTiming,
  showTime,
  entriesUpTo,
  entryPreview,
  fitView,
  layoutTree,
  NODE_H,
  NODE_W,
  nodeHarness,
  nodeLabel,
  nodeStatus,
  oneLine,
  resultText,
  spawnPrompt,
  terminalSession,
  zoomAt,
  type ConversationEntry,
} from "../src/ui/graph";

const T0 = Date.parse("2026-12-01T10:00:00Z");
const iso = (s: number) => new Date(T0 + s * 1000).toISOString();

function agent(id: string, over: Partial<AgentView> = {}, extra: Partial<GraphAgent> = {}): GraphAgent {
  return {
    agent: {
      agent_id: id, session_id: "s1", role: "subagent", parent_agent_id: "s1", parent_tool_use_id: null, link: "inferred",
      label: null, harness: "claude-code", started_at: iso(1), ended_at: null, result_tool_use_id: null, ...over,
    },
    last_prompt: null, last_active_at: null, file_versions: 0, commits: 0, security_events: 0, ...extra,
  };
}
const session = (id: string, over: Partial<AgentView> = {}, extra: Partial<GraphAgent> = {}) =>
  agent(id, { session_id: id, role: "session", parent_agent_id: null, link: "observed", label: "claude-code", started_at: iso(0), ...over }, extra);

describe("the Agents list: every agent so far", () => {
  it("lists ended agents too, nested in start order, without side requests", () => {
    const agents = [
      session("s2", { harness: "codex", session_id: "s2", started_at: iso(5) }),
      session("s1", { ended_at: iso(50) }),
      agent("a", { started_at: iso(3), ended_at: iso(4) }),
      agent("u", { role: "utility" }),
      agent("c", { parent_agent_id: "a", started_at: iso(3.5) }),
      agent("p", { session_id: "s2", parent_agent_id: "s2", started_at: iso(7), ended_at: iso(15) }),
    ];
    const tree = allTree(agents);
    expect(tree.map((r) => r.node.agent.agent_id)).toEqual(["s1", "s2"]);
    expect(tree[0]?.children.map((c) => c.node.agent.agent_id)).toEqual(["a"]);
    expect(tree[0]?.children[0]?.children.map((c) => c.node.agent.agent_id)).toEqual(["c"]);
    expect(tree[1]?.children.map((c) => c.node.agent.agent_id)).toEqual(["p"]);
    const byId = new Map(agents.map((a) => [a.agent.agent_id, a]));
    const clock = (t: number) => new Date(t).toISOString().slice(11, 19);
    expect(listTiming(byId.get("p")!, byId, clock)).toBe("10:00:07 · 8 s");
    expect(listTiming(byId.get("s2")!, byId, clock)).toBe("10:00:05 · running");
    // A subagent still running when its session closed ended with it.
    expect(agentEnd(byId.get("c")!, byId)).toBe(iso(50));
    expect(listTiming(byId.get("c")!, byId, clock)).toBe("10:00:03 · 47 s");
  });

  it("formats durations, and picks a time just after the agent's start (microseconds on the server)", () => {
    expect(durationText(0)).toBe("0 s");
    expect(durationText(8400)).toBe("8 s");
    expect(durationText(60_000)).toBe("1 min");
    expect(durationText(192_000)).toBe("3 min 12 s");
    expect(durationText(3_600_000)).toBe("1 h");
    expect(durationText(7_500_000)).toBe("2 h 5 min");
    const a = agent("a", { started_at: "2026-12-01T10:00:01.123456+00:00" });
    expect(showTime(a)).toBe(Date.parse("2026-12-01T10:00:01.124Z"));
  });
});

describe("the tree of agents alive at t", () => {
  it("roots are sessions in start order; subagents are children; ended agents and side requests are not shown", () => {
    const tree = aliveTree([
      session("s2", { harness: "codex", session_id: "s2", started_at: iso(5) }),
      session("s1"),
      agent("a", { started_at: iso(3) }),
      agent("b", { started_at: iso(2), ended_at: iso(4) }), // ended by t
      agent("u", { role: "utility" }), // side requests are never nodes
      agent("c", { parent_agent_id: "a", started_at: iso(6) }), // a subagent's subagent
      agent("orphan", { parent_agent_id: "gone", session_id: "s2" }),
    ]);
    expect(tree.map((r) => r.node.agent.agent_id)).toEqual(["s1", "orphan", "s2"]);
    expect(tree[0]?.children.map((c) => c.node.agent.agent_id)).toEqual(["a"]);
    expect(tree[0]?.children[0]?.children.map((c) => c.node.agent.agent_id)).toEqual(["c"]);
  });

  it("a closed session takes its unfinished subagents with it", () => {
    const tree = aliveTree([session("s1", { ended_at: iso(9) }), agent("a"), session("s2", { session_id: "s2" }), agent("b", { session_id: "s2", parent_agent_id: "s2" })]);
    expect(tree.map((r) => r.node.agent.agent_id)).toEqual(["s2"]);
    expect(tree[0]?.children.map((c) => c.node.agent.agent_id)).toEqual(["b"]);
  });

  it("lays out top-down: parents centred over their children, edges from parent to child", () => {
    const layout = layoutTree(aliveTree([session("s1"), agent("a"), agent("b", { started_at: iso(2) }), session("s2", { session_id: "s2", started_at: iso(9) })]));
    const at = new Map(layout.nodes.map((n) => [n.node.agent.agent_id, n]));
    const [s1, a, b, s2] = ["s1", "a", "b", "s2"].map((id) => at.get(id)!);
    expect(a!.y).toBe(b!.y);
    expect(a!.y).toBeGreaterThan(s1!.y + NODE_H);
    expect(s1!.x).toBe((a!.x + b!.x) / 2);
    expect(b!.x).toBeGreaterThanOrEqual(a!.x + NODE_W);
    expect(s2!.x).toBeGreaterThanOrEqual(b!.x + NODE_W); // the second root's tree is beside the first's
    expect(layout.edges.map((e) => `${e.from}>${e.to}`).sort()).toEqual(["s1>a", "s1>b"]);
    expect(layout.edges[0]?.path).toMatch(/^M[\d.]+ [\d.]+V[\d.]+H[\d.]+V[\d.]+$/);
    expect(layout.width).toBe(s2!.x + NODE_W);
    expect(layoutTree([])).toEqual({ nodes: [], edges: [], width: 0, height: 0 });
  });
});

describe("nodes", () => {
  it("labels, one-line prompts, icons and the terminal a subagent routes to", () => {
    expect(nodeLabel(session("s1").agent)).toBe("Claude Code");
    expect(nodeLabel(agent("a", { label: "Explore" }).agent)).toBe("Explore");
    expect(nodeLabel(agent("a", { label: "general-purpose", reported_type: "Plan" }).agent)).toBe("Plan");
    expect(nodeLabel(agent("a").agent)).toBe("Subagent");
    expect(oneLine("fix\n  the   bug", 40)).toBe("fix the bug");
    expect(oneLine("abcdefghij", 5)).toBe("abcd…");
    const s1 = session("s1", { harness: "codex" });
    const hooked = agent("h", { harness: null });
    expect(nodeHarness(hooked, new Map([["s1", s1]]))).toBe("codex");
    expect(terminalSession(agent("a", { session_id: "s1" }).agent)).toBe("s1");
  });

  it("status: hooks for a followed session, else recent activity", () => {
    const view = { process_state: "running", harness_status: "waiting_for_permission" } as SessionView;
    const s1 = session("s1", {}, { last_active_at: iso(100) });
    expect(nodeStatus(s1, T0 + 200_000, true, view)).toBe("waiting");
    expect(nodeStatus(s1, T0 + 110_000, false, view)).toBe("working"); // replay: active 10 s before t
    expect(nodeStatus(s1, T0 + 200_000, false, view)).toBe("idle");
    expect(nodeStatus(agent("a", {}, { last_active_at: iso(100) }), T0 + 105_000, true, undefined)).toBe("working");
    expect(nodeStatus(agent("a"), T0, true, undefined)).toBe("idle");
  });
});

describe("pan and zoom", () => {
  it("zooms around a point and clamps the scale", () => {
    const v = zoomAt({ x: 0, y: 0, k: 1 }, 2, 100, 50);
    expect(v).toEqual({ k: 2, x: -100, y: -50 }); // the point under the cursor stays put
    expect(zoomAt({ x: 0, y: 0, k: 1 }, 100, 0, 0).k).toBe(2.5);
    expect(zoomAt({ x: 0, y: 0, k: 1 }, 0.001, 0, 0).k).toBe(0.2);
  });

  it("fits the layout in the canvas, never zooming in past 1", () => {
    expect(fitView({ width: 200, height: 100 }, 1000, 600)).toEqual({ k: 1, x: 400, y: 250 });
    const small = fitView({ width: 2000, height: 100 }, 1048, 600);
    expect(small.k).toBeCloseTo(0.5);
    expect(small.x).toBeCloseTo(24);
  });
});

describe("the detail panel's timeline", () => {
  const entry = (seq: number, s: number, payload: ConversationEntry["payload"]): ConversationEntry => ({
    seq, at: iso(s), run_id: "r", agent_id: "a", kind: payload.kind, provenance: "observed", payload,
  });
  const user = entry(2, 1, { kind: "message", role: "user", text: "Find the login route" });
  const call = entry(1, 2, { kind: "tool_call", tool_use_id: "t1", name: "Grep", input: '{"pattern": "login"}' });
  const result = entry(3, 3, { kind: "tool_result", tool_use_id: "t1", is_error: false, content_hash: "0".repeat(64), size: 9, format: "json", preview: "[1, 2]" });
  const reply = entry(4, 9, { kind: "message", role: "assistant", text: "Found it" });

  it("orders by time, drops duplicates and cuts at t", () => {
    expect(entriesUpTo([reply, result, call, user, call], T0 + 5000).map((e) => e.seq)).toEqual([2, 1, 3]);
    expect(entriesUpTo([reply, user], null).map((e) => e.seq)).toEqual([2, 4]);
  });

  it("previews each kind on one line; the spawn prompt is the first user message", () => {
    expect(entryPreview(user)).toEqual({ tag: "User", text: "Find the login route" });
    expect(entryPreview(call)).toEqual({ tag: "Call", text: 'Grep {"pattern":"login"}' });
    const held = { ...call, kind: "response_held", payload: { kind: "response_held" as const, delivered: false } };
    expect(entryPreview(held)).toEqual({ tag: "Freeze", text: expect.stringMatching(/discarded at the shut down/) });
    expect(entryPreview(result)).toEqual({ tag: "Result", text: "[1, 2]" });
    expect(entryPreview(reply).tag).toBe("Model");
    expect(spawnPrompt([reply, call, user])).toBe("Find the login route");
    expect(spawnPrompt([reply])).toBeNull();
    const image = entry(0, 0, { kind: "message", role: "user", text: '[input_image] {"image_url": "data:"}', opaque: true });
    expect(spawnPrompt([image, user])).toBe("Find the login route"); // an opaque item is never the prompt
    expect(entryPreview(image).tag).toBe("User item");
    expect(resultText("json", '{"a":1}')).toBe('{\n  "a": 1\n}');
    expect(resultText("json", "not json")).toBe("not json");
    expect(resultText("text", '{"a":1}')).toBe('{"a":1}');
  });
});
