// The agent graph (replay step 3): pure helpers, unit-tested in tests/graph.test.ts.
//
// The server answers "the agents at time t" (`RunGraph`): every session and subagent that had started by then, with
// `ended_at` set only for those that had ended by then. The tree shows the agents ALIVE at t: top-level harness
// sessions as roots, their subagents as children. Side requests (utility agents) are never nodes.

import type { AgentView, ConversationPayload, GraphAgent, SessionView, TimelineEntry, ToolCallPayload } from "../api/types";
import { statusDot, type StatusDot } from "../state/sessions";
import { harnessName } from "./format";
import { ms } from "./replay";

export const NODE_W = 236;
export const NODE_H = 78;
const GAP_X = 28;
const GAP_Y = 56;
const ROOT_GAP = 28; // extra room between two roots' trees

export interface TreeNode {
  node: GraphAgent;
  children: TreeNode[];
}

/**
 * The alive agents as a forest, roots and children in start order. A subagent runs inside its session's harness, so
 * it is not alive once that session has ended (a closed session leaves no subagent behind). A subagent whose parent
 * is not alive is a root.
 */
export function aliveTree(agents: readonly GraphAgent[]): TreeNode[] {
  const sessionEnded = new Set(agents.filter((a) => a.agent.role === "session" && a.agent.ended_at !== null).map((a) => a.agent.agent_id));
  return forest(agents.filter((a) => a.agent.ended_at === null && !sessionEnded.has(a.agent.session_id)));
}

/** Every agent started by the graph's time, ended ones included (the Agents list), nested like the tree. */
export const allTree = (agents: readonly GraphAgent[]): TreeNode[] => forest(agents);

/** Agents as a forest in start order, each under its parent when that is in the set; utility agents left out. */
function forest(agents: readonly GraphAgent[]): TreeNode[] {
  const kept = agents.filter((a) => a.agent.role !== "utility");
  kept.sort((a, b) => a.agent.started_at.localeCompare(b.agent.started_at) || a.agent.agent_id.localeCompare(b.agent.agent_id));
  const byId = new Map(kept.map((a) => [a.agent.agent_id, { node: a, children: [] as TreeNode[] }]));
  const roots: TreeNode[] = [];
  for (const entry of byId.values()) {
    const parent = entry.node.agent.parent_agent_id ? byId.get(entry.node.agent.parent_agent_id) : undefined;
    if (parent && parent !== entry) parent.children.push(entry);
    else roots.push(entry);
  }
  return roots;
}

/**
 * When an agent ended by the graph's time: its own end, else its session's (a closed session takes its subagents with
 * it), else null (running at that time).
 */
export function agentEnd(node: GraphAgent, byId: ReadonlyMap<string, GraphAgent>): string | null {
  return node.agent.ended_at ?? (node.agent.role === "session" ? null : (byId.get(node.agent.session_id)?.agent.ended_at ?? null));
}

/** "8 s", "3 min 12 s", "2 h 5 min". */
export function durationText(milliseconds: number): string {
  const s = Math.max(0, Math.round(milliseconds / 1000));
  if (s < 60) return `${s} s`;
  if (s < 3600) return s % 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s / 60} min`;
  const m = Math.floor(s / 60);
  return m % 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m / 60} h`;
}

/** An Agents list row's time: "19:35:15 · 8 s", or "19:35:15 · running" when it had not ended by then. */
export function listTiming(node: GraphAgent, byId: ReadonlyMap<string, GraphAgent>, clock: (ms: number) => string): string {
  const start = ms(node.agent.started_at) ?? 0;
  const end = ms(agentEnd(node, byId));
  return `${clock(start)} · ${end === null ? "running" : durationText(end - start)}`;
}

/**
 * The player's time that shows an agent in the tree: just after its start (the server's times have microseconds, a
 * player time only milliseconds, and an agent is listed once its start is at or before the time).
 */
export const showTime = (node: GraphAgent): number => (ms(node.agent.started_at) ?? 0) + 1;

export interface PlacedNode {
  node: GraphAgent;
  x: number; // top-left corner
  y: number;
}

export interface Edge {
  from: string;
  to: string;
  path: string; // SVG path: parent's bottom centre down, across, down to the child's top centre (square corners)
}

export interface Layout {
  nodes: PlacedNode[];
  edges: Edge[];
  width: number;
  height: number;
}

/** A top-down layout: leaves left to right, each parent centred over its children. */
export function layoutTree(roots: readonly TreeNode[]): Layout {
  const nodes: PlacedNode[] = [];
  const edges: Edge[] = [];
  let nextX = 0;
  let depthMax = 0;
  const place = (tree: TreeNode, depth: number): PlacedNode => {
    depthMax = Math.max(depthMax, depth);
    const y = depth * (NODE_H + GAP_Y);
    let x: number;
    const kids = tree.children.map((child) => place(child, depth + 1));
    if (kids.length === 0) {
      x = nextX;
      nextX += NODE_W + GAP_X;
    } else {
      x = ((kids[0]?.x ?? 0) + (kids[kids.length - 1]?.x ?? 0)) / 2;
    }
    const placed = { node: tree.node, x, y };
    nodes.push(placed);
    for (const kid of kids) {
      const px = x + NODE_W / 2;
      const cx = kid.x + NODE_W / 2;
      const mid = y + NODE_H + GAP_Y / 2;
      edges.push({ from: tree.node.agent.agent_id, to: kid.node.agent.agent_id, path: `M${px} ${y + NODE_H}V${mid}H${cx}V${kid.y}` });
    }
    return placed;
  };
  roots.forEach((root, i) => {
    if (i > 0) nextX += ROOT_GAP;
    place(root, 0);
  });
  const width = nodes.length ? Math.max(...nodes.map((n) => n.x)) + NODE_W : 0;
  const height = nodes.length ? (depthMax + 1) * NODE_H + depthMax * GAP_Y : 0;
  return { nodes, edges, width, height };
}

/** A node's label: the harness name for a session, the subagent's type (e.g. "Explore") for a subagent. */
export function nodeLabel(agent: AgentView): string {
  if (agent.role === "session") return agent.harness ? harnessName(agent.harness) : "Session";
  return agent.reported_type ?? agent.label ?? "Subagent";
}

/** One line, at most `max` characters, with an ellipsis. */
export function oneLine(text: string | null | undefined, max: number): string {
  const line = (text ?? "").replace(/\s+/g, " ").trim();
  return line.length > max ? `${line.slice(0, Math.max(0, max - 1))}…` : line;
}

/** The harness a node's icon shows: its own, else its root session's (hook-reported subagents name none). */
export function nodeHarness(node: GraphAgent, byId: ReadonlyMap<string, GraphAgent>): string {
  return node.agent.harness ?? byId.get(node.agent.session_id)?.agent.harness ?? "";
}

export type NodeStatus = StatusDot | "idle";
/** How recently an agent must have had an entry to count as working (replay, and subagents). */
export const ACTIVE_MS = 30_000;

/**
 * A node's status dot. Following the live run, a session shows its hook status (as in the Terminals list); otherwise
 * (and for subagents, which have no hooks of their own) an agent with an entry in the last 30 s before t is working,
 * else idle.
 */
export function nodeStatus(node: GraphAgent, t: number, following: boolean, session: SessionView | undefined): NodeStatus {
  if (following && node.agent.role === "session" && session) return statusDot(session);
  const last = ms(node.last_active_at);
  return last !== null && t - last < ACTIVE_MS ? "working" : "idle";
}

export const STATUS_TEXT: Record<NodeStatus, string> = {
  working: "working",
  waiting: "waiting for input or permission",
  finished: "turn finished",
  failed: "turn failed",
  unavailable: "status unavailable",
  idle: "idle (nothing in the last 30 s)",
};

/** "3 edits · 1 commit · 2 security events" pieces. */
export const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/** The session whose terminal shows an agent: subagents run inside their top-level session's harness. */
export const terminalSession = (agent: AgentView): string => agent.session_id;

// ---- pan and zoom ------------------------------------------------------------------------------------------

export interface View {
  x: number; // translation, screen pixels
  y: number;
  k: number; // scale
}

export const MIN_ZOOM = 0.2;
export const MAX_ZOOM = 2.5;
const clampZoom = (k: number): number => Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, k));

/** Zoom by `factor` keeping the point (cx, cy) (screen coordinates in the canvas) where it is. */
export function zoomAt(view: View, factor: number, cx: number, cy: number): View {
  const k = clampZoom(view.k * factor);
  const ratio = k / view.k;
  return { k, x: cx - (cx - view.x) * ratio, y: cy - (cy - view.y) * ratio };
}

/** The whole layout centred in a `width` x `height` canvas with a margin; never zoomed in beyond 1. */
export function fitView(layout: Pick<Layout, "width" | "height">, width: number, height: number, margin = 24): View {
  if (layout.width <= 0 || layout.height <= 0 || width <= 0 || height <= 0) return { x: margin, y: margin, k: 1 };
  const k = clampZoom(Math.min(1, (width - 2 * margin) / layout.width, (height - 2 * margin) / layout.height));
  return { k, x: (width - layout.width * k) / 2, y: Math.max(margin, (height - layout.height * k) / 2) };
}

// ---- the detail panel's timeline ---------------------------------------------------------------------------

export const CONVERSATION_KINDS = ["message", "tool_call", "tool_result", "response_held"] as const;
export type ConversationEntry = TimelineEntry<ConversationPayload>;

/** Entries by time (`at`, then `seq`), without duplicates, up to `t` (null: all). */
export function entriesUpTo(entries: readonly ConversationEntry[], t: number | null): ConversationEntry[] {
  const seen = new Set<number>();
  const out = entries.filter((e) => {
    if (seen.has(e.seq)) return false;
    seen.add(e.seq);
    const at = ms(e.at);
    return t === null || (at !== null && at <= t);
  });
  return out.sort((a, b) => a.at.localeCompare(b.at) || a.seq - b.seq);
}

/** A subagent's spawn prompt: its first user message (an opaque item is never one). */
export function spawnPrompt(entries: readonly ConversationEntry[]): string | null {
  const first = entriesUpTo(entries, null).find(
    (e) => e.payload.kind === "message" && e.payload.role === "user" && !e.payload.opaque,
  );
  return first && first.payload.kind === "message" ? first.payload.text : null;
}

/** What a timeline row says before it is expanded. */
export function entryPreview(entry: ConversationEntry): { tag: string; text: string } {
  const p = entry.payload;
  if (p.kind === "message") {
    const who = p.role === "user" ? (p.from_agent_id ? "Report" : "User") : p.role === "system" ? "System" : "Model";
    const tag = p.opaque ? `${who} item` : who;
    return { tag, text: p.text };
  }
  if (p.kind === "tool_call") return { tag: "Call", text: `${p.name} ${toolInputText(p, false)}` };
  if (p.kind === "response_held") return { tag: "Freeze", text: heldText(p.delivered) };
  return { tag: p.is_error ? "Error" : "Result", text: p.preview };
}

/** What a held reply's mark says (visible text, never only a tooltip). */
export function heldText(delivered: boolean): string {
  return delivered
    ? "The reply was held while the sandbox was frozen and delivered whole on Resume."
    : "The reply was held while the sandbox was frozen and discarded at the shut down: the agent never got it.";
}

/** A tool call's input as shown: its JSON text (pretty-printed when *pretty* and whole), marked when truncated. */
export function toolInputText(p: ToolCallPayload, pretty: boolean): string {
  if (p.input_hash) return `${p.input} … (${p.input_size ?? "?"} bytes in all)`;
  try {
    const value: unknown = JSON.parse(p.input);
    return pretty ? prettyJson(value) : compactJson(value);
  } catch {
    return p.input;
  }
}

function prettyJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? "";
  } catch {
    return String(value);
  }
}

function compactJson(value: unknown): string {
  try {
    return JSON.stringify(value) ?? "";
  } catch {
    return String(value);
  }
}

/** Full text of a tool result as shown: JSON pretty-printed, else the text as stored. */
export function resultText(format: "text" | "json", text: string): string {
  if (format !== "json") return text;
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}
