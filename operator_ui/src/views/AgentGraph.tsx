import type { ComponentChildren } from "preact";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import type { GraphAgent, RunGraph, SessionView } from "../api/types";
import { useApp, useController } from "../ui/context";
import {
  aliveTree,
  fitView,
  layoutTree,
  NODE_H,
  NODE_W,
  nodeHarness,
  nodeLabel,
  nodeStatus,
  oneLine,
  plural,
  showTime,
  STATUS_TEXT,
  zoomAt,
  type Layout,
  type NodeStatus,
  type PlacedNode,
  type View,
} from "../ui/graph";
import { HarnessIcon } from "../ui/icons";
import { seek } from "../ui/player";
import { ms } from "../ui/replay";
import { AgentDetail } from "./AgentDetail";
import { AgentList, readAgentsListOpen, saveAgentsListOpen } from "./AgentList";
import { useAtPlayerTime } from "./replayData";
import { usePhone } from "./Workspace";

/** Any new entry can change a node (its prompt, counts or last activity) or the tree. */
const KINDS = [
  "message", "tool_call", "tool_result", "agent_started", "agent_ended", "file_version", "commit", "approval",
  "security_event", "session_opened", "session_closed",
] as const;
const DRAG_THRESHOLD = 4;

function Node({ placed, harness, status, selected, onSelect }: {
  placed: PlacedNode;
  harness: string;
  status: NodeStatus;
  selected: boolean;
  onSelect: () => void;
}) {
  const { node, x, y } = placed;
  const label = nodeLabel(node.agent);
  const flagged = node.security_events > 0;
  const prompt = node.last_prompt ? oneLine(node.last_prompt, 36) : "No prompt yet";
  const name =
    `${label}: ${node.last_prompt ? oneLine(node.last_prompt, 120) : "no prompt yet"}. ${STATUS_TEXT[status]}. ` +
    `${plural(node.file_versions, "file edit", "file edits")}, ${plural(node.commits, "commit", "commits")}, ` +
    `${plural(node.security_events, "security event", "security events")}`;
  return (
    <g
      class={`node${selected ? " selected" : ""}${flagged ? " flagged" : ""}`}
      transform={`translate(${x} ${y})`}
      role="button"
      tabIndex={0}
      aria-label={name}
      aria-pressed={selected}
      data-agent={node.agent.agent_id}
      onClick={onSelect}
      onKeyDown={(event) => {
        if (event.key !== "Enter" && event.key !== " ") return;
        event.preventDefault();
        onSelect();
      }}
    >
      <title>{node.last_prompt ? `${label}: ${node.last_prompt}` : label}</title>
      <rect class="node-box" width={NODE_W} height={NODE_H} />
      {flagged && <rect class="node-flag" width={6} height={NODE_H} />}
      <g transform="translate(14 11)">
        <HarnessIcon harness={harness} />
      </g>
      <text class="node-label" x={38} y={24}>
        {oneLine(label, 22)}
      </text>
      <circle class={`node-dot nd-${status}`} cx={NODE_W - 17} cy={19} r={5} />
      <text class="node-prompt" x={14} y={46}>
        {prompt}
      </text>
      <text class="node-counts" x={14} y={66}>
        <tspan>edits {node.file_versions}</tspan>
        <tspan> · commits {node.commits}</tspan>
        <tspan class={flagged ? "sec" : undefined}> · security {node.security_events}</tspan>
      </text>
    </g>
  );
}

/** The tree on a pannable, zoomable canvas: drag to pan, wheel or trackpad (and pinch on a phone) to zoom, Fit. */
function Canvas({ layout, byId, sessions, selected, onSelect, listToggle }: {
  layout: Layout;
  byId: ReadonlyMap<string, GraphAgent>;
  sessions: readonly SessionView[];
  selected: string | null;
  onSelect: (id: string) => void;
  listToggle: ComponentChildren;
}) {
  const t = useApp((s) => s.player?.t ?? Date.now());
  const following = useApp((s) => Boolean(s.player?.following));
  const svg = useRef<SVGSVGElement>(null);
  const [view, setView] = useState<View>({ x: 24, y: 24, k: 1 });
  const viewRef = useRef(view);
  viewRef.current = view;
  const moved = useRef(false); // the operator panned or zoomed: no more automatic fitting until Fit
  const layoutRef = useRef(layout);
  layoutRef.current = layout;
  const pointers = useRef(new Map<number, { x: number; y: number }>());
  const gesture = useRef<{ x: number; y: number; view: View; dragged: boolean; dist?: number } | null>(null);

  const fit = () => {
    const box = svg.current?.getBoundingClientRect();
    if (box) setView(fitView(layoutRef.current, box.width, box.height));
  };
  useLayoutEffect(() => {
    if (!moved.current) fit();
  }, [layout.width, layout.height]);
  useEffect(() => {
    const el = svg.current;
    if (!el) return;
    const observer = new ResizeObserver(() => {
      if (!moved.current) fit();
    });
    observer.observe(el);
    // Wheel and trackpad zoom (a trackpad pinch arrives as a wheel event with ctrlKey). Not passive: it must not scroll.
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const box = el.getBoundingClientRect();
      const delta = event.deltaY * (event.deltaMode === 1 ? 16 : 1);
      moved.current = true;
      setView(zoomAt(viewRef.current, Math.exp(-delta * (event.ctrlKey ? 0.01 : 0.002)), event.clientX - box.left, event.clientY - box.top));
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => {
      observer.disconnect();
      el.removeEventListener("wheel", onWheel);
    };
  }, []);

  const local = (event: PointerEvent) => {
    const box = svg.current?.getBoundingClientRect();
    return { x: event.clientX - (box?.left ?? 0), y: event.clientY - (box?.top ?? 0) };
  };
  const pair = () => {
    const [a, b] = [...pointers.current.values()];
    return a && b ? { dist: Math.hypot(a.x - b.x, a.y - b.y), x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 } : null;
  };
  const restart = (dragged: boolean) => {
    const two = pair();
    const one = [...pointers.current.values()][0];
    if (two) gesture.current = { x: two.x, y: two.y, view: viewRef.current, dragged: true, dist: two.dist };
    else if (one) gesture.current = { x: one.x, y: one.y, view: viewRef.current, dragged };
  };

  return (
    <div class="graph-canvas">
      <div class="graph-tools graph-tools-left">{listToggle}</div>
      <div class="graph-tools">
        <button
          type="button"
          class="btn small"
          title="Fit the whole tree in view"
          onClick={() => {
            moved.current = false;
            fit();
          }}
        >
          Fit
        </button>
      </div>
      {layout.nodes.length === 0 && <p class="graph-empty muted">No agents running at this time.</p>}
      <svg
        ref={svg}
        class="graph-svg"
        role="group"
        aria-label="Agents alive at the player's time"
        onPointerDown={(event) => {
          if (event.pointerType === "mouse" && event.button !== 0) return;
          pointers.current.set(event.pointerId, local(event));
          restart(false);
        }}
        onPointerMove={(event) => {
          if (!pointers.current.has(event.pointerId)) return;
          pointers.current.set(event.pointerId, local(event));
          const g = gesture.current;
          if (!g) return;
          const two = pair();
          if (two && g.dist) {
            const zoomed = zoomAt(g.view, two.dist / g.dist, g.x, g.y);
            setView({ ...zoomed, x: zoomed.x + two.x - g.x, y: zoomed.y + two.y - g.y });
            moved.current = true;
            return;
          }
          const p = local(event);
          if (!g.dragged && Math.hypot(p.x - g.x, p.y - g.y) < DRAG_THRESHOLD) return;
          if (!g.dragged) {
            g.dragged = true;
            moved.current = true;
            event.currentTarget.setPointerCapture(event.pointerId);
          }
          setView({ ...g.view, x: g.view.x + p.x - g.x, y: g.view.y + p.y - g.y });
        }}
        onPointerUp={(event) => {
          pointers.current.delete(event.pointerId);
          if (pointers.current.size > 0) restart(true);
          else setTimeout(() => (gesture.current = null), 0); // after the click that ends this gesture
        }}
        onPointerCancel={(event) => {
          pointers.current.delete(event.pointerId);
          if (pointers.current.size > 0) restart(true);
        }}
      >
        <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          {layout.edges.map((edge) => (
            <path key={`${edge.from}>${edge.to}`} class="edge" d={edge.path} />
          ))}
          {layout.nodes.map((placed) => {
            const id = placed.node.agent.agent_id;
            const session = sessions.find((s) => s.session_id === id);
            return (
              <Node
                key={id}
                placed={placed}
                harness={nodeHarness(placed.node, byId)}
                status={nodeStatus(placed.node, t, following, session)}
                selected={selected === id}
                onSelect={() => {
                  if (!gesture.current?.dragged) onSelect(id); // the end of a drag is not a click
                }}
              />
            );
          })}
        </g>
      </svg>
    </div>
  );
}

/**
 * The Agent graph tab (replay step 3): the agents alive at the player's time as a top-down tree (sessions as roots,
 * subagents as children), and the detail panel of the selected one. Past runs use the same view, read-only.
 */
export function AgentGraph({ sandbox, runId }: { sandbox: string; runId: string }) {
  const controller = useController();
  const { data, error } = useAtPlayerTime<RunGraph>(
    `${sandbox}/${runId}`,
    (at) => controller.api.runGraph(sandbox, runId, at),
    (d) => ({ last: ms(d.last_change_at), next: ms(d.next_change_at) }),
    KINDS,
  );
  const sessions = useApp((s) => s.sandboxes.find((x) => x.name === sandbox)?.sessions ?? []);
  const phone = usePhone();
  const [selected, setSelected] = useState<string | null>(null);
  const [listOpen, setListOpen] = useState(readAgentsListOpen); // desktop, remembered
  const [drawer, setDrawer] = useState(false); // phone, never remembered
  const showList = phone ? drawer : listOpen;
  const layout = useMemo(() => layoutTree(aliveTree(data?.agents ?? [])), [data]);
  const byId = useMemo(() => new Map((data?.agents ?? []).map((a) => [a.agent.agent_id, a])), [data]);
  const toggle = () => {
    if (phone) return setDrawer(!drawer);
    saveAgentsListOpen(!listOpen);
    setListOpen(!listOpen);
  };
  const pick = (node: GraphAgent) => {
    controller.player((p) => seek(p, showTime(node)));
    setSelected(node.agent.agent_id);
    setDrawer(false);
  };
  const listToggle = (
    <button
      type="button"
      class="btn small"
      aria-expanded={showList}
      title={showList ? "Hide the list of every agent so far" : "List every agent so far, ended ones too"}
      onClick={toggle}
    >
      Agents
    </button>
  );
  return (
    <div class="graph">
      {error && <p class="alert" role="alert">{error}</p>}
      <div class={`graph-body${selected ? " with-detail" : ""}`}>
        {showList && (
          <AgentList
            agents={data?.agents ?? []}
            byId={byId}
            selected={selected}
            onPick={pick}
            drawer={phone}
            onClose={() => setDrawer(false)}
          />
        )}
        {showList && phone && <div class="drawer-scrim" onClick={() => setDrawer(false)} />}
        <Canvas layout={layout} byId={byId} sessions={sessions} selected={selected} onSelect={setSelected} listToggle={listToggle} />
        {selected && (
          <AgentDetail
            key={selected}
            sandbox={sandbox}
            runId={runId}
            agentId={selected}
            node={byId.get(selected) ?? null}
            byId={byId}
            onClose={() => setSelected(null)}
          />
        )}
      </div>
    </div>
  );
}
