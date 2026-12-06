import { useMemo } from "preact/hooks";
import type { GraphAgent } from "../api/types";
import { allTree, listTiming, nodeHarness, nodeLabel, oneLine, type TreeNode } from "../ui/graph";
import { HarnessIcon } from "../ui/icons";
import { clockText } from "../ui/player";

const STORAGE_KEY = "histarium.agentsList";

/** Whether the Agents list is open (desktop), remembered per browser; closed by default. */
export function readAgentsListOpen(): boolean {
  try {
    return localStorage.getItem(STORAGE_KEY) === "open";
  } catch {
    return false;
  }
}

export function saveAgentsListOpen(open: boolean): void {
  try {
    if (open) localStorage.setItem(STORAGE_KEY, "open");
    else localStorage.removeItem(STORAGE_KEY);
  } catch {
    // storage unavailable: the choice lasts until reload
  }
}

function Item({ tree, byId, selected, onPick }: {
  tree: TreeNode;
  byId: ReadonlyMap<string, GraphAgent>;
  selected: string | null;
  onPick: (node: GraphAgent) => void;
}) {
  const node = tree.node;
  const id = node.agent.agent_id;
  const label = nodeLabel(node.agent);
  const timing = listTiming(node, byId, clockText);
  const flagged = node.security_events > 0;
  const prompt = node.last_prompt ? oneLine(node.last_prompt, 160) : "";
  const name = `${label}${prompt ? `: ${oneLine(prompt, 120)}` : ""}. ${timing}${flagged ? ". Security event" : ""}`;
  return (
    <li>
      <button
        type="button"
        class={`agent-row${selected === id ? " selected" : ""}`}
        aria-current={selected === id ? "true" : undefined}
        aria-label={name}
        title={node.last_prompt ? `${label}: ${node.last_prompt}` : label}
        data-agent={id}
        onClick={() => onPick(node)}
      >
        <HarnessIcon harness={nodeHarness(node, byId)} />
        <span class="agent-row-main">
          <span class="agent-row-top">
            <strong class="ellipsis">{label}</strong>
            {flagged && <span class="sec-mark" aria-hidden="true" />}
            <span class="agent-row-time mono">{timing}</span>
          </span>
          {prompt && <span class="agent-row-prompt ellipsis">{prompt}</span>}
        </span>
      </button>
      {tree.children.length > 0 && (
        <ul>
          {tree.children.map((child) => (
            <Item key={child.node.agent.agent_id} tree={child} byId={byId} selected={selected} onPick={onPick} />
          ))}
        </ul>
      )}
    </li>
  );
}

/**
 * The Agents list beside the tree (the Agent graph tab): every agent of the run up to the player's time, ended ones
 * included, in start order and nested under its parent (side requests are never listed), so a short-lived agent in a
 * long run can be found. Picking one pauses the player at its start and selects it. On a phone it is a drawer.
 */
export function AgentList({ agents, byId, selected, onPick, drawer, onClose }: {
  agents: readonly GraphAgent[];
  byId: ReadonlyMap<string, GraphAgent>;
  selected: string | null;
  onPick: (node: GraphAgent) => void;
  drawer: boolean;
  onClose: () => void;
}) {
  const roots = useMemo(() => allTree(agents), [agents]);
  const count = agents.filter((a) => a.agent.role !== "utility").length;
  return (
    <section
      class={`agent-list${drawer ? " drawer" : ""}`}
      aria-label="Agents"
      onKeyDown={(event) => {
        if (drawer && event.key === "Escape") onClose();
      }}
    >
      <div class="agent-list-head">
        <h2>Agents</h2>
        <span class="muted">{count}</span>
        {drawer && (
          <button type="button" class="btn small ghost" aria-label="Close the agents list" title="Close" onClick={onClose}>
            ×
          </button>
        )}
      </div>
      {roots.length === 0 ? (
        <p class="list-empty muted">No agents had started by this time.</p>
      ) : (
        <ul class="agent-tree">
          {roots.map((tree) => (
            <Item key={tree.node.agent.agent_id} tree={tree} byId={byId} selected={selected} onPick={onPick} />
          ))}
        </ul>
      )}
    </section>
  );
}
