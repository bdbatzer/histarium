import { useEffect, useState } from "preact/hooks";
import type { GraphAgent, RunBlob } from "../api/types";
import { describeError } from "../state/controller";
import { listedSessions } from "../state/sessions";
import { useApp, useController } from "../ui/context";
import { formatClock, harnessName } from "../ui/format";
import { entriesUpTo, entryPreview, heldText, nodeHarness, nodeLabel, oneLine, resultText, spawnPrompt, terminalSession, toolInputText, type ConversationEntry } from "../ui/graph";
import { HarnessIcon } from "../ui/icons";
import { queryTime } from "../ui/player";
import { useAgentEntries } from "./replayData";

/** A tool result's full content, fetched when its row is expanded (stored once per content hash). */
function ResultContent({ sandbox, runId, hash, format }: { sandbox: string; runId: string; hash: string; format: "text" | "json" }) {
  const controller = useController();
  const [blob, setBlob] = useState<RunBlob | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    controller.api.blob(sandbox, runId, hash).then(
      (b) => !cancelled && setBlob(b),
      (e) => !cancelled && setError(describeError(e)),
    );
    return () => {
      cancelled = true;
    };
  }, [controller, sandbox, runId, hash]);
  if (error) return <p class="alert" role="alert">{error}</p>;
  if (!blob) return <p class="muted tl-full">Loading…</p>;
  if (blob.binary || blob.text == null) return <p class="muted tl-full">Binary content ({blob.size} bytes), not shown.</p>;
  return <pre class="tl-full">{resultText(format, blob.text)}</pre>;
}

function fullText(entry: ConversationEntry): string {
  const p = entry.payload;
  if (p.kind === "message") return p.text;
  if (p.kind === "tool_call") return `${p.name}\n${toolInputText(p, true)}`;
  if (p.kind === "response_held") return heldText(p.delivered);
  return p.preview;
}

/** One entry: a one-line preview that expands to the full content. */
function Row({ sandbox, runId, entry, toolNames }: { sandbox: string; runId: string; entry: ConversationEntry; toolNames: Map<string, string> }) {
  const [open, setOpen] = useState(false);
  const p = entry.payload;
  const { tag, text } = entryPreview(entry);
  const tool = p.kind === "tool_result" ? toolNames.get(p.tool_use_id) : undefined;
  const line = oneLine(tool ? `${tool}: ${text}` : text, 240);
  return (
    <li class={`tl-row tl-${p.kind}${p.kind === "tool_result" && p.is_error ? " tl-error" : ""}`}>
      <button type="button" class="tl-head" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span class="tl-tag">{tag}</span>
        <time class="tl-time mono" dateTime={entry.at}>
          {formatClock(entry.at)}
        </time>
        <span class="tl-text">{line || "(empty)"}</span>
      </button>
      {open &&
        (p.kind === "tool_result" ? (
          <ResultContent sandbox={sandbox} runId={runId} hash={p.content_hash} format={p.format} />
        ) : (
          <pre class="tl-full">{fullText(entry)}</pre>
        ))}
    </li>
  );
}

function Timeline({ sandbox, runId, entries, label }: { sandbox: string; runId: string; entries: ConversationEntry[]; label: string }) {
  const toolNames = new Map<string, string>();
  for (const e of entries) if (e.payload.kind === "tool_call") toolNames.set(e.payload.tool_use_id, e.payload.name);
  return (
    <ol class="tl-list" aria-label={label}>
      {entries.map((entry) => (
        <Row key={entry.seq} sandbox={sandbox} runId={runId} entry={entry} toolNames={toolNames} />
      ))}
    </ol>
  );
}

/** The session's side requests (titles, recaps): never a node, only this collapsed section. */
function SideRequests({ sandbox, runId, agentId, t }: { sandbox: string; runId: string; agentId: string; t: number | null }) {
  const { entries, error } = useAgentEntries(sandbox, runId, agentId);
  const shown = entriesUpTo(entries, t);
  const n = shown.filter((e) => e.payload.kind === "message" && e.payload.role === "user" && !e.payload.opaque).length;
  return (
    <details class="side-requests">
      <summary>Side requests ({n})</summary>
      <p class="muted small">The harness's own requests beside the conversation (titles, summaries, recaps).</p>
      {error && <p class="alert" role="alert">{error}</p>}
      <Timeline sandbox={sandbox} runId={runId} entries={shown} label="Side requests" />
    </details>
  );
}

/**
 * The selected agent: who it is, its spawn prompt (subagents), its timeline up to the player's time and its side
 * requests. "Open terminal" (live run only, while its top-level session is open) shows the session it runs in.
 */
export function AgentDetail({ sandbox, runId, agentId, node, byId, onClose }: {
  sandbox: string;
  runId: string;
  agentId: string;
  node: GraphAgent | null;
  byId: ReadonlyMap<string, GraphAgent>;
  onClose: () => void;
}) {
  const controller = useController();
  const t = useApp((s) => (s.player ? queryTime(s.player) : null)); // following: everything so far
  const liveRun = useApp((s) => s.selectedRun === null && Boolean(s.player?.live));
  const sessionOpen = useApp((s) => {
    const sb = s.sandboxes.find((x) => x.name === sandbox);
    return Boolean(node && sb && listedSessions(sb, s.endedLocally).some((x) => x.session_id === terminalSession(node.agent)));
  });
  const { entries, loaded, error } = useAgentEntries(sandbox, runId, agentId);
  const shown = entriesUpTo(entries, t);
  const agent = node?.agent;
  const label = agent ? nodeLabel(agent) : "Agent";
  const harness = node ? nodeHarness(node, byId) : "";
  const parent = agent?.parent_agent_id ? byId.get(agent.parent_agent_id) : undefined;
  const spawn = agent?.role === "subagent" ? spawnPrompt(entries) : null;
  return (
    <aside class="graph-detail" aria-label={`Agent: ${label}`}>
      <div class="detail-head">
        {harness && <HarnessIcon harness={harness} />}
        <h2>{label}</h2>
        <button type="button" class="btn small ghost" aria-label="Close the agent detail" title="Close" onClick={onClose}>
          ×
        </button>
      </div>
      <div class="detail-body">
        {!agent ? (
          <p class="muted pad">Not started yet at the player's time.</p>
        ) : (
          <>
            <dl class="detail-facts">
              <dt>Harness</dt>
              <dd>{harness ? harnessName(harness) : "unknown"}</dd>
              <dt>Role</dt>
              <dd>
                {agent.role === "session" ? "top-level session" : "subagent"}
                {agent.role !== "session" && ` (${agent.link === "reported" ? "reported by a hook" : "inferred from the traffic"})`}
              </dd>
              {agent.role !== "session" && (
                <>
                  <dt>Parent</dt>
                  <dd>{parent ? nodeLabel(parent.agent) : "unknown"}</dd>
                </>
              )}
              <dt>Started</dt>
              <dd class="mono">{formatClock(agent.started_at)}</dd>
              <dt>Ended</dt>
              <dd class="mono">{agent.ended_at ? formatClock(agent.ended_at) : "running at this time"}</dd>
            </dl>
            {liveRun && sessionOpen && (
              <div class="detail-actions">
                <button
                  type="button"
                  class="btn small primary"
                  title={agent.role === "session" ? "Show this session's terminal" : "Subagents run inside their session's terminal: show that one"}
                  onClick={(event) => {
                    // Not the second click of a double-click on a node whose panel just opened under the pointer:
                    // there is no double-click shortcut to the terminal.
                    if (event.detail > 1) return;
                    controller.openTerminal(sandbox, terminalSession(agent));
                  }}
                >
                  Open terminal
                </button>
              </div>
            )}
            {spawn !== null && (
              <section class="detail-section" aria-label="Spawn prompt">
                <h3>Spawn prompt</h3>
                <p class="prompt-text">{spawn}</p>
              </section>
            )}
            <section class="detail-section" aria-label="Timeline">
              <h3>Timeline{loaded ? ` (${shown.length})` : ""}</h3>
              {error && <p class="alert" role="alert">{error}</p>}
              {!loaded && <p class="muted small">Loading…</p>}
              {loaded && shown.length === 0 && <p class="muted small">Nothing recorded yet at this time.</p>}
              <Timeline sandbox={sandbox} runId={runId} entries={shown} label={`Timeline of ${label}`} />
            </section>
            {node?.side_agent_id && <SideRequests sandbox={sandbox} runId={runId} agentId={node.side_agent_id} t={t} />}
          </>
        )}
      </div>
    </aside>
  );
}
