import { useEffect, useState } from "preact/hooks";
import type { AgentView, FileVersionPayload, RunFile, RunFileHistory, RunFileList, TimelineEntry, VersionDiff } from "../api/types";
import { describeError } from "../state/controller";
import { useApp, useController } from "../ui/context";
import { formatClock } from "../ui/format";
import { clockText } from "../ui/player";
import { agentLabel, changeMark, changeWord, countsText, ms } from "../ui/replay";
import { DiffView } from "./DiffView";
import { useAgents, useAtPlayerTime } from "./replayData";

const KINDS = ["file_version"] as const;

function Counts({ file }: { file: RunFile }) {
  const c = countsText(file);
  if (typeof c === "string") return <span class="counts mono">{c}</span>;
  return (
    <span class="counts mono" aria-label={`${c.added} lines added, ${c.removed} removed`}>
      <span class="plus">+{c.added}</span> <span class="minus">−{c.removed}</span>
    </span>
  );
}

/** What a diff compares: two stored versions; `present` false is an absent file (its hash is null). */
interface Sides {
  oldHash: string | null;
  oldPresent: boolean;
  newHash: string | null;
  newPresent: boolean;
  label: string;
}

function Diff({ sandbox, runId, sides }: { sandbox: string; runId: string; sides: Sides }) {
  const controller = useController();
  const [diff, setDiff] = useState<VersionDiff | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setDiff(null);
    setError(null);
    let cancelled = false;
    controller.api.versionDiff(sandbox, runId, sides.oldHash, sides.newHash).then(
      (d) => !cancelled && setDiff(d),
      (e) => !cancelled && setError(describeError(e)),
    );
    return () => {
      cancelled = true;
    };
  }, [controller, sandbox, runId, sides.oldHash, sides.newHash]);
  if (error) return <p class="alert" role="alert">{error}</p>;
  if (!diff) return <p class="muted pad">Loading…</p>;
  return <DiffView diff={diff} label={sides.label} />;
}

function versionSides(entry: TimelineEntry<FileVersionPayload>, path: string): Sides {
  const v = entry.payload;
  return {
    oldHash: v.previous_hash,
    oldPresent: v.change !== "added",
    newHash: v.content_hash,
    newPresent: v.change !== "deleted",
    label: `Diff of ${path}: the edit at ${formatClock(entry.at)}`,
  };
}

/** One file at the player's time: the change since the run started, and its versions (each one's own edit). */
function FileDetail({ sandbox, runId, file, agents }: { sandbox: string; runId: string; file: RunFile; agents: Map<string, AgentView> }) {
  const controller = useController();
  const at = useApp((s) => s.player?.t ?? null);
  const following = useApp((s) => Boolean(s.player?.following));
  const [history, setHistory] = useState<RunFileHistory | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<number | null>(null); // a version's seq, or null: since the run started
  // The history up to t only changes when this file gets a version: refetch on its count and last time.
  useEffect(() => {
    let cancelled = false;
    const query = following || at === null ? null : new Date(at).toISOString();
    controller.api.fileHistory(sandbox, runId, file.path, query).then(
      (h) => !cancelled && (setHistory(h), setError(null)),
      (e) => !cancelled && setError(describeError(e)),
    );
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [controller, sandbox, runId, file.path, file.versions, file.last_at]);
  useEffect(() => setSelected(null), [file.path]);
  const versions = history?.path === file.path ? history.versions : [];
  const chosen = versions.find((v) => v.seq === selected) ?? null;
  const sides: Sides = chosen
    ? versionSides(chosen, file.path)
    : {
        oldHash: file.start_hash, oldPresent: file.start_present, newHash: file.content_hash, newPresent: file.present,
        label: `Diff of ${file.path}: all changes since the run started`,
      };
  return (
    <>
      <div class="section-head">
        <h2>{file.path}</h2>
        <span class="muted small">{changeWord(file)}</span>
      </div>
      <ul class="version-list" aria-label={`Versions of ${file.path}`}>
        <li>
          <button type="button" class={`version-row${chosen ? "" : " active"}`} aria-current={chosen ? undefined : "true"} onClick={() => setSelected(null)}>
            <span class="v-time">All changes</span>
            <span class="v-who">since the run started{at !== null ? `, up to ${clockText(at)}` : ""}</span>
          </button>
        </li>
        {[...versions].reverse().map((entry) => (
          <li key={entry.seq}>
            <button
              type="button"
              class={`version-row${entry.seq === selected ? " active" : ""}`}
              aria-current={entry.seq === selected ? "true" : undefined}
              onClick={() => setSelected(entry.seq)}
            >
              <span class="v-time mono">
                <time dateTime={entry.at}>{formatClock(entry.at)}</time>
              </span>
              <span class="v-who">
                {entry.payload.change}
                {" · "}
                {entry.agent_id ? `${agentLabel(agents.get(entry.agent_id))} (inferred)` : "unattributed"}
              </span>
            </button>
          </li>
        ))}
      </ul>
      {error && <p class="alert" role="alert">{error}</p>}
      {history && <Diff sandbox={sandbox} runId={runId} sides={sides} />}
    </>
  );
}

/**
 * Every file changed in the run up to the player's time, against the run's start, with +/− counts. Clicking a file
 * shows the change since the run started and its versions; clicking a version shows that one edit.
 */
export function FileChanges({ sandbox, runId }: { sandbox: string; runId: string }) {
  const controller = useController();
  const { data, error } = useAtPlayerTime<RunFileList>(
    `${sandbox}/${runId}`,
    (at) => controller.api.runFiles(sandbox, runId, at),
    (d) => ({ last: ms(d.last_change_at), next: ms(d.next_change_at) }),
    KINDS,
  );
  const agents = useAgents(sandbox, runId);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  useEffect(() => setSelectedPath(null), [sandbox, runId]);
  const file = data?.files.find((f) => f.path === selectedPath) ?? null;
  const n = data?.files.length ?? 0;
  return (
    <div class="changes">
      {error && <p class="alert" role="alert">{error}</p>}
      <div class="changes-grid">
        <section aria-label="Changed files">
          <div class="section-head">
            <h2>{data ? `${n} file${n === 1 ? "" : "s"} changed` : "File changes"}</h2>
          </div>
          {data && n === 0 && <p class="empty-note">No files changed yet</p>}
          <ul class="file-list">
            {data?.files.map((f) => (
              <li key={f.path}>
                <button
                  type="button"
                  class={`file-row${f.path === selectedPath ? " active" : ""}`}
                  aria-current={f.path === selectedPath ? "true" : undefined}
                  title={`${changeWord(f)} · ${f.versions} version${f.versions === 1 ? "" : "s"} · last ${formatClock(f.last_at)}${f.last_agent_id ? ` by ${agentLabel(agents.get(f.last_agent_id))}` : ""}`}
                  onClick={() => setSelectedPath(f.path)}
                >
                  <span class={`chg chg-${f.change}`} aria-label={changeWord(f)}>
                    {changeMark(f)}
                  </span>
                  <span class="path mono">{f.path}</span>
                  <Counts file={f} />
                </button>
              </li>
            ))}
          </ul>
        </section>
        <section aria-label="File detail">
          {file ? (
            <FileDetail sandbox={sandbox} runId={runId} file={file} agents={agents} />
          ) : (
            <>
              <div class="section-head">
                <h2>{selectedPath ?? "Diff"}</h2>
              </div>
              <p class="muted pad">{selectedPath ? "Not changed yet at this time." : n > 0 ? "Select a file to see its changes." : ""}</p>
            </>
          )}
        </section>
      </div>
    </div>
  );
}
