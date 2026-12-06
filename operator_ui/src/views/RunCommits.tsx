import type { RunCommitList } from "../api/types";
import { useController } from "../ui/context";
import { formatClock, formatTime } from "../ui/format";
import { agentLabel, commitSummary, ms } from "../ui/replay";
import { useAgents, useAtPlayerTime } from "./replayData";

const KINDS = ["commit"] as const;

/** The commits Histarium saw appear in the run up to the player's time, newest first. */
export function RunCommits({ sandbox, runId }: { sandbox: string; runId: string }) {
  const controller = useController();
  const { data, error } = useAtPlayerTime<RunCommitList>(
    `${sandbox}/${runId}`,
    (at) => controller.api.runCommits(sandbox, runId, at),
    (d) => ({ last: ms(d.commits[d.commits.length - 1]?.at), next: ms(d.next_at) }),
    KINDS,
  );
  const agents = useAgents(sandbox, runId);
  const commits = data ? [...data.commits].reverse() : [];
  return (
    <div class="commits">
      {error && <p class="alert" role="alert">{error}</p>}
      {data && commits.length === 0 && <p class="muted pad">No commits yet</p>}
      <ul class="commit-list">
        {commits.map((entry) => (
          <li key={entry.seq}>
            <code class="mono hash">{entry.payload.commit_id.slice(0, 8)}</code>
            <span class="summary">{commitSummary(entry.payload.message)}</span>
            <span class="muted">
              seen <time dateTime={entry.at}>{formatClock(entry.at)}</time> · claimed{" "}
              <time dateTime={entry.payload.claimed_at}>{formatTime(entry.payload.claimed_at)}</time> · {entry.payload.author}
              {entry.payload.author_hash && ` … (${entry.payload.author_size ?? "?"} bytes in all)`}
              {entry.payload.message_hash && ` · message ${entry.payload.message_size ?? "?"} bytes in all`}
            </span>
            <span class="muted">
              {entry.agent_id ? `${agentLabel(agents.get(entry.agent_id))} (inferred from its git commit call)` : "agent unknown"}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
