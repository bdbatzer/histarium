import type { DiffHunk } from "../api/types";

const MARK = { add: "+", remove: "−", context: " " } as const;

export interface DiffLike {
  binary: boolean;
  hunks: DiffHunk[];
  truncated: boolean;
}

/** A unified diff from the server's bounded diff code. Every line is a text node (the content is untrusted). */
export function DiffView({ diff, label }: { diff: DiffLike; label: string }) {
  if (diff.binary) return <p class="muted pad">Binary file: no text diff.</p>;
  if (diff.hunks.length === 0) {
    return <p class="muted pad">{diff.truncated ? "Too large to diff." : "No textual difference."}</p>;
  }
  return (
    <div class="diff" role="region" aria-label={label} tabIndex={0}>
      {diff.hunks.map((hunk, i) => (
        <div class="hunk" key={i}>
          <div class="hunk-head">{`@@ -${hunk.old_start},${hunk.old_lines} +${hunk.new_start},${hunk.new_lines} @@`}</div>
          {hunk.lines.map((line, j) => (
            <div class={`dl ${line.op}`} key={j}>
              <span class="mark" aria-label={line.op === "add" ? "added" : line.op === "remove" ? "removed" : "unchanged"}>
                {MARK[line.op]}
              </span>
              <span class="text">{line.text}</span>
            </div>
          ))}
        </div>
      ))}
      {diff.truncated && <p class="muted pad">The diff was truncated for size.</p>}
    </div>
  );
}
