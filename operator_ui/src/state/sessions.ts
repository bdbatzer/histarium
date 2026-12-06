// The single-session view's pure rules: which sessions the list shows and in what order, which one is selected
// when the current one goes away, which terminals stay mounted, and how a row is labelled. Unit-tested.

import type { SandboxSummary, SessionView } from "../api/types";
import { formatShortTime } from "../ui/format";

/** shared_data OPAQUE_ID_PATTERN: a stored selection is checked against it, as it comes back from the browser. */
export const SESSION_ID = /^[a-z0-9][a-z0-9-]{6,62}[a-z0-9]$/;

/**
 * How many terminals stay mounted (xterm plus its WebSocket), across sandboxes: the selected one and the most
 * recently selected others. Switching between them is instant (live socket, no replay); any other session attaches
 * when selected and the runner replays its 256 KiB scrollback. Bounded because each mounted terminal holds a
 * 5000-line buffer in the browser and one relayed connection through the control plane to the runner.
 */
export const MOUNTED_TERMINALS = 3;

/** The list: live sessions only (ended or closed ones are not listed), newest first. */
export function listedSessions(sandbox: SandboxSummary, endedLocally: Readonly<Record<string, true>> = {}): SessionView[] {
  return sandbox.sessions
    .filter((s) => s.process_state !== "exited" && s.ended_at === null && !endedLocally[s.session_id])
    .sort((a, b) => b.started_at.localeCompare(a.started_at) || a.session_id.localeCompare(b.session_id));
}

/**
 * The selection after the list changed. A current session that is still listed stays selected; one that went away
 * is replaced by its neighbour in the previous order (the one below it, else the one above); with nothing selected
 * the newest listed session is chosen.
 */
export function nextSelection(listed: readonly string[], current: string | null, previous: readonly string[]): string | null {
  if (current !== null && listed.includes(current)) return current;
  if (current !== null) {
    const at = previous.indexOf(current);
    if (at >= 0) {
      const below = previous.slice(at + 1).find((id) => listed.includes(id));
      if (below) return below;
      const above = previous.slice(0, at).reverse().find((id) => listed.includes(id));
      if (above) return above;
    }
  }
  return listed[0] ?? null;
}

/** The session `step` rows away from `current` in the list (wrapping), for Ctrl-Space then ↑ / ↓. */
export function stepSelection(listed: readonly string[], current: string | null, step: 1 | -1): string | null {
  if (listed.length === 0) return null;
  const at = current === null ? -1 : listed.indexOf(current);
  if (at < 0) return listed[step === 1 ? 0 : listed.length - 1] ?? null;
  return listed[(at + step + listed.length) % listed.length] ?? null;
}

export const terminalKey = (sandbox: string, session: string): string => `${sandbox}/${session}`;

/** Move `key` to the front of the most-recently-selected list, keeping at most `max` entries. */
export function touchRecent(recent: readonly string[], key: string, max = MOUNTED_TERMINALS): string[] {
  return [key, ...recent.filter((k) => k !== key)].slice(0, max);
}

/** A stored selection, or null if it is not a session id (the value comes back from the browser). */
export function parseStoredSession(value: string | null): string | null {
  return value !== null && SESSION_ID.test(value) ? value : null;
}

/** What a row says: the last submitted prompt, or "New session" and the start time before the first prompt. */
export function sessionTitle(session: SessionView): string {
  const prompt = session.last_prompt?.trim();
  if (prompt) return prompt;
  const at = formatShortTime(session.started_at);
  return at ? `New session · ${at}` : "New session";
}

export type StatusDot = "working" | "waiting" | "finished" | "failed" | "unavailable";

/** The row's status dot, from the hook-reported status only (never guessed from output). */
export function statusDot(session: SessionView): StatusDot {
  if (session.process_state !== "running" && session.process_state !== "starting") return "unavailable";
  switch (session.harness_status) {
    case "working":
      return "working";
    case "waiting_for_input":
    case "waiting_for_permission":
      return "waiting";
    case "turn_finished":
      return "finished";
    case "turn_failed":
      return "failed";
    default:
      return "unavailable";
  }
}
