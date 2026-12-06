// Pure helpers for the replay views (File changes, Commits): unit-tested in tests/replay.test.ts.
import type { AgentView, RunFile } from "../api/types";
import { formatBytes, harnessName } from "./format";

/**
 * When a time-based answer stops being current. The server answers "the state at t" with the newest change at or before
 * t (`last`) and the first one after it (`next`): the answer holds for last <= t' < next. A new entry seen on the live
 * stream at time `at` narrows `next` to it (`narrow`).
 */
export interface Window {
  last: number | null;
  next: number | null;
}

export const ms = (iso: string | null | undefined): number | null => {
  if (!iso) return null;
  const value = Date.parse(iso);
  return Number.isNaN(value) ? null : value;
};

export function isCurrent(window: Window, t: number | null): boolean {
  if (t === null) return window.next === null; // "now": current until a new entry arrives
  if (window.last !== null && t < window.last) return false;
  return window.next === null || t < window.next;
}

export function narrow(window: Window, at: number): Window {
  return { ...window, next: window.next === null ? at : Math.min(window.next, at) };
}

/** At most one request per this long while the player moves (dragging the scrubber, playing). */
export const SCRUB_THROTTLE_MS = 100;

export interface AtTimeLoader {
  /** The player's time (null: now, following the live run). */
  want(at: number | null): void;
  /** A new entry at `when` arrived on the live run's stream: the shown answer is stale from then on. */
  entry(when: number): void;
  dispose(): void;
}

/**
 * Loads "the state at the player's time" while the time moves: nothing while the shown answer is current (its Window);
 * otherwise at most one request per `throttleMs`, each for the latest time when it is sent, so dragging the scrubber
 * updates the view continuously. A response is shown only if no newer request's response was shown yet and the time
 * has not since moved back into the shown answer's window (latest position wins; stale responses are dropped).
 */
export function atTimeLoader<T>(options: {
  load: (at: number | null) => Promise<T>;
  windowOf: (data: T) => Window;
  show: (data: T) => void;
  fail: (error: unknown) => void;
  throttleMs?: number;
}): AtTimeLoader {
  const throttle = options.throttleMs ?? SCRUB_THROTTLE_MS;
  let window: Window | null = null;
  let at: number | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let lastSent = -Infinity;
  let sent = 0; // requests sent
  let shown = 0; // the newest request whose answer is shown
  let floor = 0; // requests up to this one are for a time the shown answer already covers
  let missed: { sent: number; when: number } | null = null; // the earliest live entry since request `sent` went out
  let disposed = false;

  const current = () => window !== null && isCurrent(window, at);
  const check = () => {
    if (disposed) return;
    if (current()) {
      clearTimeout(timer);
      timer = undefined;
      floor = sent;
      return;
    }
    if (timer === undefined) timer = setTimeout(send, Math.max(0, lastSent + throttle - Date.now()));
  };
  const send = () => {
    timer = undefined;
    if (disposed) return;
    if (current()) {
      floor = sent;
      return;
    }
    const t = at;
    const mine = ++sent;
    lastSent = Date.now();
    const fresh = () => !disposed && mine > shown && mine > floor;
    options.load(t).then(
      (data) => {
        if (!fresh()) return;
        shown = mine;
        window = options.windowOf(data);
        // An entry that arrived after this request was sent may be missing from its answer.
        if (missed && mine <= missed.sent) window = narrow(window, missed.when);
        else missed = null;
        options.show(data);
        check();
      },
      (error) => {
        if (!fresh()) return;
        shown = mine;
        // Don't retry in a loop: try again when the time moves (or a new entry arrives).
        window = t === null ? { last: null, next: null } : { last: t, next: t + 1 };
        options.fail(error);
      },
    );
  };
  return {
    want(next) {
      at = next;
      check();
    },
    entry(when) {
      missed = { sent, when: missed ? Math.min(missed.when, when) : when };
      if (window === null) return;
      window = narrow(window, when);
      check();
    },
    dispose() {
      disposed = true;
      clearTimeout(timer);
    },
  };
}

/** A short name for an agent: "Claude Code session", the subagent's type, or "side requests". */
export function agentLabel(agent: AgentView | undefined): string {
  if (!agent) return "unknown agent";
  if (agent.role === "session") return `${agent.harness ? harnessName(agent.harness) : "Harness"} session`;
  if (agent.role === "utility") return "side requests";
  return agent.label ?? agent.reported_type ?? "subagent";
}

const CHANGE_LETTER = { added: "A", modified: "M", deleted: "D" } as const;

/** "A", "M", "D"; "A→D" for a file added and deleted again in the run. */
export function changeMark(file: Pick<RunFile, "change" | "start_present" | "present">): string {
  if (!file.start_present && !file.present) return "A→D";
  return CHANGE_LETTER[file.change];
}

export function changeWord(file: Pick<RunFile, "change" | "start_present" | "present">): string {
  if (!file.start_present && !file.present) return "added, then deleted";
  return file.change;
}

/** "+3 −1", or why there are no counts: "binary", or the size (too large to count). Every version is stored. */
export function countsText(file: RunFile): { added: number; removed: number } | string {
  if (typeof file.added === "number" && typeof file.removed === "number") return { added: file.added, removed: file.removed };
  if (file.binary) return "binary";
  return formatBytes(file.size);
}

/** The first line of a commit message. */
export const commitSummary = (message: string): string => message.split("\n", 1)[0] ?? "";
