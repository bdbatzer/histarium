// The run clock (replay step 2): pure state transitions, unit-tested in tests/player.test.ts.
//
// A player is a time `t` over one run, from its start to its end (for the live run: to now, which keeps moving).
// Timeline time is the recorded entries' `at` (the control plane's clock when something happened), not their sequence
// numbers: the two control-plane processes write through separate queues, so the write order can differ from the order
// things happened in, and only `at` maps onto a clock. Sequence numbers only break ties between equal times (server side).
//
// In the live run the player FOLLOWS now (t = now) until the operator pauses, drags, goes to the start or steps back;
// then it stays at that time (or plays from it at the chosen speed) until "go to end", or until playing catches up with
// now. A past run starts at its end (the run's final state) and stops when playing reaches the end.

import type { RunSummary } from "../api/types";

export const SPEEDS = [1, 2, 4, 8] as const;
export type Speed = (typeof SPEEDS)[number];
/** How far "step back" moves, in run time. */
export const STEP_MS = 10_000;

export interface Player {
  sandbox: string;
  runId: string;
  live: boolean;
  start: number; // ms since the epoch
  end: number; // the run's end; for the live run, now (updated on every tick)
  t: number;
  playing: boolean;
  speed: Speed;
  following: boolean; // live run only: t is now
}

const clamp = (p: Player, t: number): number => Math.min(p.end, Math.max(p.start, t));

export function newPlayer(run: RunSummary, now: number): Player {
  const start = Date.parse(run.started_at);
  const live = run.status === "live";
  const end = live ? Math.max(now, start) : Math.max(Date.parse(run.ended_at ?? run.started_at), start);
  return { sandbox: run.sandbox, runId: run.run_id, live, start, end, t: end, playing: false, speed: 1, following: live };
}

/** A tick: `elapsed` ms of wall time passed. The live run's end moves to now; following or playing moves t. */
export function advance(p: Player, now: number, elapsed: number): Player {
  const end = p.live ? Math.max(now, p.start) : p.end;
  if (p.following) return { ...p, end, t: end };
  if (!p.playing) return end === p.end ? p : { ...p, end };
  const t = Math.min(end, p.t + elapsed * p.speed);
  if (t < end) return { ...p, end, t };
  // Reached the end: the live run follows now from here; a past run stops.
  return p.live ? { ...p, end, t: end, playing: false, following: true } : { ...p, end, t: end, playing: false };
}

/** Play from t (a past run at its end starts over); the live run's "pause" is pausing. */
export function play(p: Player): Player {
  if (p.following) return p;
  const t = !p.live && p.t >= p.end ? p.start : p.t;
  return { ...p, t, playing: true };
}

export function pause(p: Player): Player {
  return { ...p, playing: false, following: false };
}

/** Is time moving (the play/pause button shows "Pause")? */
export const isRunning = (p: Player): boolean => p.playing || p.following;

export function togglePlay(p: Player): Player {
  return isRunning(p) ? pause(p) : play(p);
}

/** Dragging the scrubber: stop following, keep playing if it was. */
export function scrub(p: Player, t: number): Player {
  return { ...p, t: clamp(p, t), following: false };
}

/** Jump to a time and stay there (picking an agent in the Agents list): paused, not following. */
export function seek(p: Player, t: number): Player {
  return { ...p, t: clamp(p, t), following: false, playing: false };
}

/** ⏮: to the run's start (keeps playing if it was). */
export function goStart(p: Player): Player {
  return { ...p, t: p.start, following: false };
}

export function stepBack(p: Player, step: number = STEP_MS): Player {
  return { ...p, t: clamp(p, p.t - step), following: false };
}

/** ⏭: to the run's end. The live run follows now again; a past run stays paused at its end. */
export function goEnd(p: Player): Player {
  return { ...p, t: p.end, following: p.live, playing: false };
}

export function nextSpeed(p: Player): Player {
  const index = SPEEDS.indexOf(p.speed);
  return { ...p, speed: SPEEDS[(index + 1) % SPEEDS.length] ?? 1 };
}

/** The time the views ask the server for: null while following the live run (everything recorded so far). */
export const queryTime = (p: Player): number | null => (p.following ? null : p.t);

/** The run ended (it was live): keep the time, stop following, end at the run's end. */
export function ended(p: Player, run: RunSummary): Player {
  const end = Math.max(Date.parse(run.ended_at ?? run.started_at), p.start);
  return { ...p, live: false, end, t: Math.min(p.t, end), following: false, playing: false };
}

/** "14:03:27" (24-hour, local time). */
export function clockText(ms: number): string {
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString(undefined, { hour12: false });
}
