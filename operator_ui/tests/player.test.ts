import { describe, expect, it } from "vitest";
import type { RunSummary } from "../src/api/types";
import {
  advance,
  ended,
  goEnd,
  goStart,
  isRunning,
  newPlayer,
  nextSpeed,
  pause,
  play,
  queryTime,
  scrub,
  seek,
  STEP_MS,
  stepBack,
  togglePlay,
} from "../src/ui/player";

const START = Date.parse("2026-11-16T09:00:00Z");
const run = (over: Partial<RunSummary> = {}): RunSummary => ({
  sandbox: "alpha", run_id: "a".repeat(32), status: "ended", started_at: "2026-11-16T09:00:00Z",
  ended_at: "2026-11-16T10:00:00Z", end_reason: "shut_down", definition_sha256: "0".repeat(64),
  seal_digest: "f".repeat(64), entry_counts: {}, agent_count: 1, last_seq: 9, ...over,
});
const live = () => run({ status: "live", ended_at: null, end_reason: null, seal_digest: null });

describe("a past run", () => {
  it("starts at its end, paused, and plays from the start at the chosen speed", () => {
    let p = newPlayer(run(), START + 99e6);
    expect(p.t).toBe(START + 3_600_000);
    expect(isRunning(p)).toBe(false);
    p = play(p); // at the end: starts over
    expect(p.t).toBe(START);
    p = nextSpeed(nextSpeed(p)); // 1 -> 2 -> 4
    expect(p.speed).toBe(4);
    p = advance(p, 0, 1000);
    expect(p.t).toBe(START + 4000);
    p = pause(p);
    expect(advance(p, 0, 1000).t).toBe(START + 4000);
  });

  it("stops at the end and clamps scrubbing, going to the start and stepping back", () => {
    let p = play(scrub(newPlayer(run(), 0), START + 3_599_000));
    p = advance(p, 0, 5000);
    expect(p.t).toBe(START + 3_600_000);
    expect(p.playing).toBe(false);
    expect(scrub(p, START - 50).t).toBe(START);
    expect(stepBack(p).t).toBe(START + 3_600_000 - STEP_MS);
    expect(stepBack(goStart(p)).t).toBe(START);
    expect(nextSpeed({ ...p, speed: 8 }).speed).toBe(1);
  });

  it("go to end moves to the run's end and stays paused there, also while playing; it never follows", () => {
    let p = play(goStart(newPlayer(run(), START + 99e6)));
    p = advance(p, 0, 1000);
    expect(p.playing).toBe(true);
    p = goEnd(p);
    expect(p).toMatchObject({ t: START + 3_600_000, playing: false, following: false, live: false });
    expect(p.runId).toBe("a".repeat(32)); // the same run
    expect(advance(p, START + 99e6, 5000)).toBe(p); // nothing moves
    expect(queryTime(p)).toBe(START + 3_600_000);
  });
});

describe("the live run", () => {
  it("follows now until paused or dragged, then go to end follows again", () => {
    const now = START + 600_000;
    let p = newPlayer(live(), now);
    expect(p.following).toBe(true);
    expect(queryTime(p)).toBeNull(); // "everything so far"
    p = advance(p, now + 1000, 1000);
    expect(p.t).toBe(now + 1000);
    expect(p.end).toBe(now + 1000);
    p = togglePlay(p); // pause
    expect(p.following).toBe(false);
    p = advance(p, now + 5000, 4000);
    expect(p.t).toBe(now + 1000); // stays
    expect(p.end).toBe(now + 5000); // the run's end keeps moving
    expect(queryTime(p)).toBe(now + 1000);
    p = scrub(goEnd(p), START + 10);
    expect(p.following).toBe(false);
    p = goEnd(play(p)); // also while playing from the past
    expect(p.following && p.t === p.end && !p.playing).toBe(true);
    expect(queryTime(p)).toBeNull();
    p = advance(p, now + 9000, 4000);
    expect(p.t).toBe(now + 9000); // following again
    p = goStart(p);
    expect(p).toMatchObject({ t: START, following: false });
  });

  it("playing from the past catches up with now and then follows", () => {
    const now = START + 600_000;
    let p = play(scrub(newPlayer(live(), now), now - 2000));
    p = nextSpeed(p); // 2x
    p = advance(p, now + 1000, 1000); // t = now - 2000 + 2000 = now, end = now + 1000
    expect(p.following).toBe(false);
    p = advance(p, now + 1500, 1500); // 2x: t would pass the end
    expect(p.following).toBe(true);
    expect(p.t).toBe(now + 1500);
  });

  it("seeking (an agent picked in the Agents list) pauses there, also when it was playing or following", () => {
    const now = START + 600_000;
    let p = seek(newPlayer(live(), now), START + 42_000);
    expect(p).toMatchObject({ t: START + 42_000, following: false, playing: false });
    p = seek(play(p), START + 1_000_000); // past now: clamped to the run's end
    expect(p).toMatchObject({ t: now, following: false, playing: false });
    expect(seek(p, START - 5).t).toBe(START);
  });

  it("becomes a past run when it ends, keeping the time", () => {
    const p = scrub(newPlayer(live(), START + 600_000), START + 100_000);
    const q = ended(p, run({ ended_at: "2026-11-16T09:20:00Z" }));
    expect(q.live).toBe(false);
    expect(q.t).toBe(START + 100_000);
    expect(q.end).toBe(START + 1_200_000);
  });
});
