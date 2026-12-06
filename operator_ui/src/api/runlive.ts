// The live run's timeline stream (`GET /api/sandboxes/{name}/runs/{id}/live`, SSE of `entry` frames, id = seq).
//
// It starts after the run's newest entry (`RunSummary.last_seq`), so a long run is never replayed. EventSource
// reconnects by itself after a network error (sending Last-Event-ID); after an HTTP error it gives up, and this
// class reconnects with `?after=<last seq>` and a growing delay. The views use it only to learn that something new
// happened (a file version, a commit, an agent); they then fetch what they show by time.

import type { EventSourceFactory, EventSourceLike } from "./live";
import type { TimelineEntry } from "./types";

const CLOSED = 2;

export function parseEntryFrame(data: string): TimelineEntry | null {
  try {
    const frame = JSON.parse(data) as { type?: unknown; entry?: TimelineEntry };
    if (frame.type !== "entry" || !frame.entry || typeof frame.entry.seq !== "number" || typeof frame.entry.at !== "string") return null;
    return frame.entry;
  } catch {
    return null;
  }
}

export class RunLiveStream {
  private source: EventSourceLike | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private attempts = 0;
  private stopped = false;

  constructor(
    private readonly url: string,
    private after: number,
    private readonly onEntry: (entry: TimelineEntry) => void,
    private readonly factory: EventSourceFactory = (u) => new EventSource(u) as unknown as EventSourceLike,
    private readonly schedule: (fn: () => void, ms: number) => ReturnType<typeof setTimeout> = setTimeout,
  ) {
    this.connect();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.source?.close();
    this.source = null;
  }

  private connect(): void {
    const source = this.factory(`${this.url}?after=${this.after}`);
    this.source = source;
    source.onopen = () => {
      this.attempts = 0;
    };
    source.addEventListener("entry", (event) => {
      if (this.source !== source) return;
      const entry = parseEntryFrame(event.data);
      if (!entry || entry.seq <= this.after) return;
      this.after = entry.seq;
      this.onEntry(entry);
    });
    source.addEventListener("sealed", () => {
      if (this.source === source) this.stop(); // the run ended: nothing more will come
    });
    source.onerror = () => {
      if (this.source !== source || this.stopped || source.readyState !== CLOSED) return;
      source.close();
      this.attempts += 1;
      this.timer = this.schedule(() => {
        this.timer = null;
        if (!this.stopped) this.connect();
      }, Math.min(30_000, 1000 * 2 ** Math.min(this.attempts, 5)));
    };
  }
}
