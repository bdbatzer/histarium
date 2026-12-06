// The live stream (`GET /api/live`, SSE).
//
// EventSource reconnects by itself after a network error and sends `Last-Event-ID`, so the server replays
// security and hook events the browser missed. It does NOT reconnect after an HTTP error (401, 429, 5xx):
// then readyState is CLOSED and this class opens a new EventSource itself, with `?after=<last id>` (the
// server accepts the same cursor there) and exponential backoff. The connection state is exposed so the UI
// can say "connection lost" instead of showing stale data as if it were live.

import type { LiveUpdate } from "./types";

export type ConnectionState = "connecting" | "live" | "lost";

export interface LiveHandlers {
  onUpdate(update: LiveUpdate): void;
  onState(state: ConnectionState): void;
  /** Called when a (re)connection is established, so callers can refresh anything the stream does not replay. */
  onOpen?(): void;
}

export interface EventSourceLike {
  readyState: number;
  onopen: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  addEventListener(type: string, listener: (ev: { data: string; lastEventId: string }) => void): void;
  close(): void;
}
export type EventSourceFactory = (url: string) => EventSourceLike;

const KINDS = ["security_event", "hook_event", "sandbox", "approvals", "credential_notices", "system_alarms"] as const;
const CLOSED = 2;
const CURSOR = /^\d{1,15}-\d{1,15}$/;

export function parseLiveFrame(kind: string, data: string): LiveUpdate | null {
  let value: unknown;
  try {
    value = JSON.parse(data);
  } catch {
    return null;
  }
  if (!value || typeof value !== "object") return null;
  const update = value as { type?: unknown };
  if (update.type !== kind || !(KINDS as readonly string[]).includes(kind)) return null;
  return value as LiveUpdate;
}

export class LiveStream {
  private source: EventSourceLike | null = null;
  private lastId: string | null = null;
  private attempts = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopped = true;

  constructor(
    private readonly handlers: LiveHandlers,
    private readonly factory: EventSourceFactory = (url) => new EventSource(url) as unknown as EventSourceLike,
    private readonly schedule: (fn: () => void, ms: number) => ReturnType<typeof setTimeout> = setTimeout,
  ) {}

  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    this.connect();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.source?.close();
    this.source = null;
  }

  private connect(): void {
    this.handlers.onState("connecting");
    const url = this.lastId && CURSOR.test(this.lastId) ? `/api/live?after=${this.lastId}` : "/api/live";
    const source = this.factory(url);
    this.source = source;
    source.onopen = () => {
      if (this.source !== source) return;
      this.attempts = 0;
      this.handlers.onState("live");
      this.handlers.onOpen?.();
    };
    for (const kind of KINDS) {
      source.addEventListener(kind, (event) => {
        if (this.source !== source) return;
        if (event.lastEventId && CURSOR.test(event.lastEventId)) this.lastId = event.lastEventId;
        const update = parseLiveFrame(kind, event.data);
        if (update) this.handlers.onUpdate(update);
      });
    }
    source.onerror = () => {
      if (this.source !== source || this.stopped) return;
      this.handlers.onState("lost");
      if (source.readyState === CLOSED) {
        // The browser gave up (HTTP error): reconnect ourselves with backoff.
        source.close();
        this.attempts += 1;
        const delay = Math.min(30_000, 1000 * 2 ** Math.min(this.attempts, 5));
        this.timer = this.schedule(() => {
          this.timer = null;
          if (!this.stopped) this.connect();
        }, delay);
      }
      // Otherwise the browser is already retrying (state CONNECTING); onopen will flip us back to live.
    };
  }
}
