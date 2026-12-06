import type { SecurityEventEntry } from "../api/types";

// The security events panel at the bottom collapses to a one-line bar: "▲ Security events · N new", the latest
// summary, and ▴ to expand. Whether it is collapsed, and the newest event the operator has seen (the highest `seq`
// when the panel was last expanded or collapsed), are kept per browser. The bar turns red while an unseen event is a
// warning or worse.

export interface EventsBarState {
  collapsed: boolean;
  /** The highest event `seq` shown to the operator; newer ones count as new. */
  seen: number;
}

export const EVENTS_BAR_KEY = "histarium.eventsBar";
const DEFAULT: EventsBarState = { collapsed: true, seen: 0 };

/** The stored state, or the default (collapsed, nothing seen) for anything unreadable. */
export function parseEventsBar(raw: string | null): EventsBarState {
  if (!raw) return DEFAULT;
  try {
    const value = JSON.parse(raw) as Partial<EventsBarState>;
    const seen = typeof value.seen === "number" && Number.isSafeInteger(value.seen) && value.seen >= 0 ? value.seen : 0;
    return { collapsed: value.collapsed !== false, seen };
  } catch {
    return DEFAULT;
  }
}

export const serializeEventsBar = (state: EventsBarState): string => JSON.stringify(state);

/** Collapse or expand; either way everything shown so far counts as seen. */
export function toggleEventsBar(state: EventsBarState, collapsed: boolean, events: readonly SecurityEventEntry[]): EventsBarState {
  return { collapsed, seen: Math.max(state.seen, events[0]?.seq ?? 0) };
}

export interface BarSummary {
  unseen: number;
  /** An unseen event is a warning or critical: the bar turns red. */
  alarm: boolean;
  latest: SecurityEventEntry | undefined;
}

/** `events` newest first, as the store keeps them. */
export function barSummary(events: readonly SecurityEventEntry[], seen: number): BarSummary {
  const fresh = events.filter((e) => e.seq > seen);
  return {
    unseen: fresh.length,
    alarm: fresh.some((e) => e.event.severity !== "info"),
    latest: events[0],
  };
}
