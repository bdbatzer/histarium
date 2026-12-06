import { useEffect, useState } from "preact/hooks";
import type { SecurityEventEntry } from "../api/types";
import { Dialog } from "../ui/Dialog";
import { barSummary } from "../ui/eventsbar";
import { formatClock, formatTime } from "../ui/format";
import { useApp, useController } from "../ui/context";
import { describeError } from "../state/controller";

const SEVERITY_LABEL = { info: "INFO", warning: "WARN", critical: "CRITICAL" } as const;

function EventLine({ entry }: { entry: SecurityEventEntry }) {
  const e = entry.event;
  return (
    <li class={`event sev-${e.severity}`}>
      <span class="sev">{SEVERITY_LABEL[e.severity] ?? e.severity}</span>
      <time dateTime={e.occurred_at}>{formatClock(e.occurred_at)}</time>
      <span class="mono">{e.sandbox}</span>
      <span class="event-kind">{e.kind.replace(/_/g, " ")}</span>
      <span class="event-summary">{e.summary}</span>
    </li>
  );
}

/**
 * The security events panel at the bottom of the main column: collapsed, one line ("▲ Security events · N new", the
 * latest summary, ▴), red while an unseen event is a warning or worse; expanded, the newest three and "All events".
 * Collapsed or not is remembered per browser (`ui/eventsbar.ts`).
 */
export function EventsStrip() {
  const controller = useController();
  const events = useApp((s) => s.events);
  const open = useApp((s) => s.eventsOpen);
  const bar = useApp((s) => s.eventsBar);
  const summary = barSummary(events, bar.seen);
  const latest = events.slice(0, 3);
  if (bar.collapsed) {
    const count = summary.unseen > 0 ? ` · ${summary.unseen} new` : "";
    return (
      <section class={`events-strip collapsed${summary.alarm ? " alarm" : ""}`} aria-label="Security events">
        <button
          type="button"
          class="events-bar"
          aria-expanded="false"
          aria-label={`Security events${count}. Show them`}
          onClick={() => controller.setEventsCollapsed(false)}
        >
          <span class="events-bar-title">
            <span aria-hidden="true">▲ </span>Security events{count}
          </span>
          <span class="events-bar-latest" role="status">
            {summary.latest ? summary.latest.event.summary : "No security events yet."}
          </span>
          <span class="events-bar-toggle" aria-hidden="true">▴</span>
        </button>
        {open && <AllEvents />}
      </section>
    );
  }
  return (
    <section class="events-strip" aria-label="Security events">
      <div class="events-head">
        <h2>
          <span aria-hidden="true">▼ </span>Security events
        </h2>
        <span class="spacer" />
        <button type="button" class="btn small" onClick={() => controller.setEventsOpen(true)}>
          All events
        </button>
        <button
          type="button"
          class="btn small ghost"
          aria-expanded="true"
          aria-label="Collapse the security events"
          title="Collapse to one line"
          onClick={() => controller.setEventsCollapsed(true)}
        >
          <span aria-hidden="true">▾</span>
        </button>
      </div>
      {latest.length === 0 ? (
        <p class="muted">No security events yet.</p>
      ) : (
        <ul class="event-list" role="log" aria-live="polite">
          {latest.map((entry) => (
            <EventLine key={entry.seq} entry={entry} />
          ))}
        </ul>
      )}
      {open && <AllEvents />}
    </section>
  );
}

function AllEvents() {
  const controller = useController();
  const selected = useApp((s) => s.selected);
  const live = useApp((s) => s.events);
  const [older, setOlder] = useState<SecurityEventEntry[]>([]);
  const [hasMore, setHasMore] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [onlySelected, setOnlySelected] = useState(false);

  const all = [...live, ...older.filter((o) => !live.some((l) => l.seq === o.seq))].sort((a, b) => b.seq - a.seq);
  const shown = onlySelected && selected ? all.filter((e) => e.event.sandbox === selected) : all;

  const loadMore = async () => {
    const oldest = all.at(-1)?.seq;
    setLoading(true);
    setError(null);
    try {
      const page = await controller.api.events({ before: oldest, limit: 100 });
      setOlder((prev) => [...prev, ...page.events]);
      setHasMore(page.has_more);
    } catch (e) {
      setError(describeError(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadMore();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <Dialog title="All security events" wide onClose={() => controller.setEventsOpen(false)}>
      {selected && (
        <label class="check">
          <input type="checkbox" checked={onlySelected} onChange={(e) => setOnlySelected(e.currentTarget.checked)} />
          <span>Only {selected}</span>
        </label>
      )}
      {error && <p class="alert" role="alert">{error}</p>}
      <ul class="event-list full">
        {shown.map((entry) => (
          <EventLine key={entry.seq} entry={entry} />
        ))}
      </ul>
      {shown.length === 0 && !loading && <p class="muted">Nothing to show.</p>}
      <div class="modal-actions">
        <span class="muted">{shown.length > 0 ? `Newest ${formatTime(shown[0]?.event.occurred_at)}` : ""}</span>
        <button type="button" class="btn" disabled={loading || !hasMore} onClick={() => void loadMore()}>
          {loading ? "Loading…" : hasMore ? "Load older" : "No older events"}
        </button>
        <button type="button" class="btn primary" onClick={() => controller.setEventsOpen(false)}>
          Close
        </button>
      </div>
    </Dialog>
  );
}
