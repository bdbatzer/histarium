import type { JSX } from "preact";
import type { RunSummary, SandboxSummary, StopResult } from "../api/types";
import type { Tab } from "../state/model";
import { formatTime, STATE_LABELS } from "../ui/format";
import { useApp, useController } from "../ui/context";
import { headerSlots, type SlotAction, type SlotButton } from "../ui/header";
import { CommitsIcon, FilesIcon, GraphIcon, MenuIcon, PauseIcon, PlayIcon, PowerIcon, TerminalIcon } from "../ui/icons";
import { endReasonText, runLabel, runTitle } from "../ui/runs";
import { AccessBadge } from "./AccessBadge";

const ACTION_LABELS: Record<string, string> = { stop: "shut down", freeze: "freeze" };

function stopText(result: StopResult): string {
  const process = result.process_stop;
  const action = process ? (ACTION_LABELS[process.action] ?? process.action) : "";
  const cut = result.access_cutoff;
  const sessions = process?.action === "freeze" && !cut.sessions_revoked ? `${cut.sessions_suspended} sessions suspended` : `${cut.sessions_revoked} sessions revoked`;
  const what = process?.action === "freeze" && !cut.sessions_revoked ? "access suspended" : "access cut off";
  const cutoff = cut.completed
    ? `${what} (${sessions}, ${cut.streams_closed} streams closed, ${cut.approvals_canceled} approvals canceled)`
    : `${what} NOT completed`;
  const stop = process
    ? process.confirmed
      ? `${action} confirmed (container ${process.observed_state})`
      : `${action} NOT confirmed (container ${process.observed_state}${process.message ? `: ${process.message}` : ""})`
    : "the launcher could not be reached";
  return `${cutoff}; ${stop}`;
}

/** A line under the header: the hint while access is cut off, and the last stop's outcome (full text in the tooltip). */
function HeadNotes({ hint, last }: { hint: string | null; last: StopResult | undefined }) {
  const stop = last ? `Last stop (${formatTime(last.requested_at)}): ${stopText(last)}` : null;
  return (
    <>
      {hint && (
        <p class="head-note cut" title={hint}>
          {hint}
        </p>
      )}
      {stop && (
        <p class="head-note stop-result" role="status" title={stop}>
          {stop}
        </p>
      )}
    </>
  );
}

const TABS: { id: Tab; label: string; icon: () => JSX.Element }[] = [
  { id: "graph", label: "Agent graph", icon: GraphIcon },
  { id: "files", label: "File changes", icon: FilesIcon },
  { id: "commits", label: "Commits", icon: CommitsIcon },
  { id: "terminals", label: "Terminals", icon: TerminalIcon },
];

/** The tabs, each an icon and a label; narrow headers show the icons only, then put the tabs on their own line. */
function Tabs({ past }: { past: boolean }) {
  const controller = useController();
  const tab = useApp((s) => s.tab);
  const tabs = past ? TABS.filter((t) => t.id !== "terminals") : TABS; // a past run has no terminals
  const move = (event: KeyboardEvent, index: number) => {
    const delta = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!delta) return;
    event.preventDefault();
    const next = tabs[(index + delta + tabs.length) % tabs.length];
    if (next) {
      controller.setTab(next.id);
      document.getElementById(`tab-${next.id}`)?.focus();
    }
  };
  return (
    <div class="tabs" role="tablist" aria-label="Views">
      {tabs.map((t, i) => (
        <button
          key={t.id}
          id={`tab-${t.id}`}
          type="button"
          role="tab"
          aria-label={t.label}
          title={t.label}
          aria-selected={tab === t.id}
          aria-controls="panel"
          tabIndex={tab === t.id ? 0 : -1}
          class={`tab${tab === t.id ? " active" : ""}`}
          onClick={() => controller.setTab(t.id)}
          onKeyDown={(e) => move(e, i)}
        >
          <t.icon />
          <span class="tab-label">{t.label}</span>
        </button>
      ))}
    </div>
  );
}

const BUSY_KEYS: Record<SlotAction, string> = { start: "start", stop: "stop", freeze: "security-stop", resume: "resume" };
const ICONS = { power: PowerIcon, pause: PauseIcon, play: PlayIcon } as const;
const VARIANT_CLASS = { primary: " primary", stop: " stop", plain: "" } as const;

function Slot({ name, slot, button }: { name: string; slot: "lifecycle" | "security"; button: SlotButton }) {
  const controller = useController();
  const Icon = ICONS[button.icon];
  const act = () => {
    if (button.action === "start") void controller.startSandbox(name);
    else if (button.action === "stop") void controller.stopSandbox(name);
    else if (button.action === "freeze") controller.openSecurityStop(name);
    else void controller.resume(name);
  };
  // The wrapper carries the tooltip too: some browsers show none on a disabled button.
  return (
    <span class={`slot slot-${slot}`} data-slot={slot} title={button.title}>
      <button
        type="button"
        class={`btn icon-btn head-btn${VARIANT_CLASS[button.variant]}`}
        aria-label={button.label}
        disabled={button.disabled}
        title={button.title}
        onClick={act}
      >
        <Icon />
      </button>
    </span>
  );
}

/** "Run 20:58 ● LIVE", or "Run Dec 1, 20:58 ↺ REPLAY" for a past run; the sandbox's state when it is not simply running,
 * and next to it how long a frozen sandbox has until Histarium shuts it down. */
function RunId({ sandbox, run, past }: { sandbox: SandboxSummary; run: RunSummary | undefined; past: boolean }) {
  const state = !past && sandbox.state !== "running" ? <span class={`badge state-${sandbox.state}`}>{STATE_LABELS[sandbox.state]}</span> : null;
  const cut = !past ? <AccessBadge sandbox={sandbox} /> : null;
  if (!run) {
    return (
      <span class="head-run">
        {state}
        {cut}
      </span>
    );
  }
  const title = past
    ? `Past run ${runLabel(run)}; ended: ${endReasonText(run.end_reason)}; ${run.agent_count} ${run.agent_count === 1 ? "agent" : "agents"}`
    : `The live run, ${runLabel(run).toLowerCase()}`;
  return (
    <span class="head-run" title={title}>
      <span class="run-name">{runTitle(run)}</span>
      {past ? <span class="badge replay">↺ Replay</span> : <span class="badge live">● Live</span>}
      {state}
      {cut}
    </span>
  );
}

/**
 * The sandbox's one header line: left, its name and the shown run (live or a past one); middle, the tabs; right, the
 * icon-only Shut down (Start without a container) and Emergency freeze (Resume while frozen) in fixed slots;
 * a past run shows nothing there. On a phone: ☰ first, the name over the run, and the tabs on a row of their own.
 */
export function SandboxHeader({ sandbox }: { sandbox: SandboxSummary }) {
  const controller = useController();
  const busy = useApp((s) => s.busy);
  const last = useApp((s) => s.lastStop[sandbox.name]);
  const selectedRun = useApp((s) => s.selectedRun);
  const runs = useApp((s) => s.runs[sandbox.name]);
  const past = selectedRun !== null;
  const run = past ? runs?.find((r) => r.run_id === selectedRun) : runs?.find((r) => r.status === "live");
  const slots = headerSlots(sandbox, (kind) => Boolean(busy[`${BUSY_KEYS[kind]}:${sandbox.name}`]));
  return (
    <div class="head-wrap">
      <header class="sandbox-head">
        <button type="button" class="btn icon-btn menu-btn" aria-label="Open the menu" title="Sandboxes, runs, Guide and Settings" onClick={() => controller.setMenu(true)}>
          <MenuIcon />
        </button>
        <div class="head-id">
          <h1 title={sandbox.name}>{sandbox.name}</h1>
          <span class="head-sep" aria-hidden="true">
            ·
          </span>
          <RunId sandbox={sandbox} run={run} past={past} />
        </div>
        <Tabs past={past} />
        <div class="controls">
          {!past && (
            <>
              <Slot name={sandbox.name} slot="lifecycle" button={slots.lifecycle} />
              <Slot name={sandbox.name} slot="security" button={slots.security} />
            </>
          )}
        </div>
      </header>
      {!past && <HeadNotes hint={slots.hint} last={last} />}
    </div>
  );
}
