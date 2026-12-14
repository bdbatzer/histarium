import type { Tab } from "../state/model";
import { useApp, useController } from "../ui/context";
import { formatTime } from "../ui/format";
import { MenuIcon } from "../ui/icons";
import { AgentGraph } from "./AgentGraph";
import { ApprovalBanners, BudgetBanners } from "./ApprovalBanner";
import { FileChanges } from "./FileChanges";
import { PlayerBar } from "./Player";
import { ProviderDialog } from "./ProviderDialog";
import { RunCommits } from "./RunCommits";
import { SecurityStopDialog, StepUpDialog } from "./Dialogs";
import { EventsStrip } from "./EventsStrip";
import { Guide } from "./Guide";
import { SandboxHeader } from "./SandboxHeader";
import { Sidebar } from "./Sidebar";
import { Workspace } from "./Workspace";

/** Shown only while the live stream is down (there is no app bar any more to carry a connection state). */
function ConnectionLost() {
  const connection = useApp((s) => s.connection);
  if (connection !== "lost") return null;
  return (
    <p class="conn-lost" role="status" aria-live="polite">
      Connection lost. Retrying; what you see may be stale.
    </p>
  );
}

/** Faults of the control plane itself (never security events), one red line each until the control plane clears it. */
function SystemAlarms() {
  const alarms = useApp((s) => s.systemAlarms);
  return (
    <>
      {alarms.map((alarm) => {
        const text = `Since ${formatTime(alarm.since)}: ${alarm.message}`;
        return (
          <p key={`${alarm.kind}/${alarm.sandbox ?? ""}`} class="sys-alarm" role="alert" title={text}>
            {text}
          </p>
        );
      })}
    </>
  );
}

function Notice() {
  const controller = useController();
  const notice = useApp((s) => s.notice);
  if (!notice) return null;
  return (
    <div class={`notice ${notice.kind}`} role={notice.kind === "error" ? "alert" : "status"}>
      <span>
        {notice.text}
        {notice.command && (
          <span class="notice-details">
            {" "}Details: <code>{notice.command}</code> on the host
          </span>
        )}
      </span>
      <button type="button" class="btn small" onClick={() => controller.dismissNotice()} aria-label="Dismiss message">
        Dismiss
      </button>
    </div>
  );
}

/** The tabs the player drives: File changes, Commits and the agent graph. */
function ReplayPanel({ sandbox, tab }: { sandbox: string; tab: Tab }) {
  const runId = useApp((s) => s.player?.runId ?? null);
  if (tab === "terminals") return null;
  if (!runId) {
    return (
      <div class="empty">
        <p class="muted">No live run: the sandbox is not running. Its past runs are under Runs in the menu.</p>
      </div>
    );
  }
  if (tab === "files") return <FileChanges key={`${sandbox}/${runId}`} sandbox={sandbox} runId={runId} />;
  if (tab === "commits") return <RunCommits key={`${sandbox}/${runId}`} sandbox={sandbox} runId={runId} />;
  return <AgentGraph key={`${sandbox}/${runId}`} sandbox={sandbox} runId={runId} />;
}

function Main() {
  const controller = useController();
  const selected = useApp((s) => s.sandboxes.find((x) => x.name === s.selected));
  const selectedRun = useApp((s) => s.selectedRun);
  const tab = useApp((s) => s.tab);
  const none = useApp((s) => s.sandboxes.length === 0);
  if (!selected) {
    return (
      <main class="main" id="main">
        <div class="head-wrap empty-head">
          <button type="button" class="btn icon-btn menu-btn" aria-label="Open the menu" onClick={() => controller.setMenu(true)}>
            <MenuIcon />
          </button>
        </div>
        <div class="empty">
          <h1>{none ? "No projects" : "Select a project"}</h1>
          <p class="muted">{none ? "Projects come from sandbox definitions on the host." : "Choose one from the menu."}</p>
        </div>
      </main>
    );
  }
  const shown = selectedRun && tab === "terminals" ? "files" : tab; // a past run has no terminals
  return (
    <main class="main" id="main" data-tab={shown}>
      <SandboxHeader sandbox={selected} />
      {shown !== "terminals" && <PlayerBar />}
      <Notice />
      <div id="panel" role="tabpanel" aria-labelledby={`tab-${shown}`} class="panel">
        {!selectedRun && <Workspace selected={selected} />}
        <ReplayPanel sandbox={selected.name} tab={shown} />
      </div>
    </main>
  );
}

export function Shell() {
  const controller = useController();
  const menuOpen = useApp((s) => s.menuOpen);
  const collapsed = useApp((s) => s.sidebarCollapsed);
  const guideOpen = useApp((s) => s.guideOpen);
  return (
    <div class="shell">
      <a class="skip" href="#main">
        Skip to content
      </a>
      <div class={`body${collapsed ? " rail" : ""}`}>
        <Sidebar />
        {menuOpen && <div class="scrim" onClick={() => controller.setMenu(false)} aria-hidden="true" />}
        <div class="column">
          <ApprovalBanners />
          <BudgetBanners />
          <ConnectionLost />
          <SystemAlarms />
          <Main />
          <EventsStrip />
        </div>
      </div>
      <ProviderDialog />
      <StepUpDialog />
      <SecurityStopDialog />
      {guideOpen && <Guide />}
    </div>
  );
}
