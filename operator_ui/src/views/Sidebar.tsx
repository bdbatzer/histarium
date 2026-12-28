import type { SandboxSummary, SecretRuleSummary } from "../api/types";
import type { ThemeChoice } from "../state/model";
import { harnessName, STATE_LABELS, usageText } from "../ui/format";
import { ChevronIcon, GearIcon, HelpIcon } from "../ui/icons";
import { MenuButton } from "../ui/Menu";
import { endReasonText, orderRuns, runLabel } from "../ui/runs";
import { useApp, useController } from "../ui/context";
import { AccessBadge } from "./AccessBadge";

const list = (items: readonly string[]): string => (items.length === 0 ? "none" : items.join(", "));

const ACTION_LABELS: Record<string, string> = { warn: "warn", block: "block", stop_sandbox: "stop sandbox" };

function Rules({ rules }: { rules: readonly SecretRuleSummary[] }) {
  if (rules.length === 0) return <>None defined</>;
  return (
    <ul class="rule-list">
      {rules.map((rule) => (
        <li key={rule.name}>
          <span class="mono">{rule.name}</span> <span class="rule-action">{ACTION_LABELS[rule.action] ?? rule.action}</span>
        </li>
      ))}
    </ul>
  );
}

/** Read-only facts about a sandbox's policy. Secret rules by name only: the server never sends matchers. */
function Details({ sandbox }: { sandbox: SandboxSummary }) {
  const { policy } = sandbox;
  const limits = policy.limits;
  return (
    <details class="project-details">
      <summary>Details</summary>
      <dl>
        <dt>Workspace</dt>
        <dd class="mono">{sandbox.workspace}</dd>
        <dt>Harnesses</dt>
        <dd>{list(sandbox.harnesses.map(harnessName))}</dd>
        <dt>Providers</dt>
        <dd>{list(policy.providers)}</dd>
        <dt>Extra domains</dt>
        <dd class="mono">{list(policy.extra_domains)}</dd>
        <dt>Secret rules</dt>
        <dd>
          <Rules rules={policy.secret_rules} />
        </dd>
        <dt>Limits</dt>
        <dd>
          {limits.memory_mib} MiB, {limits.cpus} CPUs, {limits.pids} processes
        </dd>
        <dt>Freeze timeout</dt>
        <dd>{policy.freeze_timeout_minutes} min: a frozen sandbox not resumed by then is shut down</dd>
        <dt>Budget per run</dt>
        <dd>
          {policy.budget === null
            ? "none: runs are counted, never held"
            : [
                policy.budget.tokens !== null && `${policy.budget.tokens.toLocaleString("en-US")} tokens`,
                policy.budget.tool_calls !== null && `${policy.budget.tool_calls.toLocaleString("en-US")} tool calls`,
              ]
                .filter(Boolean)
                .join(", ")}
        </dd>
        <dt>Not recorded</dt>
        <dd class="mono">
          {policy.recording_exclude.length === 0 ? "nothing: every workspace file is recorded" : list(policy.recording_exclude)}
        </dd>
        {sandbox.usage && (
          <>
            <dt>This run</dt>
            <dd>
              {usageText(sandbox.usage)}
              {sandbox.usage.continued > 0 && ` (continued ${sandbox.usage.continued}×)`}
            </dd>
          </>
        )}
      </dl>
    </details>
  );
}

/** The sandbox's runs (Start to Shut down): the live one first, then past runs with their time ranges. */
function Runs({ sandbox }: { sandbox: SandboxSummary }) {
  const controller = useController();
  const open = useApp((s) => Boolean(s.runsOpen[sandbox.name]));
  const runs = useApp((s) => s.runs[sandbox.name]);
  const selectedRun = useApp((s) => (s.selected === sandbox.name ? s.selectedRun : null));
  const busy = useApp((s) => s.busy);
  return (
    <details
      class="project-runs"
      open={open}
      onToggle={(e) => {
        const now = (e.currentTarget as HTMLDetailsElement).open;
        if (now !== open) controller.toggleRuns(sandbox.name, now);
      }}
    >
      <summary>Runs</summary>
      {open && runs === undefined && <p class="muted runs-empty">Loading…</p>}
      {open && runs !== undefined && runs.length === 0 && <p class="muted runs-empty">No runs yet</p>}
      {open && runs !== undefined && runs.length > 0 && (
        <ul class="run-list">
          {orderRuns(runs).map((run) => {
            const live = run.status === "live";
            const label = runLabel(run);
            const reason = endReasonText(run.end_reason);
            return (
              <li key={run.run_id} class={`run${selectedRun === run.run_id ? " selected" : ""}`}>
                <button
                  type="button"
                  class="run-btn"
                  aria-current={selectedRun === run.run_id ? "true" : undefined}
                  title={live ? "The live run: the sandbox's terminals" : `Ended: ${reason}`}
                  onClick={() => controller.selectRun(sandbox.name, run.run_id, live)}
                >
                  {live && <span class="dot state-running" aria-hidden="true" />}
                  <span class="run-label">{label}</span>
                </button>
                {!live && (
                  <button
                    type="button"
                    class="btn small ghost run-delete"
                    disabled={Boolean(busy[`delete-run:${run.run_id}`])}
                    aria-label={`Delete the run ${label}`}
                    title="Delete this run's recording (asks for your passkey; cannot be undone)"
                    onClick={() => void controller.deleteRun(sandbox.name, run.run_id)}
                  >
                    Delete
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </details>
  );
}

function Rail({ sandboxes }: { sandboxes: readonly SandboxSummary[] }) {
  const controller = useController();
  const selected = useApp((s) => s.selected);
  return (
    <ul class="rail-list">
      {sandboxes.map((sandbox) => (
        <li key={sandbox.name}>
          <button
            type="button"
            class={`rail-dot${selected === sandbox.name ? " selected" : ""}`}
            aria-label={`${sandbox.name}, ${STATE_LABELS[sandbox.state]}`}
            aria-current={selected === sandbox.name ? "true" : undefined}
            title={sandbox.name}
            onClick={() => controller.select(sandbox.name)}
          >
            <span class={`dot state-${sandbox.state}${sandbox.access !== "enabled" ? " cut" : ""}`} aria-hidden="true" />
          </button>
        </li>
      ))}
    </ul>
  );
}

function Project({ sandbox }: { sandbox: SandboxSummary }) {
  const controller = useController();
  const selected = useApp((s) => s.selected === sandbox.name);
  return (
    <li class={`project${selected ? " selected" : ""}`}>
      <button
        type="button"
        class="project-btn"
        aria-current={selected ? "true" : undefined}
        onClick={() => controller.select(sandbox.name)}
      >
        <span class="project-name">{sandbox.name}</span>
        <span class={`badge state-${sandbox.state}`}>{STATE_LABELS[sandbox.state]}</span>
        <AccessBadge sandbox={sandbox} />
        {sandbox.pending_approvals > 0 && <span class="badge warn">{sandbox.pending_approvals} to approve</span>}
      </button>
      <Details sandbox={sandbox} />
      <Runs sandbox={sandbox} />
    </li>
  );
}

const THEMES: { id: ThemeChoice; label: string }[] = [
  { id: "system", label: "Theme: system" },
  { id: "light", label: "Theme: light" },
  { id: "dark", label: "Theme: dark" },
];

/** The menu's bottom strip (the security bar's height): the Guide, Settings (theme, notifications, sign out) and the
 * collapse toggle. */
function MenuFoot({ collapsed }: { collapsed: boolean }) {
  const controller = useController();
  const theme = useApp((s) => s.theme);
  const push = useApp((s) => s.push);
  const pushBusy = useApp((s) => Boolean(s.busy["push"]));
  // Only where the browser can get them and the server sends them ([web_push] in control-plane.toml).
  const pushItems = push.supported && push.server
    ? [
        "separator" as const,
        {
          label: "Notifications on this device",
          checked: push.on,
          disabled: pushBusy,
          title: "Approval needed, turn finished, security stop. No content is ever sent.",
          onSelect: () => void controller.setPush(!push.on),
        },
        ...(push.on ? [{ label: "Send a test notification", onSelect: () => void controller.testPush() }] : []),
      ]
    : [];
  return (
    <div class="sidebar-foot">
      <button type="button" class="btn icon-btn foot-btn" aria-label="Guide" title="Guide: what everything here does" onClick={() => controller.setGuide(true)}>
        <HelpIcon />
        <span class="foot-label">Guide</span>
      </button>
      <MenuButton
        label="Settings"
        class="foot-btn"
        place={collapsed ? "beside" : "above-left"}
        items={[
          ...THEMES.map((t) => ({ label: t.label, checked: theme === t.id, onSelect: () => controller.setTheme(t.id) })),
          ...pushItems,
          "separator" as const,
          { label: "Sign out", onSelect: () => void controller.signOut() },
        ]}
      >
        <GearIcon />
        <span class="foot-label">Settings</span>
      </MenuButton>
      <button
        type="button"
        class="btn icon-btn collapse-menu"
        aria-expanded={!collapsed}
        aria-label={collapsed ? "Show sandboxes" : "Hide sandboxes"}
        title={collapsed ? "Show sandboxes" : "Hide sandboxes"}
        onClick={() => controller.setSidebarCollapsed(!collapsed)}
      >
        <ChevronIcon right={collapsed} />
      </button>
    </div>
  );
}

/** The menu lists sandboxes only; selecting one opens it in the main area. Nothing here acts on a sandbox. */
export function Sidebar() {
  const sandboxes = useApp((s) => s.sandboxes);
  const errors = useApp((s) => s.projectErrors);
  const open = useApp((s) => s.menuOpen);
  const collapsed = useApp((s) => s.sidebarCollapsed);
  const controller = useController();
  return (
    <nav class={`sidebar${open ? " open" : ""}${collapsed ? " collapsed" : ""}`} aria-label="Projects">
      <div class="sidebar-head">
        <p class="wordmark">HISTARIUM</p>
        <button type="button" class="btn small ghost close-menu" onClick={() => controller.setMenu(false)} aria-label="Close menu">
          Close
        </button>
      </div>
      <div class="sidebar-scroll">
        {collapsed && <Rail sandboxes={sandboxes} />}
        {sandboxes.length === 0 ? (
          <p class="muted pad full-only">No sandboxes are configured. Add a sandbox definition on the host.</p>
        ) : (
          <ul class="projects full-only">
            {sandboxes.map((sandbox) => (
              <Project key={sandbox.name} sandbox={sandbox} />
            ))}
          </ul>
        )}
        {errors.length > 0 && (
          <div class="pad project-errors full-only">
            <h3>Definitions with errors</h3>
            <ul>
              {errors.map((e) => (
                <li key={e.project}>
                  <strong class="mono">{e.project}</strong>: {e.error}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
      <MenuFoot collapsed={collapsed} />
    </nav>
  );
}

