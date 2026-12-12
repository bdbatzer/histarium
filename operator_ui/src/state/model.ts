import type { ConnectionState } from "../api/live";
import type {
  ApprovalRequest,
  CredentialNotice,
  OperatorStatus,
  RunSummary,
  SandboxSummary,
  SecurityEventEntry,
  SessionView,
  StopResult,
  SystemAlarm,
} from "../api/types";
import type { LinkState } from "../terminal/connection";
import type { EventsBarState } from "../ui/eventsbar";
import type { Player } from "../ui/player";
import type { ProviderDialog } from "../ui/provider";

export type Phase = "loading" | "enroll" | "login" | "app";
export type Tab = "terminals" | "files" | "commits" | "graph";
export type ThemeChoice = "system" | "light" | "dark";

export interface Notice {
  kind: "error" | "info";
  text: string;
  /** A host command that shows the details (the launcher's journal), shown under the text. */
  command?: string;
}

export interface StepUpPrompt {
  stage: "ask" | "working";
  error: string | null;
  /** What the assertion authorizes, as the server described it (e.g. "Resume alpha, frozen at ..."). */
  action: string;
}

/** Web Push in this browser (`ui/push.ts`): the browser can, the server is configured, this browser is subscribed. */
export interface PushState {
  supported: boolean;
  server: boolean;
  on: boolean;
}

export interface AppState {
  phase: Phase;
  status: OperatorStatus | null;
  authError: string | null;
  sandboxes: SandboxSummary[];
  projectErrors: { project: string; error: string }[];
  approvals: ApprovalRequest[];
  approvalNote: Record<string, string>; // request id -> outcome text (a decision the server did not apply)
  events: SecurityEventEntry[]; // newest first
  connection: ConnectionState;
  selected: string | null;
  tab: Tab;
  /** Sandbox -> the session shown in its terminal area (one at a time). */
  current: Record<string, string | null>;
  /** Mounted terminals ("sandbox/session"), most recently selected first (`state/sessions.ts`, MOUNTED_TERMINALS). */
  recent: string[];
  /** Sessions whose terminal saw the runner's `exited` frame before the server reported them ended. */
  endedLocally: Record<string, true>;
  /** Session id -> its terminal's connection state (for the toolbar's Attach). */
  links: Record<string, LinkState>;
  sidebarCollapsed: boolean; // desktop: the sandbox menu is a slim rail (the phone drawer ignores it)
  sessionListOpen: boolean; // desktop: the session list column is shown (collapsible)
  drawerOpen: boolean; // phone: the session list drawer is open
  harnessPickFor: string | null; // sandbox whose "New session" harness picker is open
  prefixArmed: boolean; // the prefix (Ctrl-Space) was pressed
  menuOpen: boolean;
  eventsOpen: boolean; // the "All events" dialog
  /** The security events panel: collapsed to one line, and the newest event seen (`ui/eventsbar.ts`). */
  eventsBar: EventsBarState;
  guideOpen: boolean;
  /** Phone key bar: Ctrl was tapped; the next typed letter goes as its control character. */
  ctrlArmed: boolean;
  notice: Notice | null;
  busy: Record<string, true>;
  lastStop: Record<string, StopResult>;
  theme: ThemeChoice;
  stepUp: StepUpPrompt | null;
  securityStopFor: string | null; // sandbox whose emergency-freeze dialog is open
  /** Sandbox -> its runs as the server listed them (loaded when its "Runs" menu is opened). */
  runs: Record<string, RunSummary[]>;
  runsOpen: Record<string, true>; // sandboxes whose "Runs" sub-menu is expanded
  /** A past run shown in the main area instead of the live run (no terminals; File changes, Commits). */
  selectedRun: string | null;
  /** The clock over the shown run (the selected sandbox's live run, or the selected past run); `ui/player.ts`. */
  player: Player | null;
  /** Providers that refused the control plane's credential (live frames); their harnesses' sessions show a notice. */
  credentialNotices: CredentialNotice[];
  /** Faults of the control plane itself (live frames), shown as red lines above everything until they clear. */
  systemAlarms: SystemAlarm[];
  /** The provider check and sign-in dialog (`ui/provider.ts`). */
  provider: ProviderDialog | null;
  push: PushState;
}

export const initialState = (
  theme: ThemeChoice,
  sessionListOpen = true,
  sidebarCollapsed = false,
  eventsBar: EventsBarState = { collapsed: true, seen: 0 },
): AppState => ({
  phase: "loading",
  status: null,
  authError: null,
  sandboxes: [],
  projectErrors: [],
  approvals: [],
  approvalNote: {},
  events: [],
  connection: "connecting",
  selected: null,
  tab: "terminals",
  current: {},
  recent: [],
  endedLocally: {},
  links: {},
  sidebarCollapsed,
  sessionListOpen,
  drawerOpen: false,
  harnessPickFor: null,
  prefixArmed: false,
  menuOpen: false,
  eventsOpen: false,
  eventsBar,
  guideOpen: false,
  ctrlArmed: false,
  notice: null,
  busy: {},
  lastStop: {},
  theme,
  stepUp: null,
  securityStopFor: null,
  push: { supported: false, server: false, on: false },
  runs: {},
  runsOpen: {},
  selectedRun: null,
  player: null,
  credentialNotices: [],
  systemAlarms: [],
  provider: null,
});

export function findSandbox(state: AppState, name: string | null): SandboxSummary | undefined {
  return name ? state.sandboxes.find((s) => s.name === name) : undefined;
}

export function findSession(state: AppState, sandbox: string, id: string): SessionView | undefined {
  return findSandbox(state, sandbox)?.sessions.find((s) => s.session_id === id);
}

export const isLive = (session: SessionView): boolean => session.process_state !== "exited";

/** Terminals show but take no input and no new session opens: the sandbox is frozen or its access not enabled. */
export const terminalsReadOnly = (sandbox: SandboxSummary): boolean => sandbox.access !== "enabled" || sandbox.state === "frozen";

/** New sessions need a running sandbox with access. */
export const canOpenSessions = (sandbox: SandboxSummary): boolean => sandbox.state === "running" && sandbox.access === "enabled";
