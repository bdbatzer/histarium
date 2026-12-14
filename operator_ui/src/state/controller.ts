import { ApiClient, ApiError, type StepUpChallenge } from "../api/client";
import { endpoints, type Api } from "../api/endpoints";
import { LiveStream } from "../api/live";
import { RunLiveStream } from "../api/runlive";
import type {
  ApprovalRequest,
  Harness,
  LiveUpdate,
  ModelProvider,
  ProviderStatus,
  OperatorStatus,
  SandboxSummary,
  SecurityEventEntry,
  SessionView,
  TimelineEntry,
} from "../api/types";
import { EVENTS_BAR_KEY, parseEventsBar, serializeEventsBar, toggleEventsBar } from "../ui/eventsbar";
import { advance, ended, newPlayer, type Player } from "../ui/player";
import { formatTime, harnessName } from "../ui/format";
import { BrowserPush, parseOpenTarget, subscriptionBody, type OpenTarget, type PushBrowser } from "../ui/push";
import {
  checkingDialog,
  PROVIDER_BY_HARNESS,
  providerLabel,
  SIGN_IN_POLL_MS,
  type PendingSession,
  type ProviderDialog,
} from "../ui/provider";
import { PrefixKeys, type PrefixCommand } from "../terminal/prefix";
import type { LinkState } from "../terminal/connection";
import { focusTerminal, terminalFor } from "../terminal/registry";
import * as passkeys from "../api/webauthn";
import { Store } from "./store";
import { canOpenSessions, initialState, terminalsReadOnly, type AppState, type Tab, type ThemeChoice } from "./model";
import { listedSessions, nextSelection, parseStoredSession, stepSelection, terminalKey, touchRecent } from "./sessions";

const THEME_KEY = "histarium.theme";
const SESSION_KEY = "histarium.session.v1";
const LIST_KEY = "histarium.sessionList";
const MENU_KEY = "histarium.menuCollapsed";
const EVENTS_KEPT = 500;

function readListOpen(): boolean {
  try {
    return localStorage.getItem(LIST_KEY) !== "closed";
  } catch {
    return true;
  }
}

function readEventsBar() {
  try {
    return parseEventsBar(localStorage.getItem(EVENTS_BAR_KEY));
  } catch {
    return parseEventsBar(null);
  }
}

function readMenuCollapsed(): boolean {
  try {
    return localStorage.getItem(MENU_KEY) === "collapsed";
  } catch {
    return false;
  }
}

export function readTheme(): ThemeChoice {
  try {
    const value = localStorage.getItem(THEME_KEY);
    if (value === "light" || value === "dark" || value === "system") return value;
  } catch {
    // storage unavailable: follow the system
  }
  return "system";
}

export function applyTheme(choice: ThemeChoice): void {
  if (choice === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = choice;
  try {
    localStorage.setItem(THEME_KEY, choice);
  } catch {
    // ignore
  }
}

/** Where the launcher's own account of a refusal is: its journal, on the host (Docker's words never leave it). */
export const LAUNCHER_JOURNAL = "sudo journalctl -u histarium-launcher";

export function describeError(error: unknown): string {
  if (error instanceof ApiError && error.launcher) return `${error.launcher.message} (${error.launcher.reason})`;
  if (error instanceof ApiError) return error.detail ? `${error.code}: ${error.detail}` : error.code;
  if (error instanceof Error) return error.message;
  return String(error);
}

/** Merge events into a newest-first list without duplicates (by seq). */
export function mergeEvents(current: SecurityEventEntry[], incoming: SecurityEventEntry[]): SecurityEventEntry[] {
  const bySeq = new Map<number, SecurityEventEntry>();
  for (const entry of [...current, ...incoming]) bySeq.set(entry.seq, entry);
  return [...bySeq.values()].sort((a, b) => b.seq - a.seq).slice(0, EVENTS_KEPT);
}

const NEW_DEVICE_WINDOW_MS = 24 * 60 * 60 * 1000;

/** Points out a passkey added in the last day, so one the operator did not add is noticed. */
export function newDeviceNotice(status: OperatorStatus | null, now: number): string | null {
  const device = status?.newest_device;
  if (!device) return null;
  const added = Date.parse(device.created_at);
  if (!Number.isFinite(added) || now - added > NEW_DEVICE_WINDOW_MS) return null;
  return `A passkey named "${device.label}" was added ${formatTime(device.created_at)}. If you did not add it, remove it and check the operator audit log.`;
}

export function upsertSession(sandbox: SandboxSummary, session: SessionView): SandboxSummary {
  const exists = sandbox.sessions.some((s) => s.session_id === session.session_id);
  const sessions = exists
    ? sandbox.sessions.map((s) => (s.session_id === session.session_id ? session : s))
    : [...sandbox.sessions, session];
  return { ...sandbox, sessions };
}

/**
 * Where a sandbox's selected session is kept in this browser: per control plane (its passkey RP ID, as Histarium has one
 * operator per control plane) and per sandbox. Only the session id is stored, nothing secret.
 */
export const sessionStorageKey = (operator: string, sandbox: string): string => `${SESSION_KEY}:${operator}:${sandbox}`;

export class Controller {
  readonly store: Store<AppState>;
  readonly client: ApiClient;
  readonly api: Api;
  readonly prefix: PrefixKeys;
  private live: LiveStream;
  private restored = new Set<string>(); // sandboxes whose stored selection was read
  private order: Record<string, string[]> = {}; // sandbox -> the list's last order (picks a neighbour on close)
  private closing = new Set<string>(); // sessions the operator closed: no "session ended" note for them
  private runLive: { runId: string; stream: RunLiveStream } | null = null;
  private runListeners = new Set<(entry: TimelineEntry) => void>();
  private ticker: ReturnType<typeof setInterval> | null = null;
  private lastTick = 0;
  private readonly push: PushBrowser;
  private pushListening = false;

  constructor(client?: ApiClient, push?: PushBrowser) {
    this.push = push ?? new BrowserPush();
    this.store = new Store(initialState(readTheme(), readListOpen(), readMenuCollapsed(), readEventsBar()));
    this.client = client ?? new ApiClient();
    this.client.hooks = {
      stepUp: (challenge) => this.promptStepUp(challenge),
      onUnauthenticated: () => this.sessionLost(),
    };
    this.api = endpoints(this.client);
    this.prefix = new PrefixKeys(
      (command) => this.prefixCommand(command),
      (armed) => this.store.set({ prefixArmed: armed }),
    );
    this.live = new LiveStream({
      onUpdate: (update) => this.applyLive(update),
      onState: (connection) => this.store.set({ connection }),
      onOpen: () => void this.refreshProjects(),
    });
  }

  // -- boot and authentication ------------------------------------------------------------

  async boot(): Promise<void> {
    applyTheme(this.store.get().theme);
    try {
      const status = await this.api.status();
      this.store.set({ status });
      if (status.authenticated) await this.enterApp();
      else this.store.set({ phase: status.enrolled ? "login" : "enroll" });
    } catch (error) {
      this.store.set({ phase: "login", authError: `Cannot reach the control plane: ${describeError(error)}` });
    }
  }

  private async enterApp(): Promise<void> {
    this.store.set({ phase: "app", authError: null });
    const notice = newDeviceNotice(this.store.get().status, Date.now());
    if (notice) this.notify("info", notice);
    this.live.start();
    await Promise.all([this.refreshProjects(), this.loadEvents(), this.loadApprovals()]);
    const target = typeof location === "undefined" ? null : parseOpenTarget(location.search);
    if (target) {
      history.replaceState(null, "", "/"); // a reload must not jump back to it
      this.openTarget(target);
    }
    void this.initPush();
  }

  // -- notifications (Web Push; ui/push.ts) -------------------------------------------------------

  /** Learn whether this browser can and does get notifications, and keep its subscription known to the server. */
  async initPush(): Promise<void> {
    if (!this.push.supported()) return;
    if (!this.pushListening) {
      this.pushListening = true;
      this.push.onOpen((target) => this.openTarget(target));
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") void this.push.clearShown();
      });
    }
    let on = false;
    let server = false;
    try {
      const status = await this.api.notifications();
      server = status.web_push;
      const current = await this.push.current();
      const key = status.public_key;
      if (current && server && key && this.push.matches(current, key)) {
        const body = subscriptionBody(current);
        if (body) {
          await this.api.subscribePush(body); // the server may have forgotten it (a state reset)
          on = true;
        }
      } else if (current) {
        await current.unsubscribe(); // made for another key, or the server no longer sends any
      }
    } catch {
      // stays off; Settings offers to turn it on again
    }
    this.store.set({ push: { supported: true, server, on } });
    void this.push.clearShown();
  }

  setPush(on: boolean): Promise<void> {
    return this.run("push", `Could not turn notifications ${on ? "on" : "off"}`, async () => {
      if (on) {
        const status = await this.api.notifications();
        if (!status.web_push || !status.public_key) throw new Error("Web Push is not configured on this server");
        const body = subscriptionBody(await this.push.subscribe(status.public_key));
        if (!body) throw new Error("the browser returned a subscription without keys");
        await this.api.subscribePush(body);
      } else {
        const current = await this.push.current();
        if (current) {
          await this.api.unsubscribePush(current.endpoint);
          await current.unsubscribe();
        }
      }
      this.store.set((s) => ({ push: { ...s.push, on } }));
      this.notify("info", `Notifications are ${on ? "on" : "off"} for this device.`);
    });
  }

  async testPush(): Promise<void> {
    try {
      await this.api.testPush();
    } catch (error) {
      this.notify("error", `The test notification was not sent: ${describeError(error)}`);
    }
  }

  /** What a tapped notification opens: the sandbox's Terminals, with the session when it is still open. */
  openTarget(target: OpenTarget): void {
    if (!this.store.get().sandboxes.some((x) => x.name === target.sandbox)) return;
    this.select(target.sandbox);
    this.store.set({ tab: "terminals" });
    if (target.session) this.selectSession(target.sandbox, target.session);
  }

  async signIn(): Promise<void> {
    this.store.set({ authError: null });
    try {
      const status = await passkeys.login(this.client);
      this.store.set({ status });
      await this.enterApp();
    } catch (error) {
      this.store.set({ authError: `Sign-in failed: ${describeError(error)}` });
    }
  }

  async enroll(code: string, label: string): Promise<void> {
    this.store.set({ authError: null });
    try {
      const status = await passkeys.enroll(this.client, code.trim(), label.trim());
      this.store.set({ status });
      await this.enterApp();
    } catch (error) {
      this.store.set({ authError: `Enrollment failed: ${describeError(error)}` });
    }
  }

  showEnroll(): void {
    this.store.set({ phase: "enroll", authError: null });
  }

  showLogin(): void {
    this.store.set({ phase: "login", authError: null });
  }

  async signOut(): Promise<void> {
    try {
      await this.api.logout();
    } catch (error) {
      this.notify("error", `Sign-out failed: ${describeError(error)}`);
      return;
    }
    this.sessionLost();
  }

  private sessionLost(): void {
    this.live.stop();
    this.store.set((s) => ({
      phase: s.phase === "app" ? "login" : s.phase,
      sandboxes: [],
      approvals: [],
      events: [],
      current: {},
      recent: [],
      endedLocally: {},
      links: {},
      harnessPickFor: null,
      drawerOpen: false,
      selected: null,
      selectedRun: null,
      runs: {},
      busy: {},
      authError: s.phase === "app" ? "You are signed out." : s.authError,
    }));
    this.syncPlayer(); // no run shown: stops the clock and the run stream
    this.restored.clear();
    this.order = {};
  }

  // -- step-up -----------------------------------------------------------------------------

  // Each prompt authorizes one action: the server bound its challenge to that action and its parameters.
  private stepUpResolve: ((credential: unknown | null) => void) | null = null;
  private stepUpChallenge: StepUpChallenge | null = null;

  private promptStepUp(challenge: StepUpChallenge): Promise<unknown | null> {
    return new Promise((resolve) => {
      this.stepUpResolve = resolve;
      this.stepUpChallenge = challenge;
      this.store.set({ stepUp: { stage: "ask", error: null, action: challenge.action } });
    });
  }

  async confirmStepUp(): Promise<void> {
    const challenge = this.stepUpChallenge;
    if (!challenge) return;
    this.store.set({ stepUp: { stage: "working", error: null, action: challenge.action } });
    let credential: unknown;
    try {
      credential = await passkeys.stepUpAssertion(challenge.options);
    } catch (error) {
      this.store.set({ stepUp: { stage: "ask", error: `Confirmation failed: ${describeError(error)}`, action: challenge.action } });
      return;
    }
    this.store.set({ stepUp: null });
    this.stepUpResolve?.(credential);
    this.stepUpResolve = null;
    this.stepUpChallenge = null;
  }

  cancelStepUp(): void {
    this.store.set({ stepUp: null });
    this.stepUpResolve?.(null);
    this.stepUpResolve = null;
    this.stepUpChallenge = null;
  }

  // -- loading ----------------------------------------------------------------------------------

  async refreshProjects(): Promise<void> {
    try {
      const list = await this.api.projects();
      this.store.set((s) => ({
        sandboxes: list.sandboxes,
        projectErrors: list.errors,
        selected: s.selected && list.sandboxes.some((x) => x.name === s.selected) ? s.selected : (list.sandboxes[0]?.name ?? null),
      }));
      for (const sandbox of list.sandboxes) this.reconcileSessions(sandbox);
      this.mountCurrent();
      const selected = this.store.get().selected;
      if (selected) void this.loadRuns(selected); // the selected sandbox's live run drives the player
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) {
        this.notify("error", `Could not load projects: ${describeError(error)}`);
      }
    }
  }

  async loadEvents(): Promise<void> {
    try {
      const page = await this.api.events({ limit: 50 });
      this.store.set((s) => ({ events: mergeEvents(s.events, page.events) }));
    } catch {
      // the strip stays empty; live frames still arrive
    }
  }

  async loadApprovals(): Promise<void> {
    try {
      this.store.set({ approvals: await this.api.approvals() });
    } catch {
      // the live stream re-sends the pending list on connect
    }
  }

  // -- selection ---------------------------------------------------------------------------------

  select(name: string): void {
    const s = this.store.get();
    const keepTab = s.selected === name && s.selectedRun === null ? s.tab : "terminals";
    this.store.set({ selected: name, menuOpen: false, tab: keepTab, harnessPickFor: null, selectedRun: null });
    this.mountCurrent();
    this.syncPlayer();
    void this.loadRuns(name); // the live run drives the player
  }

  // -- runs and the player (replay): the menu lists runs; the player is a clock over the shown one -------------

  toggleRuns(name: string, open: boolean): void {
    this.store.set((s) => {
      const runsOpen = { ...s.runsOpen };
      if (open) runsOpen[name] = true;
      else delete runsOpen[name];
      return { runsOpen };
    });
    if (open) void this.loadRuns(name);
  }

  async loadRuns(name: string): Promise<void> {
    try {
      const list = await this.api.runs(name);
      this.store.set((s) => {
        const selectedRun = s.selected === name && s.selectedRun && !list.runs.some((r) => r.run_id === s.selectedRun)
          ? null
          : s.selectedRun;
        return { runs: { ...s.runs, [name]: list.runs }, selectedRun };
      });
      this.syncPlayer();
    } catch (error) {
      this.notify("error", `Could not load the runs of ${name}: ${describeError(error)}`);
    }
  }

  /** The live run is the sandbox itself (its terminals); a past run shows its File changes, Commits and agent graph. */
  selectRun(name: string, runId: string, live: boolean): void {
    this.select(name);
    if (!live) {
      const tab = this.store.get().tab;
      this.store.set({ selectedRun: runId, tab: tab === "terminals" ? "files" : tab });
      this.syncPlayer();
    }
  }

  /** Apply a player transition (`ui/player.ts`) to the shown run's clock. */
  player(change: (p: Player) => Player): void {
    const p = this.store.get().player;
    if (p) this.store.set({ player: change(p) });
  }

  /** New entries of the live run (from its SSE stream). Returns the unsubscribe function. */
  onRunEntry(listener: (entry: TimelineEntry) => void): () => void {
    this.runListeners.add(listener);
    return () => this.runListeners.delete(listener);
  }

  /** Make the player and the live stream match the shown run: the selected past run, else the live one. */
  private syncPlayer(): void {
    const s = this.store.get();
    const runs = s.selected ? (s.runs[s.selected] ?? []) : [];
    const target = s.selectedRun ? runs.find((r) => r.run_id === s.selectedRun) : runs.find((r) => r.status === "live");
    const current = s.player;
    let player: Player | null = null;
    if (target) {
      if (current && current.runId === target.run_id) {
        player = current.live && target.status === "ended" ? ended(current, target) : current;
      } else {
        player = newPlayer(target, Date.now());
      }
    }
    if (player !== current) this.store.set({ player });
    const liveId = target && target.status === "live" && s.selected ? target.run_id : null;
    if (this.runLive && this.runLive.runId !== liveId) {
      this.runLive.stream.stop();
      this.runLive = null;
    }
    if (liveId && !this.runLive && target && s.selected) {
      const url = `/api/sandboxes/${encodeURIComponent(s.selected)}/runs/${encodeURIComponent(liveId)}/live`;
      const stream = new RunLiveStream(url, target.last_seq, (entry) => {
        for (const listener of [...this.runListeners]) listener(entry);
      });
      this.runLive = { runId: liveId, stream };
    }
    if (player && !this.ticker) {
      this.lastTick = Date.now();
      this.ticker = setInterval(() => this.tick(), 250);
    } else if (!player && this.ticker) {
      clearInterval(this.ticker);
      this.ticker = null;
    }
  }

  private tick(): void {
    const now = Date.now();
    const elapsed = now - this.lastTick;
    this.lastTick = now;
    const p = this.store.get().player;
    if (!p) return;
    const next = advance(p, now, elapsed);
    if (next !== p) this.store.set({ player: next });
  }

  /** Deleting cannot be undone: the server asks for a passkey bound to this run (the client's step-up flow). */
  deleteRun(name: string, runId: string): Promise<void> {
    return this.run(`delete-run:${runId}`, "Delete failed", async () => {
      await this.api.deleteRun(name, runId);
      if (this.store.get().selectedRun === runId) this.store.set({ selectedRun: null });
      await this.loadRuns(name);
    });
  }

  setTab(tab: Tab): void {
    if (tab === "terminals" && this.store.get().selectedRun) return; // a past run has no terminals
    this.store.set({ tab });
  }

  setMenu(open: boolean): void {
    this.store.set({ menuOpen: open });
  }

  setEventsOpen(open: boolean): void {
    this.store.set({ eventsOpen: open });
  }

  /** Collapse the security events panel to its one-line bar, or expand it; remembered per browser. */
  setEventsCollapsed(collapsed: boolean): void {
    const s = this.store.get();
    const eventsBar = toggleEventsBar(s.eventsBar, collapsed, s.events);
    this.store.set({ eventsBar });
    try {
      localStorage.setItem(EVENTS_BAR_KEY, serializeEventsBar(eventsBar));
    } catch {
      // storage unavailable: it lasts until reload
    }
  }

  setGuide(open: boolean): void {
    this.store.set({ guideOpen: open, menuOpen: false });
  }

  /** The phone key bar's one-shot Ctrl. */
  setCtrlArmed(armed: boolean): void {
    if (this.store.get().ctrlArmed !== armed) this.store.set({ ctrlArmed: armed });
  }

  setTheme(theme: ThemeChoice): void {
    applyTheme(theme);
    this.store.set({ theme });
  }

  dismissNotice(): void {
    this.store.set({ notice: null });
  }

  openSecurityStop(name: string | null): void {
    this.store.set({ securityStopFor: name });
  }

  notify(kind: "error" | "info", text: string, command?: string): void {
    this.store.set({ notice: command ? { kind, text, command } : { kind, text } });
  }

  // -- the single-session view ------------------------------------------------------------------

  /** The listed (live) sessions of a sandbox, newest first. */
  listed(name: string): string[] {
    const sandbox = this.store.get().sandboxes.find((s) => s.name === name);
    return sandbox ? listedSessions(sandbox, this.store.get().endedLocally).map((s) => s.session_id) : [];
  }

  currentOf(name: string): string | null {
    return this.store.get().current[name] ?? null;
  }

  private storageKey(name: string): string {
    return sessionStorageKey(this.store.get().status?.rp_id ?? "local", name);
  }

  private storedSession(name: string): string | null {
    try {
      return parseStoredSession(localStorage.getItem(this.storageKey(name)));
    } catch {
      return null;
    }
  }

  private setCurrent(name: string, id: string | null): void {
    if (this.currentOf(name) !== id || !(name in this.store.get().current)) {
      this.store.set((s) => ({ current: { ...s.current, [name]: id } }));
    }
    try {
      if (id === null) localStorage.removeItem(this.storageKey(name));
      else localStorage.setItem(this.storageKey(name), id);
    } catch {
      // storage unavailable: the selection lasts until reload
    }
  }

  /** The selected sandbox's shown session gets (or keeps) a mounted terminal; ended ones are unmounted. */
  private mountCurrent(): void {
    const state = this.store.get();
    const live = new Set(state.sandboxes.flatMap((sb) => this.listed(sb.name).map((id) => terminalKey(sb.name, id))));
    let recent = state.recent.filter((key) => live.has(key));
    const name = state.selected;
    const id = name ? this.currentOf(name) : null;
    if (name && id) recent = touchRecent(recent, terminalKey(name, id));
    if (recent.join() !== state.recent.join()) this.store.set({ recent });
  }

  /**
   * Keep the selection in step with the server's session list, the source of truth for what is live. The first time
   * a sandbox is seen its stored selection is restored if that session is still live (it reattaches and the runner
   * replays the scrollback). A selected session that ended is replaced by its neighbour in the list; with nothing
   * selected, the newest live session is shown (also one opened from another browser).
   */
  private reconcileSessions(sandbox: SandboxSummary): void {
    const name = sandbox.name;
    const listed = this.listed(name);
    const previous = this.order[name] ?? [];
    let current = this.currentOf(name);
    if (!this.restored.has(name)) {
      this.restored.add(name);
      const stored = this.storedSession(name);
      if (stored && listed.includes(stored)) current = stored;
    } else {
      const gone = previous.filter((id) => !listed.includes(id));
      for (const id of gone) this.noteSessionEnded(sandbox, id, null);
    }
    this.order[name] = listed;
    this.setCurrent(name, nextSelection(listed, current, previous));
  }

  /** Show a session (from the list, a shortcut or a new session); `takeKeyboard` focuses its terminal. */
  selectSession(name: string, id: string, takeKeyboard = true): void {
    if (!this.listed(name).includes(id)) return;
    this.setCurrent(name, id);
    this.store.set({ drawerOpen: false });
    this.mountCurrent();
    if (takeKeyboard) focusTerminal(id);
  }

  /** The agent graph's "Open terminal" (live run only): the Terminals tab with that open session shown. */
  openTerminal(name: string, id: string): void {
    if (this.store.get().selectedRun !== null || !this.listed(name).includes(id)) return;
    this.store.set({ tab: "terminals" });
    this.selectSession(name, id);
  }

  /** The previous (-1) or next (1) session in the list. */
  stepSession(name: string, step: 1 | -1): void {
    const target = stepSelection(this.listed(name), this.currentOf(name), step);
    if (target) this.selectSession(name, target);
  }

  setSessionList(open: boolean): void {
    this.store.set({ sessionListOpen: open });
    try {
      localStorage.setItem(LIST_KEY, open ? "open" : "closed");
    } catch {
      // ignore
    }
  }

  setSidebarCollapsed(collapsed: boolean): void {
    this.store.set({ sidebarCollapsed: collapsed });
    try {
      localStorage.setItem(MENU_KEY, collapsed ? "collapsed" : "expanded");
    } catch {
      // ignore
    }
  }

  setDrawer(open: boolean): void {
    this.store.set({ drawerOpen: open });
  }

  /** "New session": opens one at once when the sandbox has one harness; otherwise shows the harness picker. */
  requestNewSession(name: string): void {
    const sandbox = this.store.get().sandboxes.find((s) => s.name === name);
    if (!sandbox) return;
    if (!canOpenSessions(sandbox)) {
      this.notify("info", "New sessions need a running sandbox with access.");
      return;
    }
    const [only] = sandbox.harnesses;
    if (sandbox.harnesses.length === 1 && only) void this.newSession(name, only);
    else this.store.set({ harnessPickFor: name, sessionListOpen: true });
  }

  closeHarnessPicker(): void {
    this.store.set({ harnessPickFor: null });
  }

  /** A terminal reports its connection state (the toolbar's Attach needs a live one). */
  setLink(id: string, state: LinkState): void {
    if (this.store.get().links[id] !== state) this.store.set((s) => ({ links: { ...s.links, [id]: state } }));
  }

  /** The terminal saw the runner's `exited` frame: the session leaves the list at once. */
  sessionExited(name: string, sessionId: string, detail: string): void {
    if (this.store.get().endedLocally[sessionId]) return;
    this.store.set((s) => ({ endedLocally: { ...s.endedLocally, [sessionId]: true } }));
    const sandbox = this.store.get().sandboxes.find((s) => s.name === name);
    if (sandbox) {
      this.noteSessionEnded(sandbox, sessionId, detail);
      this.order[name] = this.order[name] ?? [];
      const listed = this.listed(name);
      this.setCurrent(name, nextSelection(listed, this.currentOf(name), this.order[name]));
      this.order[name] = listed;
      this.mountCurrent();
    }
  }

  private noteSessionEnded(sandbox: SandboxSummary, sessionId: string, detail: string | null): void {
    if (this.closing.has(sessionId)) return; // the operator closed it
    const session = sandbox.sessions.find((s) => s.session_id === sessionId);
    const why = detail ?? (session?.exit_code != null ? `The harness exited with code ${session.exit_code}.` : "The session ended.");
    this.notify("info", `${session ? harnessName(session.harness) : "A"} session ended: ${why}`);
  }

  private prefixCommand(command: PrefixCommand): void {
    const name = this.store.get().selected;
    const sandbox = this.store.get().sandboxes.find((s) => s.name === name);
    if (!name || !sandbox) return;
    const current = this.currentOf(name);
    switch (command.kind) {
      case "step":
        this.store.set({ tab: "terminals" });
        this.stepSession(name, command.step);
        return;
      case "literal":
        if (current && !terminalsReadOnly(sandbox)) terminalFor(current)?.sendText("\x00");
        return;
      case "new":
        this.store.set({ tab: "terminals" });
        this.requestNewSession(name);
        return;
    }
  }

  // -- actions (state changes only from the API's answer) ---------------------------------------

  private replaceSandbox(summary: SandboxSummary): void {
    const before = this.store.get().sandboxes.find((x) => x.name === summary.name);
    const shown = this.store.get().runsOpen[summary.name] || this.store.get().selected === summary.name;
    if (shown && before && before.state !== summary.state) {
      void this.loadRuns(summary.name); // a start or shut down begins or ends a run
    }
    this.store.set((s) => ({
      sandboxes: s.sandboxes.some((x) => x.name === summary.name)
        ? s.sandboxes.map((x) => (x.name === summary.name ? summary : x))
        : [...s.sandboxes, summary],
    }));
    this.reconcileSessions(summary);
    this.mountCurrent();
  }

  private async run(key: string, label: string, work: () => Promise<void>): Promise<void> {
    if (this.store.get().busy[key]) return;
    this.store.set((s) => ({ busy: { ...s.busy, [key]: true } }));
    try {
      await work();
    } catch (error) {
      const launcher = error instanceof ApiError && error.launcher !== null;
      this.notify("error", `${label}: ${describeError(error)}`, launcher ? LAUNCHER_JOURNAL : undefined);
    } finally {
      this.store.set((s) => {
        const busy = { ...s.busy };
        delete busy[key];
        return { busy };
      });
    }
  }

  isBusy(key: string): boolean {
    return Boolean(this.store.get().busy[key]);
  }

  startSandbox(name: string): Promise<void> {
    return this.run(`start:${name}`, "Start failed", async () => {
      this.replaceSandbox(await this.api.start(name));
    });
  }

  /** Shut down. After an emergency freeze this destroys the frozen container; the server asks for a step-up. */
  stopSandbox(name: string): Promise<void> {
    return this.run(`stop:${name}`, "Shut down failed", async () => {
      const result = await this.api.stop(name);
      this.store.set((s) => ({ lastStop: { ...s.lastStop, [name]: result } }));
      this.replaceSandbox(await this.api.sandbox(name));
    });
  }

  /** Emergency freeze: suspend all access, then freeze. */
  securityStop(name: string): Promise<void> {
    return this.run(`security-stop:${name}`, "Emergency freeze failed", async () => {
      const result = await this.api.securityStop(name);
      this.store.set((s) => ({ lastStop: { ...s.lastStop, [name]: result }, securityStopFor: null }));
      try {
        this.replaceSandbox(await this.api.sandbox(name));
      } catch {
        // the stop result is already shown; the live stream will bring the new state
      }
    });
  }

  /** Resume a frozen sandbox: the same processes and sessions continue (the server asks for a passkey first). */
  resume(name: string): Promise<void> {
    return this.run(`resume:${name}`, "Resume failed", async () => {
      this.replaceSandbox(await this.api.resume(name));
    });
  }

  /** Continue a run held at its budget by one more budget (the server asks for a passkey first). */
  continueBudget(name: string): Promise<void> {
    return this.run(`budget:${name}`, "Continue failed", async () => {
      this.replaceSandbox(await this.api.continueBudget(name));
    });
  }

  /**
   * "New session": first ask the control plane whether the harness's provider works (`ok`, `needs_sign_in`,
   * `unreachable`); only `ok` opens the session at once. Otherwise the provider dialog explains or signs in, and a
   * successful sign-in opens the session afterwards.
   */
  newSession(name: string, harness: Harness): Promise<void> {
    this.store.set({ harnessPickFor: null });
    return this.run(`session:${name}`, "Could not open a session", async () => {
      const provider = PROVIDER_BY_HARNESS[harness];
      const status = await this.api.providerStatus(provider);
      if (status.state === "ok") await this.openSessionNow({ sandbox: name, harness });
      else this.showProblem({ ...checkingDialog(provider, { sandbox: name, harness }) }, status);
    });
  }

  private async openSessionNow({ sandbox: name, harness }: PendingSession): Promise<void> {
    const view = await this.api.openSession(name, harness, 120, 40);
    const current = this.store.get().sandboxes.find((s) => s.name === name);
    if (current) this.replaceSandbox(upsertSession(current, view));
    this.store.set({ selected: name, tab: "terminals", menuOpen: false });
    this.selectSession(name, view.session_id);
  }

  // -- provider check and sign-in ---------------------------------------------------------------

  private signInTimer: ReturnType<typeof setTimeout> | null = null;

  private setProvider(change: Partial<ProviderDialog>): void {
    this.store.set((s) => (s.provider ? { provider: { ...s.provider, ...change } } : {}));
  }

  private showProblem(dialog: ProviderDialog, status: ProviderStatus): void {
    this.store.set({ provider: { ...dialog, stage: "problem", status, flow: null, progress: null } });
  }

  /** A session's credential notice: check the provider again and offer the sign-in (the same dialog). */
  async openProviderDialog(provider: ModelProvider): Promise<void> {
    this.store.set({ provider: checkingDialog(provider, null) });
    try {
      const status = await this.api.providerStatus(provider);
      if (this.store.get().provider?.provider !== provider) return;
      if (status.state === "ok") {
        this.closeProviderDialog();
        this.notify("info", `${providerLabel(provider)} works again.`);
      } else this.showProblem(this.store.get().provider ?? checkingDialog(provider, null), status);
    } catch (error) {
      this.closeProviderDialog();
      this.notify("error", `Provider check failed: ${describeError(error)}`);
    }
  }

  /** Start the provider's sign-in inside the control plane (the server asks for a passkey first). */
  startSignIn(): Promise<void> {
    const dialog = this.store.get().provider;
    if (!dialog) return Promise.resolve();
    return this.run(`sign-in:${dialog.provider}`, "Sign-in failed", async () => {
      const flow = await this.api.startSignIn(dialog.provider);
      if (this.store.get().provider?.provider !== dialog.provider) return;
      this.setProvider({ stage: "signing_in", flow, progress: null, error: null });
      if (flow.kind === "device_code") this.pollSignIn(flow.provider, flow.flow_id);
    });
  }

  private pollSignIn(provider: ModelProvider, flowId: string): void {
    this.signInTimer = setTimeout(async () => {
      this.signInTimer = null;
      const dialog = this.store.get().provider;
      if (dialog?.flow?.flow_id !== flowId) return; // closed or replaced
      try {
        const progress = await this.api.signInProgress(provider, flowId);
        if (this.store.get().provider?.flow?.flow_id !== flowId) return;
        if (progress.state === "pending") this.pollSignIn(provider, flowId);
        else await this.signInFinished(progress.state === "succeeded", progress.error ?? progress.state);
      } catch (error) {
        await this.signInFinished(false, describeError(error));
      }
    }, SIGN_IN_POLL_MS);
  }

  /** Submit the code the provider's page showed (Anthropic: `<code>#<state>`). */
  submitSignInCode(code: string): Promise<void> {
    const dialog = this.store.get().provider;
    const flow = dialog?.flow;
    if (!dialog || !flow) return Promise.resolve();
    return this.run(`sign-in-code:${flow.flow_id}`, "Sign-in failed", async () => {
      const progress = await this.api.submitSignInCode(flow.provider, flow.flow_id, code);
      if (this.store.get().provider?.flow?.flow_id !== flow.flow_id) return;
      if (progress.state !== "pending") await this.signInFinished(progress.state === "succeeded", progress.error ?? progress.state);
    });
  }

  private async signInFinished(succeeded: boolean, error: string): Promise<void> {
    const dialog = this.store.get().provider;
    if (!dialog) return;
    if (!succeeded) {
      this.setProvider({ stage: "problem", flow: null, error: `The sign-in did not finish: ${error}` });
      return;
    }
    this.closeProviderDialog();
    const then = dialog.then;
    if (then) await this.run(`session:${then.sandbox}`, "Could not open a session", () => this.openSessionNow(then));
    else this.notify("info", `Signed in to ${providerLabel(dialog.provider)}.`);
  }

  closeProviderDialog(): void {
    if (this.signInTimer) clearTimeout(this.signInTimer);
    this.signInTimer = null;
    this.store.set({ provider: null });
  }

  interrupt(name: string, id: string): Promise<void> {
    return this.run(`interrupt:${id}`, "Interrupt failed", async () => {
      await this.api.interrupt(name, id);
    });
  }

  /** Close (the only way to end a session here): stop it; it leaves the list when the server reports it ended. */
  closeSession(name: string, id: string): Promise<void> {
    this.closing.add(id);
    return this.run(`close:${id}`, "Close failed", async () => {
      const view = await this.api.stopSession(name, id);
      const current = this.store.get().sandboxes.find((s) => s.name === name);
      if (current) this.replaceSandbox(upsertSession(current, view));
    });
  }

  decide(request: ApprovalRequest, verdict: "approve" | "deny"): Promise<void> {
    return this.run(`approval:${request.request_id}`, "Decision failed", async () => {
      const result = await this.api.decide(request, verdict);
      if (result.outcome !== "applied") {
        this.store.set((s) => ({
          approvalNote: { ...s.approvalNote, [request.request_id]: `Not applied: ${result.outcome.replace(/_/g, " ")}` },
        }));
      }
      await this.loadApprovals(); // the pending list is the authority, not our click
    });
  }

  // -- live updates ---------------------------------------------------------------------------

  applyLive(update: LiveUpdate): void {
    switch (update.type) {
      case "security_event":
        this.store.set((s) => ({ events: mergeEvents(s.events, [{ seq: update.seq, event: update.event }]) }));
        break;
      case "hook_event": {
        const view = update.session;
        if (view) {
          const sandbox = this.store.get().sandboxes.find((s) => s.name === view.sandbox);
          if (sandbox) this.replaceSandbox(upsertSession(sandbox, view));
        }
        break;
      }
      case "sandbox":
        this.replaceSandbox(update.sandbox);
        break;
      case "approvals":
        this.store.set({ approvals: update.pending });
        break;
      case "credential_notices":
        this.store.set({ credentialNotices: update.notices });
        break;
      case "system_alarms":
        this.store.set({ systemAlarms: update.alarms });
        break;
    }
  }

  stop(): void {
    this.live.stop();
  }
}

