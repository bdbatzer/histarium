import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import type { SandboxSummary, SessionView } from "../api/types";
import { describeError } from "../state/controller";
import { canOpenSessions, terminalsReadOnly } from "../state/model";
import { listedSessions, sessionTitle, statusDot } from "../state/sessions";
import { PREFIX_LABEL } from "../terminal/prefix";
import type { KeyName } from "../terminal/registry";
import { terminalFor } from "../terminal/registry";
import { TerminalPane } from "../terminal/TerminalPane";
import { harnessName, sessionStatusText } from "../ui/format";
import { hasContainer } from "../ui/header";
import { HarnessIcon, ListIcon, MoreIcon } from "../ui/icons";
import { noticeFor, noticeText } from "../ui/provider";
import { MenuButton } from "../ui/Menu";
import { useSoftKeyboard } from "../ui/viewport";
import { useApp, useController } from "../ui/context";

const KEYS: { key: KeyName; label: string; aria: string }[] = [
  { key: "esc", label: "Esc", aria: "Escape" },
  { key: "tab", label: "Tab", aria: "Tab" },
  { key: "up", label: "↑", aria: "Arrow up" },
  { key: "down", label: "↓", aria: "Arrow down" },
  { key: "send", label: "Send ⏎", aria: "Send (Enter)" },
];

const RESUME_HINT = "Use /resume inside Claude Code to continue an earlier conversation.";
const ATTACH_MAX = 50 * 1024 * 1024;

/** Keep the keyboard focus (and so the phone keyboard) on the terminal while a key bar button is pressed. */
const keepFocus = (event: Event) => event.preventDefault();

/**
 * Phone only, and only while the on-screen keyboard is open: the keys it lacks, right above it. The keyboard's own
 * return key types a newline in the prompt (`terminal/phonekeys.ts`); Send ⏎ sends Enter. Ctrl is one-shot: the next
 * typed letter goes as its control character.
 */
function KeyBar({ sessionId }: { sessionId: string }) {
  const controller = useController();
  const ctrl = useApp((s) => s.ctrlArmed);
  return (
    <div class="keybar" role="group" aria-label="Terminal keys">
      {KEYS.map(({ key, label, aria }) => (
        <button
          key={key}
          type="button"
          tabIndex={-1}
          class={`btn key${key === "send" ? " primary send" : ""}`}
          aria-label={aria}
          onPointerDown={keepFocus}
          onMouseDown={keepFocus}
          onClick={() => {
            terminalFor(sessionId)?.sendKey(key);
            controller.setCtrlArmed(false);
          }}
        >
          {label}
        </button>
      ))}
      <button
        type="button"
        tabIndex={-1}
        class={`btn key${ctrl ? " armed" : ""}`}
        aria-label="Control (applies to the next letter)"
        aria-pressed={ctrl}
        onPointerDown={keepFocus}
        onMouseDown={keepFocus}
        onClick={() => controller.setCtrlArmed(!ctrl)}
      >
        Ctrl
      </button>
    </div>
  );
}

export function usePhone(): boolean {
  const query = "(max-width: 600px)";
  const [phone, setPhone] = useState(() => typeof matchMedia === "function" && matchMedia(query).matches);
  useEffect(() => {
    if (typeof matchMedia !== "function") return;
    const media = matchMedia(query);
    const update = () => setPhone(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  return phone;
}

function StatusDot({ session }: { session: SessionView }) {
  return <span class={`dot dot-${statusDot(session)}`} aria-hidden="true" title={sessionStatusText(session)} />;
}

/** "+ New session", with the harness picker when the sandbox has more than one harness. */
function NewSession({ sandbox }: { sandbox: SandboxSummary }) {
  const controller = useController();
  const picking = useApp((s) => s.harnessPickFor === sandbox.name);
  const busy = useApp((s) => Boolean(s.busy[`session:${sandbox.name}`]));
  const picker = useRef<HTMLDivElement>(null);
  const can = canOpenSessions(sandbox);
  useLayoutEffect(() => {
    if (picking) picker.current?.querySelector("button")?.focus();
  }, [picking]);
  return (
    <div class="new-session">
      <button
        type="button"
        class="btn small primary new-btn"
        disabled={!can || busy}
        aria-expanded={sandbox.harnesses.length > 1 ? picking : undefined}
        title={can ? `Or ${PREFIX_LABEL}, then c` : "Needs a running sandbox with access"}
        onClick={() => (picking ? controller.closeHarnessPicker() : controller.requestNewSession(sandbox.name))}
      >
        {busy ? "Opening…" : "+ New session"}
      </button>
      {picking && can && (
        <div
          ref={picker}
          class="harness-pick"
          role="group"
          aria-label="Choose a harness"
          onKeyDown={(event) => {
            if (event.key === "Escape") controller.closeHarnessPicker();
          }}
        >
          {sandbox.harnesses.map((h) => (
            <button key={h} type="button" class="btn small" disabled={busy} onClick={() => void controller.newSession(sandbox.name, h)}>
              <HarnessIcon harness={h} />
              {harnessName(h)}
            </button>
          ))}
          <button type="button" class="btn small ghost" onClick={() => controller.closeHarnessPicker()}>
            Cancel
          </button>
        </div>
      )}
    </div>
  );
}

/**
 * The session list: live sessions only, newest first, one row each (harness icon, last prompt on one line, status
 * dot). Selecting a row shows that session. Arrow keys, Home and End move between rows; Enter selects.
 */
function SessionList({ sandbox, phone }: { sandbox: SandboxSummary; phone: boolean }) {
  const controller = useController();
  const endedLocally = useApp((s) => s.endedLocally);
  const current = useApp((s) => s.current[sandbox.name] ?? null);
  const armed = useApp((s) => s.prefixArmed);
  const notices = useApp((s) => s.credentialNotices);
  const open = useApp((s) => (phone ? s.drawerOpen : s.sessionListOpen));
  const list = useRef<HTMLUListElement>(null);
  const sessions = listedSessions(sandbox, endedLocally);
  const focusable = sessions.some((s) => s.session_id === current) ? current : (sessions[0]?.session_id ?? null);

  // The phone drawer takes the focus when it opens, on the shown session's row; Escape closes it.
  useLayoutEffect(() => {
    if (!phone || !open) return;
    list.current?.querySelector<HTMLButtonElement>("button[tabindex='0']")?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopPropagation(); // not a key for the terminal behind the drawer
      controller.setDrawer(false);
      document.querySelector<HTMLButtonElement>(".drawer-btn")?.focus();
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [phone, open]);

  const move = (event: KeyboardEvent) => {
    if (controller.prefix.isArmed) return; // Ctrl-Space then an arrow: the shortcut, handled on the window
    const rows = [...(list.current?.querySelectorAll<HTMLButtonElement>("button.session-row") ?? [])];
    const at = rows.indexOf(document.activeElement as HTMLButtonElement);
    let next = -1;
    if (event.key === "ArrowDown") next = Math.min(rows.length - 1, at + 1);
    else if (event.key === "ArrowUp") next = Math.max(0, at - 1);
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = rows.length - 1;
    if (next < 0 || at < 0) return;
    event.preventDefault();
    rows[next]?.focus();
  };

  return (
    <aside class={`session-list${phone ? " drawer" : ""}`} hidden={!open} aria-label="Sessions">
      <NewSession sandbox={sandbox} />
      {sessions.length === 0 ? (
        <p class="list-empty muted">No open sessions.</p>
      ) : (
        <ul ref={list} class="session-rows" aria-label="Open sessions" onKeyDown={move}>
          {sessions.map((session) => {
            const selected = session.session_id === current;
            const title = sessionTitle(session);
            const notice = noticeFor(notices, session.harness);
            return (
              <li key={session.session_id}>
                <button
                  type="button"
                  class={`session-row${selected ? " selected" : ""}`}
                  aria-current={selected ? "true" : undefined}
                  tabIndex={session.session_id === focusable ? 0 : -1}
                  title={title}
                  aria-label={`${harnessName(session.harness)}: ${title}. ${sessionStatusText(session)}${notice ? `. ${noticeText(notice)}` : ""}`}
                  onClick={() => controller.selectSession(sandbox.name, session.session_id)}
                >
                  <HarnessIcon harness={session.harness} />
                  <span class="row-text">{title}</span>
                  {notice && (
                    <span class="row-notice" aria-hidden="true" title={noticeText(notice)}>
                      !
                    </span>
                  )}
                  <StatusDot session={session} />
                </button>
              </li>
            );
          })}
        </ul>
      )}
      <p class={`list-hint${armed ? " armed" : ""}`} role="status">
        {armed ? `${PREFIX_LABEL}: ↑ ↓ switch · c new · Esc cancel` : `${PREFIX_LABEL}, then ↑ ↓ switch, c new`}
      </p>
    </aside>
  );
}

/** One line above the terminal: the session list toggle (phone: the drawer button), the title, then the actions. */
function Toolbar({ sandbox, session, phone }: { sandbox: SandboxSummary; session: SessionView | undefined; phone: boolean }) {
  const controller = useController();
  const listOpen = useApp((s) => s.sessionListOpen);
  const drawerOpen = useApp((s) => s.drawerOpen);
  const link = useApp((s) => (session ? s.links[session.session_id] : undefined));
  const busyInterrupt = useApp((s) => Boolean(session && s.busy[`interrupt:${session.session_id}`]));
  const busyClose = useApp((s) => Boolean(session && s.busy[`close:${session.session_id}`]));
  const endedLocally = useApp((s) => s.endedLocally);
  const count = listedSessions(sandbox, endedLocally).length;
  const fileInput = useRef<HTMLInputElement>(null);
  const [uploading, setUploading] = useState(false);
  const readOnly = terminalsReadOnly(sandbox);
  const off = !session || readOnly;
  const title = session ? sessionTitle(session) : "";

  const attach = async (file: File | undefined) => {
    if (!file || !session) return;
    if (file.size > ATTACH_MAX) {
      controller.notify("error", `${file.name} is larger than 50 MiB.`);
      return;
    }
    setUploading(true);
    try {
      const result = await controller.api.upload(sandbox.name, file);
      // Only after the API confirmed the upload: type the sandbox path into the terminal.
      terminalFor(session.session_id)?.sendText(`${result.sandbox_path} `);
      terminalFor(session.session_id)?.focus();
    } catch (error) {
      controller.notify("error", `Upload failed: ${describeError(error)}`);
    } finally {
      setUploading(false);
      if (fileInput.current) fileInput.current.value = "";
    }
  };

  const fileField = (
    <input
      ref={fileInput}
      type="file"
      class="visually-hidden"
      tabIndex={-1}
      aria-label="File to upload"
      onChange={(e) => void attach(e.currentTarget.files?.[0])}
    />
  );

  if (phone) {
    // One session line: icon, last prompt, status and "▾ N" switch sessions (the drawer); ⋯ holds the actions.
    return (
      <div class="term-toolbar" role="toolbar" aria-label="Session">
        <button
          type="button"
          class="btn small drawer-btn"
          aria-expanded={drawerOpen}
          aria-label={`Sessions (${count} open)${session ? `. Shown: ${harnessName(session.harness)}: ${title}` : ""}`}
          onClick={() => controller.setDrawer(!drawerOpen)}
        >
          {session ? <HarnessIcon harness={session.harness} /> : <ListIcon />}
          <span class="ellipsis">{session ? title : "Sessions"}</span>
          {session && <StatusDot session={session} />}
          <span class="switch-count" aria-hidden="true">
            ▾ {count}
          </span>
        </button>
        {fileField}
        <MenuButton
          label="Session actions"
          class="session-more"
          disabled={off}
          items={[
            { label: "Interrupt", disabled: busyInterrupt, onSelect: () => session && void controller.interrupt(sandbox.name, session.session_id) },
            { label: uploading ? "Uploading…" : "Attach file", disabled: uploading || link !== "live", onSelect: () => fileInput.current?.click() },
            { label: "Close session", disabled: busyClose, onSelect: () => session && void controller.closeSession(sandbox.name, session.session_id) },
          ]}
        >
          <MoreIcon />
        </MenuButton>
      </div>
    );
  }

  return (
    <div class="term-toolbar" role="toolbar" aria-label="Session">
      {(
        <>
          <button
            type="button"
            class="btn small icon-btn"
            aria-expanded={listOpen}
            aria-label={listOpen ? "Hide the session list" : "Show the session list"}
            title={listOpen ? "Hide the session list" : "Show the session list"}
            onClick={() => controller.setSessionList(!listOpen)}
          >
            <ListIcon />
          </button>
          {session ? (
            <div class="term-title" title={`${harnessName(session.harness)}: ${title}`}>
              <HarnessIcon harness={session.harness} />
              <strong>{harnessName(session.harness)}</strong>
              <span class="ellipsis">{title}</span>
              <StatusDot session={session} />
            </div>
          ) : (
            <div class="term-title muted">No session shown</div>
          )}
        </>
      )}
      {fileField}
      <div class="term-actions">
        <button
          type="button"
          class="btn small"
          disabled={off || busyInterrupt}
          title="Stop the harness's current turn (its own interrupt key; Esc for Claude Code)"
          onClick={() => session && void controller.interrupt(sandbox.name, session.session_id)}
        >
          Interrupt
        </button>
        <button
          type="button"
          class="btn small"
          disabled={off || uploading || link !== "live"}
          title="Upload a file and type its /attachments path into the terminal"
          onClick={() => fileInput.current?.click()}
        >
          {uploading ? "Uploading…" : "Attach"}
        </button>
        <button
          type="button"
          class="btn small"
          disabled={off || busyClose}
          title="Stop this session and revoke its token. /resume in a new session continues the conversation."
          onClick={() => session && void controller.closeSession(sandbox.name, session.session_id)}
        >
          Close
        </button>
      </div>
    </div>
  );
}

function EmptyState({ sandbox }: { sandbox: SandboxSummary }) {
  let what: string;
  if (!hasContainer(sandbox.state)) what = "The sandbox is shut down. Start it with the Start button above, then open a session.";
  else if (sandbox.state === "unknown") what = "The sandbox's state is unknown.";
  else if (terminalsReadOnly(sandbox)) what = "No sessions are open.";
  else what = `No sessions are open. Use + New session, or ${PREFIX_LABEL} then c.`;
  return (
    <div class="empty">
      <p>{what}</p>
      <p class="muted">{RESUME_HINT}</p>
    </div>
  );
}

/** The shown session's provider refused the control plane's credential: the way to the sign-in dialog. */
function CredentialBanner({ session }: { session: SessionView }) {
  const controller = useController();
  const notice = useApp((s) => noticeFor(s.credentialNotices, session.harness));
  if (!notice) return null;
  return (
    <div class="credential-banner" role="status">
      <button type="button" class="btn small" onClick={() => void controller.openProviderDialog(notice.provider)}>
        {noticeText(notice)}
      </button>
    </div>
  );
}

function ReadOnlyBanner({ sandbox }: { sandbox: SandboxSummary }) {
  const text =
    sandbox.access === "suspended"
      ? "The sandbox is frozen and its sessions suspended: the terminals are read-only and no new session can be opened. Resume continues the same sessions; Shut down ends them."
      : sandbox.access === "cut_off"
        ? "Access is cut off after a security stop: the terminals are read-only and no new session can be opened."
        : "The sandbox is frozen: the terminals are read-only and no new session can be opened.";
  return (
    <div class="readonly-banner" role="status">
      {text}
    </div>
  );
}

/**
 * The single-session view: the session list beside one terminal, the selected session. The last few selected
 * terminals stay mounted (hidden) across sandboxes, so switching back is instant; others attach when selected and
 * get the runner's scrollback replay.
 */
export function Workspace({ selected }: { selected: SandboxSummary }) {
  const controller = useController();
  const sandboxes = useApp((s) => s.sandboxes);
  const recent = useApp((s) => s.recent);
  const tab = useApp((s) => s.tab);
  const currentId = useApp((s) => s.current[selected.name] ?? null);
  const endedLocally = useApp((s) => s.endedLocally);
  const drawerOpen = useApp((s) => s.drawerOpen);
  const phone = usePhone();
  const keyboard = useSoftKeyboard(phone);
  const readOnly = terminalsReadOnly(selected);
  const listed = listedSessions(selected, endedLocally);
  const current = listed.find((s) => s.session_id === currentId);

  // The prefix also works when the keyboard focus is outside every terminal.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (!event.defaultPrevented) controller.prefix.handle(event);
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener("keyup", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("keyup", onKey);
    };
  }, [controller]);

  const mounted = recent.flatMap((key) => {
    const at = key.indexOf("/");
    const sandbox = sandboxes.find((s) => s.name === key.slice(0, at));
    const session = sandbox ? listedSessions(sandbox, endedLocally).find((s) => s.session_id === key.slice(at + 1)) : undefined;
    return sandbox && session ? [{ key, sandbox, session }] : [];
  });
  // Rendered in a stable (sorted) order, so a change of selection never re-parents a mounted terminal.
  mounted.sort((a, b) => a.key.localeCompare(b.key));

  return (
    <div class="terminals" hidden={tab !== "terminals"}>
      <SessionList sandbox={selected} phone={phone} />
      {phone && drawerOpen && <div class="drawer-scrim" onClick={() => controller.setDrawer(false)} aria-hidden="true" />}
      <div class="term-area">
        <Toolbar sandbox={selected} session={current} phone={phone} />
        {readOnly && <ReadOnlyBanner sandbox={selected} />}
        {current && <CredentialBanner session={current} />}
        <div class="term-stack">
          {mounted.map(({ key, sandbox, session }) => (
            <TerminalPane
              key={key}
              session={session}
              visible={tab === "terminals" && sandbox.name === selected.name && session.session_id === current?.session_id}
              readOnly={terminalsReadOnly(sandbox)}
              phone={phone}
            />
          ))}
          {!current && <EmptyState sandbox={selected} />}
        </div>
        {keyboard && tab === "terminals" && current && !readOnly && <KeyBar sessionId={current.session_id} />}
      </div>
    </div>
  );
}
