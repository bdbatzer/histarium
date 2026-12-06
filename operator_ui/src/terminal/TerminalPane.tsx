import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import { useEffect, useRef, useState } from "preact/hooks";
import type { SessionView, TerminalExited } from "../api/types";
import { useApp, useController } from "../ui/context";
import { harnessName, shortId } from "../ui/format";
import {
  binaryStringToBytes,
  chunkInput,
  closeState,
  exitedDetail,
  outputSettle,
  resizeFrame,
  shouldReattach,
  terminalUrl,
  type PaneState,
} from "./connection";
import { terminalKeyHandler } from "./copy";
import { SAFE_TERMINAL_OPTIONS, hardenTerminal } from "./hardening";
import { phoneInput } from "./phonekeys";
import { keyBytes, registerTerminal, type KeyName } from "./registry";
import { currentTheme } from "./themes";
import { TouchLayer } from "./TouchLayer";

const MAX_AUTO_RETRIES = 3;
const FONT_FAMILY = '"IBM Plex Mono", ui-monospace, Menlo, Consolas, monospace';
const FIT_DEBOUNCE_MS = 40;
const FONT_WAIT_MS = 3000;

interface Props {
  session: SessionView;
  /** The shown session (only one at a time); a mounted background terminal is hidden and keeps its socket. */
  visible: boolean;
  /** Frozen or cut off: the terminal shows its output but takes no input. */
  readOnly: boolean;
  /** The phone layout: the keyboard's return key is a newline, the key bar's Ctrl applies, touch is translated. */
  phone: boolean;
}

/** One terminal: xterm.js on a WebSocket to the control plane. Its toolbar (title, actions) is the view's. */
export function TerminalPane({ session, visible, readOnly, phone }: Props) {
  const controller = useController();
  const theme = useApp((s) => s.theme);
  const host = useRef<HTMLDivElement>(null);
  const termRef = useRef<Terminal | null>(null);
  const reconnect = useRef<() => void>(() => undefined);
  const [state, setState] = useState<PaneState>({ kind: "connecting" });
  const ended = session.process_state === "exited";
  const readOnlyRef = useRef(readOnly);
  readOnlyRef.current = readOnly;
  const phoneRef = useRef(phone);
  phoneRef.current = phone;

  useEffect(() => controller.setLink(session.session_id, state.kind), [state.kind]);

  useEffect(() => {
    const container = host.current;
    if (!container) return;
    let disposed = false;
    let socket: WebSocket | null = null;
    let retries = 0;
    let retryTimer: ReturnType<typeof setTimeout> | undefined;
    let exited: string | null = null;

    const term = new Terminal({
      ...SAFE_TERMINAL_OPTIONS,
      fontFamily: FONT_FAMILY,
      fontSize: 13,
      lineHeight: 1.15,
      theme: currentTheme(),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    hardenTerminal(term);
    termRef.current = term;

    // Sizing. The terminal is opened, fitted and connected only once its container has a size (it can be mounted
    // hidden, behind another tab) and the fonts are ready, so the cell measurements are right and the scrollback
    // replay renders at the real width. After that every size change of the container (selected again after being
    // hidden, session list collapsed or expanded, window resize, phone drawer) re-runs the fit, debounced, and a
    // changed size goes to the runner as a resize control frame. While hidden (no size) nothing is resized. Once a
    // connection's first output has settled, the size goes again even if unchanged (`outputSettle`: Claude Code can
    // miss the first one while it starts; the runner turns a same-size resize into SIGWINCH).
    let opened = false;
    let wantFocus = false; // asked for the keyboard before it was opened
    let started = false;
    let fontsReady = false;
    let lastSent = "";

    const sendBytes = (bytes: Uint8Array<ArrayBuffer>) => {
      if (readOnlyRef.current || !socket || socket.readyState !== WebSocket.OPEN) return;
      for (const chunk of chunkInput(bytes)) socket.send(chunk);
    };
    const sendText = (text: string) => sendBytes(new TextEncoder().encode(text));
    const sendResize = () => {
      const frame = resizeFrame(term.cols, term.rows);
      if (!frame || frame === lastSent || !socket || socket.readyState !== WebSocket.OPEN) return;
      lastSent = frame;
      socket.send(frame);
    };
    const settle = outputSettle(() => {
      lastSent = ""; // a changed size goes out from the refit; an unchanged one again from sendResize
      if (refit()) sendResize();
    });
    /** Fit to the container; false while it has no size (hidden). Opens the terminal on the first success. */
    const refit = (): boolean => {
      if (disposed || container.clientWidth === 0 || container.clientHeight === 0) return false;
      if (!opened) {
        term.open(container);
        opened = true;
        // A focus request made before opening, unless the operator has moved on to another control meanwhile.
        if (wantFocus && (document.activeElement === null || document.activeElement === document.body)) term.focus();
      }
      try {
        fit.fit(); // resizes only when the size changed; onResize then sends the frame
      } catch {
        return false; // not measurable yet
      }
      return true;
    };
    const start = () => {
      if (started || !fontsReady || !refit()) return;
      started = true;
      connect();
    };
    let debounce: ReturnType<typeof setTimeout> | undefined;
    const schedule = () => {
      clearTimeout(debounce);
      debounce = setTimeout(() => (started ? refit() : start()), FIT_DEBOUNCE_MS);
    };

    const connect = () => {
      if (disposed) return;
      setState({ kind: "connecting" });
      exited = null;
      const ws = new WebSocket(terminalUrl(location, session.sandbox, session.session_id));
      ws.binaryType = "arraybuffer";
      socket = ws;
      ws.onopen = () => {
        if (socket !== ws) return;
        retries = 0;
        lastSent = "";
        term.reset(); // the server replays the scrollback as ordinary output, at the size fitted before connecting
        settle.arm();
        setState({ kind: "live" });
        refit();
        sendResize();
      };
      ws.onmessage = (event) => {
        if (socket !== ws) return;
        if (typeof event.data === "string") {
          try {
            const frame = JSON.parse(event.data) as Partial<TerminalExited>;
            if (frame.type === "exited") exited = exitedDetail({ exit_code: frame.exit_code ?? null, signal: frame.signal ?? null });
          } catch {
            // ignore malformed control frames; the server validates them
          }
          return;
        }
        settle.output();
        // Keep the cursor line in view as output arrives, unless the operator scrolled up to read.
        const buffer = term.buffer.active;
        const following = buffer.viewportY >= buffer.baseY;
        term.write(new Uint8Array(event.data as ArrayBuffer), () => {
          if (following && !disposed) term.scrollToBottom();
        });
      };
      ws.onclose = (event) => {
        if (socket !== ws || disposed) return;
        socket = null;
        settle.cancel();
        if (exited) {
          // The harness exited (the runner said so, not just a closed socket): the pane closes.
          setState({ kind: "ended", detail: exited });
          controller.sessionExited(session.sandbox, session.session_id, exited);
          return;
        }
        const next = closeState(event.code, event.reason);
        setState(next);
        if (next.kind === "failed" && next.retry && retries < MAX_AUTO_RETRIES) {
          retries += 1;
          retryTimer = setTimeout(connect, 1500 * retries);
        }
      };
    };
    reconnect.current = () => {
      retries = 0;
      if (retryTimer) clearTimeout(retryTimer);
      socket?.close();
      if (started) connect();
      else start();
    };

    // Fonts first (regular and bold of the mono face, then whatever else is pending), bounded so a font that never
    // loads cannot keep the terminal closed. A font that finishes later makes xterm measure its cells again.
    const fonts = document.fonts;
    const ready = Promise.race([
      fonts
        ? Promise.all([fonts.load(`13px ${FONT_FAMILY}`), fonts.load(`bold 13px ${FONT_FAMILY}`)]).then(() => fonts.ready)
        : Promise.resolve(),
      new Promise((resolve) => setTimeout(resolve, FONT_WAIT_MS)),
    ]).catch(() => undefined);
    void ready.then(() => {
      fontsReady = true;
      start();
    });
    let alternate = false;
    const onFontLoaded = () => {
      if (!opened) return;
      alternate = !alternate; // a changed font option is what makes xterm re-measure its cell size
      term.options.fontFamily = alternate ? `${FONT_FAMILY} ` : FONT_FAMILY;
      schedule();
    };
    fonts?.addEventListener("loadingdone", onFontLoaded);

    // The prefix keys (Ctrl-Space ...) never reach the terminal; nothing does while the pane is read-only; Ctrl-Shift-C
    // and Cmd-C copy the selection (copy.ts).
    term.attachCustomKeyEventHandler(
      terminalKeyHandler({
        prefix: controller.prefix,
        selection: () => term.getSelection(),
        readOnly: () => readOnlyRef.current,
        writeClipboard: (text) => navigator.clipboard.writeText(text),
      }),
    );
    term.onData((data) => {
      if (!phoneRef.current) return sendText(data);
      // Phone keyboard: return is a newline in the prompt, and a one-shot Ctrl from the key bar applies (phonekeys.ts).
      const typed = phoneInput(data, session.harness, controller.store.get().ctrlArmed);
      if (typed.ctrlUsed) controller.setCtrlArmed(false);
      sendText(typed.bytes);
    });
    term.onBinary((data) => sendBytes(binaryStringToBytes(data)));
    term.onResize(() => sendResize());

    const observer = new ResizeObserver(schedule);
    observer.observe(container);

    const unregister = registerTerminal(session.session_id, {
      sendText,
      sendKey: (key: KeyName) => sendText(keyBytes(key, term.modes.applicationCursorKeysMode)),
      focus: () => {
        if (opened) term.focus();
        else wantFocus = true;
      },
    });

    return () => {
      disposed = true;
      unregister();
      observer.disconnect();
      clearTimeout(debounce);
      settle.cancel();
      fonts?.removeEventListener("loadingdone", onFontLoaded);
      if (retryTimer) clearTimeout(retryTimer);
      socket?.close();
      termRef.current = null;
      term.dispose();
    };
  }, [session.sandbox, session.session_id]);

  // Theme changes (toggle, or the system scheme) restyle the live terminal.
  useEffect(() => {
    const apply = () => {
      if (termRef.current) termRef.current.options.theme = currentTheme();
    };
    apply();
    const media = matchMedia("(prefers-color-scheme: dark)");
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, [theme]);

  const wasReadOnly = useRef(readOnly);
  useEffect(() => {
    if (termRef.current) termRef.current.options.disableStdin = readOnly;
    // Resumed after a freeze: the freeze closed this terminal's connection, and the same session continues.
    if (shouldReattach(wasReadOnly.current, readOnly, ended, state.kind)) reconnect.current();
    wasReadOnly.current = readOnly;
  }, [readOnly]);

  const touch = typeof navigator !== "undefined" && navigator.maxTouchPoints > 0;
  const label = `${harnessName(session.harness)} ${shortId(session.session_id)}`;
  return (
    <section class={`pane${readOnly ? " read-only" : ""}`} hidden={!visible} aria-label={`Terminal: ${label}`}>
      <div class="term-wrap">
        <div ref={host} class="term" role="application" aria-label={`Terminal output for ${label}`} />
        {phone && touch && <TouchLayer term={() => termRef.current} readOnly={readOnly} />}
        {state.kind !== "live" && (
          <div class="term-overlay" role="status">
            {state.kind === "connecting" && <span>Connecting…</span>}
            {state.kind === "ended" && <span>{state.detail}</span>}
            {state.kind === "failed" && (
              <>
                <span>{state.detail}</span>
                {state.retry && !ended && (
                  <button type="button" class="btn small" onClick={() => reconnect.current()}>
                    Reconnect
                  </button>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
