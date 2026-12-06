// Pure helpers for the terminal WebSocket framing (shared_data/sessions.py, section 2).

export const MIN_COLS = 20;
export const MAX_COLS = 1000;
export const MIN_ROWS = 5;
export const MAX_ROWS = 500;
export const MAX_BINARY_FRAME = 64 * 1024;

export type PaneState =
  | { kind: "connecting" }
  | { kind: "live" }
  | { kind: "ended"; detail: string }
  | { kind: "failed"; detail: string; retry: boolean };

/** Just the kind of a terminal's connection state, as the toolbar sees it. */
export type LinkState = PaneState["kind"];

/** The resize control frame, or null if the size is outside what the server accepts (it would close with 1008). */
export function resizeFrame(cols: number, rows: number): string | null {
  if (!Number.isInteger(cols) || !Number.isInteger(rows)) return null;
  if (cols < MIN_COLS || cols > MAX_COLS || rows < MIN_ROWS || rows > MAX_ROWS) return null;
  return JSON.stringify({ type: "resize", cols, rows });
}

export const SETTLE_QUIET_MS = 300;
export const SETTLE_MAX_MS = 2000;

export interface OutputSettle {
  /** A new connection: wait for its output again. */
  arm(): void;
  /** Output arrived. */
  output(): void;
  cancel(): void;
}

/**
 * Calls `onSettle` once per `arm()`: when the output that followed has been quiet for `quietMs`, or `maxMs` after it
 * began if it never pauses. The terminal then sends its size again. Why: a session starts at the size the controller
 * opened it with, and the pane's first resize can reach Claude Code while it is still starting, after it read its size
 * and before it listens for SIGWINCH; it then draws at the start size until the next resize. Once it has drawn, the
 * same size sent again (the runner signals SIGWINCH even when the size is unchanged) makes it redraw at the real size.
 */
export function outputSettle(onSettle: () => void, quietMs = SETTLE_QUIET_MS, maxMs = SETTLE_MAX_MS): OutputSettle {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let first: number | null = null;
  let waiting = false;
  const fire = () => {
    waiting = false;
    onSettle();
  };
  return {
    arm() {
      clearTimeout(timer);
      first = null;
      waiting = true;
    },
    output() {
      if (!waiting) return;
      const now = Date.now();
      first ??= now;
      clearTimeout(timer);
      timer = setTimeout(fire, Math.max(0, Math.min(quietMs, first + maxMs - now)));
    },
    cancel() {
      clearTimeout(timer);
      waiting = false;
    },
  };
}

/** Keystrokes and pastes go out as binary frames of at most 64 KiB. */
export function chunkInput(bytes: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer>[] {
  const chunks: Uint8Array<ArrayBuffer>[] = [];
  for (let offset = 0; offset < bytes.length; offset += MAX_BINARY_FRAME) {
    chunks.push(bytes.subarray(offset, offset + MAX_BINARY_FRAME));
  }
  return chunks;
}

/** xterm's onBinary delivers a "binary string" (one char per byte). */
export function binaryStringToBytes(text: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i += 1) bytes[i] = text.charCodeAt(i) & 0xff;
  return bytes;
}

const SUPERVISOR_MESSAGES: Record<string, string> = {
  not_running: "The sandbox is not running.",
  access_cut_off: "Access to this sandbox is cut off.",
  access_suspended: "The sandbox is frozen; its sessions continue after Resume.",
  access_revoked: "Disconnected: the sandbox was frozen or its access ended. Resume reconnects it.",
  runner_disconnected: "Disconnected: the runner's connection closed, but the session goes on.",
  slow_consumer: "Disconnected: the terminal fell behind its output.",
  runner_protocol: "Disconnected: the runner broke the terminal protocol.",
  session_ended: "This session has ended.",
  unknown_session: "This session no longer exists.",
  harness_not_allowed: "This harness is not allowed here.",
  runner_unavailable: "The session runner is unreachable.",
  launcher_unavailable: "The launcher is unreachable.",
};

/**
 * Map a WebSocket close (code 4000+status carries a supervisor or disconnect code as the reason) to a pane state.
 * Only the runner's `exited` frame means the session ended (the pane handles it before calling this), and the server
 * saying the session is gone (410, 404). Every other close is a disconnection: a freeze (4409 access_revoked, which
 * a Resume reattaches), the runner's connection closing (4503, retried), or a plain close (1000).
 */
export function closeState(code: number, reason: string): PaneState {
  if (code === 1000) return { kind: "failed", detail: "Disconnected.", retry: true };
  if (code >= 4000 && code < 5000) {
    const status = code - 4000;
    const detail = SUPERVISOR_MESSAGES[reason] ?? `Refused (${reason || status}).`;
    if (status === 410 || status === 404) return { kind: "ended", detail };
    return { kind: "failed", detail, retry: status >= 500 };
  }
  if (code === 1008) {
    return { kind: "failed", detail: reason === "signed out" ? "You were signed out." : "The server refused this connection.", retry: false };
  }
  if (code === 1009) return { kind: "failed", detail: "A frame was too large for the server.", retry: true };
  return { kind: "failed", detail: "Connection lost.", retry: true };
}

/** After a Resume (the pane was read-only and is not any more) a terminal whose connection the freeze closed attaches
 * again: the same session continues. Never for a session whose harness exited, nor one that is still live. */
export function shouldReattach(wasReadOnly: boolean, readOnly: boolean, ended: boolean, kind: PaneState["kind"]): boolean {
  return wasReadOnly && !readOnly && !ended && kind !== "live" && kind !== "connecting";
}

export function exitedDetail(frame: { exit_code: number | null; signal: number | null }): string {
  if (frame.exit_code !== null) return `The harness exited with code ${frame.exit_code}.`;
  return `The harness was killed by signal ${frame.signal}.`;
}

export function terminalUrl(location: { protocol: string; host: string }, sandbox: string, sessionId: string): string {
  const scheme = location.protocol === "https:" ? "wss" : "ws";
  return `${scheme}://${location.host}/api/sandboxes/${encodeURIComponent(sandbox)}/sessions/${encodeURIComponent(sessionId)}/terminal`;
}
