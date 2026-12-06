// Mounted terminals register a handle here so other parts of the UI (the phone key bar, the toolbar's attach
// button, a selection change) can type into a session or focus it without owning its WebSocket.

import { SEND } from "./phonekeys";

export type KeyName = "esc" | "tab" | "up" | "down" | "send";

export interface TerminalHandle {
  sendText(text: string): void;
  sendKey(key: KeyName): void;
  focus(): void;
}

const handles = new Map<string, TerminalHandle>();
let pendingFocus: string | null = null; // a pane asked to take keyboard focus before its terminal was ready

export const registerTerminal = (sessionId: string, handle: TerminalHandle): (() => void) => {
  handles.set(sessionId, handle);
  if (pendingFocus === sessionId) {
    pendingFocus = null;
    handle.focus();
  }
  return () => {
    if (handles.get(sessionId) === handle) handles.delete(sessionId);
  };
};

export const terminalFor = (sessionId: string): TerminalHandle | undefined => handles.get(sessionId);

/**
 * Give a session's terminal the keyboard focus once the view has rendered the selection (a hidden terminal cannot
 * take focus), or as soon as it is mounted.
 */
export function focusTerminal(sessionId: string): void {
  pendingFocus = sessionId;
  const before = document.activeElement;
  setTimeout(() => {
    const now = document.activeElement;
    if (now !== before && now !== null && now !== document.body) return; // the operator moved on meanwhile
    const handle = handles.get(sessionId);
    if (handle && pendingFocus === sessionId) {
      pendingFocus = null;
      handle.focus();
    }
  }, 0);
}

/** Bytes for a key. Arrows depend on the application cursor mode the program selected (`ESC [ A` vs `ESC O A`). */
export function keyBytes(key: KeyName, applicationCursor: boolean): string {
  switch (key) {
    case "esc":
      return "\x1b";
    case "tab":
      return "\t";
    case "send":
      return SEND;
    case "up":
      return applicationCursor ? "\x1bOA" : "\x1b[A";
    case "down":
      return applicationCursor ? "\x1bOB" : "\x1b[B";
  }
}
