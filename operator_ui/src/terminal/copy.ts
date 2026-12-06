// Copying text out of a terminal.
//
// Selecting: Claude Code and Codex turn on mouse tracking, so a plain drag goes to the program. Option-drag on macOS
// (`macOptionClickForcesSelection`, hardening.ts) and Shift-drag elsewhere (xterm's default) select instead.
// Copying: Cmd-C on macOS is the browser's own copy: xterm leaves the key alone and fills the copy event from its
// selection. Ctrl-Shift-C (every OS) copies the selection here, since browsers have no copy on that key and xterm would
// otherwise drop it. Plain Ctrl-C always goes to the program (it interrupts).
// Only the operator's own keypress writes the clipboard; the sandbox never can (OSC 52 is swallowed, hardening.ts).

/** Ctrl-Shift-C, the terminal copy key on every OS. */
export const isCopyKey = (event: KeyboardEvent): boolean =>
  event.type === "keydown" && event.ctrlKey && event.shiftKey && !event.altKey && !event.metaKey && event.code === "KeyC";

export interface TerminalKeyContext {
  prefix: { handle(event: KeyboardEvent): boolean };
  selection: () => string;
  readOnly: () => boolean;
  writeClipboard: (text: string) => Promise<void>;
}

/**
 * xterm's custom key handler for a pane: false keeps the key from xterm. The prefix keys (Ctrl-Space ...) come first;
 * Ctrl-Shift-C with a selection copies it; nothing else reaches the program while the pane is read-only. Cmd-C is
 * passed on, and xterm leaves it to the browser's copy (so it copies in a read-only pane too).
 */
export function terminalKeyHandler(context: TerminalKeyContext): (event: KeyboardEvent) => boolean {
  return (event) => {
    if (context.prefix.handle(event)) return false;
    const selection = isCopyKey(event) ? context.selection() : "";
    if (selection) {
      event.preventDefault();
      event.stopPropagation();
      context.writeClipboard(selection).catch(() => undefined); // a refused write leaves nothing to undo
      return false;
    }
    return !context.readOnly();
  };
}
