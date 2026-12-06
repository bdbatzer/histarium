// Typing on a phone. The phone keyboard's return key starts a NEW LINE in the harness's prompt, and the key bar's
// Send ⏎ sends Enter; the key bar's Ctrl is a one-shot modifier for the next typed letter.
//
// The newline each harness accepts inside its prompt, as raw bytes on its PTY, defined here only:
// - Claude Code 2.1.325: Ctrl+J (LF, 0x0A). Its docs ("Interactive mode", "Multiline input") list `Ctrl+J` as
//   "Works in any terminal without configuration"; `\` + Enter also works but leaves the operator's backslash
//   semantics to the harness, so LF is used.
// - Codex 0.169.0: Ctrl+J. Its TUI's `editor.insert_newline` keymap binds `ctrl('j')` (codex-rs/tui/src/keymap.rs),
//   and crossterm reads a raw 0x0A as Ctrl+J in raw mode; plain Enter (CR) submits.
// - Antigravity CLI 1.5.23: Ctrl+J (docs/harness-notes.md, section 3.9); Enter
//   submits. Its permission dialog takes the digits 1-4 from the phone keyboard, and ↑/↓ plus Send ⏎.

import type { Harness } from "../api/types";

export const HARNESS_NEWLINE: Record<Harness, string> = {
  "claude-code": "\n",
  codex: "\n",
  antigravity: "\n",
};

/** Send ⏎: Enter, as a terminal sends it. */
export const SEND = "\r";

export const newlineFor = (harness: string): string => HARNESS_NEWLINE[harness as Harness] ?? "\n";

/** The control character for Ctrl plus `ch` (a-z, A-Z, @ [ \ ] ^ _ space ?), or null when there is none. */
export function controlChar(ch: string): string | null {
  if (ch.length !== 1) return null;
  const code = ch.toUpperCase().charCodeAt(0);
  if (code >= 0x40 && code <= 0x5f) return String.fromCharCode(code - 0x40); // @ A..Z [ \ ] ^ _
  if (ch === " ") return "\x00";
  if (ch === "?") return "\x7f";
  return null;
}

/**
 * What goes to the PTY for `data` typed on the phone keyboard. The return key (a lone CR) becomes the harness's
 * newline; with Ctrl armed, a single character becomes its control character. `ctrlUsed`: the one-shot Ctrl was
 * spent (it turns off after the next typed key, whether or not that key has a control character; text inserted
 * several characters at once, such as a suggestion, leaves it armed).
 */
export function phoneInput(data: string, harness: string, ctrl: boolean): { bytes: string; ctrlUsed: boolean } {
  if (ctrl && data.length === 1) {
    return { bytes: controlChar(data) ?? data, ctrlUsed: true }; // Ctrl and return: a plain Enter
  }
  if (data === "\r") return { bytes: newlineFor(harness), ctrlUsed: false };
  return { bytes: data, ctrlUsed: false };
}
