// Terminal output is untrusted: it is whatever the process inside the sandbox (or anything the harness
// printed, e.g. a file a model was tricked into `cat`-ing) chooses to send. This module is the one place
// that decides which escape sequences xterm.js may act on.
//
// What the terminal can NOT do here:
//  - write the clipboard (OSC 52, swallowed; xterm.js has no clipboard addon installed either). Only the
//    operator's own copy (a selection, then Cmd-C or Ctrl-Shift-C; copy.ts) puts terminal text there;
//  - create links: OSC 8 is swallowed (the link text still prints, with no target and nothing clickable);
//    there is no WebLinksAddon and no link provider, so URLs in output are plain text;
//  - set the window or tab title (OSC 0/1/2 are swallowed and the UI never reads onTitleChange; the
//    "report window title" CSI 21 t is not answered because `windowOptions` stays empty, which would
//    otherwise let output type text back into the process's stdin);
//  - show images or start downloads (OSC 1337 file/image protocol, OSC 5113 kitty files, DCS sixel and APC
//    kitty graphics have no handler or addon; OSC 1337 is swallowed explicitly);
//  - raise notifications (OSC 9, 99, 777) or announce the working directory (OSC 7), or change the
//    colour palette (OSC 4/5/10-19/104/105/110-119 setters; colour QUERIES with `?` are still answered
//    because some TUIs wait for the reply);
//  - ring the bell audibly (onBell is not subscribed).

import type { IDisposable, Terminal } from "@xterm/xterm";

/** OSC numbers whose data is always dropped. */
export const BLOCKED_OSC: readonly number[] = [
  0, 1, 2, // icon name / window title
  4, 5, // palette set
  6, // current document
  7, // working directory URL
  8, // hyperlinks
  9, // notifications (iTerm2, ConEmu)
  12, 13, 14, 15, 16, 17, 18, 19, // cursor and misc colour setters (see QUERY_OK for 10-12)
  52, // clipboard
  99, // kitty notifications
  104, 105, // palette reset
  110, 111, 112, 113, 114, 115, 116, 117, 118, 119, // colour resets
  133, // shell integration marks
  777, // rxvt notifications
  1337, // iTerm2 file download / inline images
  5113, // kitty file transfer
];

/** OSC numbers where a pure `?` query is passed to xterm.js (it answers into the PTY) and anything else is dropped. */
export const QUERY_ONLY_OSC: readonly number[] = [10, 11];

export function isPureQuery(data: string): boolean {
  return data === "?";
}

export function hardenTerminal(term: Terminal): IDisposable[] {
  const disposables: IDisposable[] = [];
  for (const code of BLOCKED_OSC) {
    disposables.push(term.parser.registerOscHandler(code, () => true));
  }
  for (const code of QUERY_ONLY_OSC) {
    disposables.push(term.parser.registerOscHandler(code, (data) => !isPureQuery(data)));
  }
  // Belt and braces: no DCS string (sixel, tmux passthrough, DECRQSS-style probes) gets any handler beyond
  // xterm's built-ins, and an APC/PM/SOS string is skipped by the parser itself.
  return disposables;
}

/** Terminal options that keep xterm.js from doing anything beyond rendering. */
export const SAFE_TERMINAL_OPTIONS = {
  allowProposedApi: false,
  windowOptions: {},
  linkHandler: null,
  scrollback: 5000,
  convertEol: false,
  cursorBlink: false,
  screenReaderMode: false,
  // Claude Code and Codex turn on mouse tracking: Option-drag (macOS) selects text anyway, like Shift-drag elsewhere.
  macOptionClickForcesSelection: true,
  rightClickSelectsWord: false,
} as const;
