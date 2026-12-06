// Inline SVG icons (no external assets, nothing fetched, never emoji): one per harness with a generic fallback, the
// tabs, the header, the menu buttons and the player's ⏮ ⏭. All drawn in currentColor so they follow the theme; decorative
// (aria-hidden), the surrounding control carries the name.

import type { ComponentChildren, JSX } from "preact";
import type { Harness } from "../api/types";

function Svg({ name, children }: { name: string; children: ComponentChildren }) {
  return (
    <svg
      class="icon"
      data-icon={name}
      viewBox="0 0 16 16"
      width="16"
      height="16"
      aria-hidden="true"
      focusable="false"
      fill="none"
      stroke="currentColor"
      stroke-width="1.8"
      stroke-linecap="round"
      stroke-linejoin="round"
    >
      {children}
    </svg>
  );
}

/** Claude Code: a spark. */
const ClaudeCode = () => (
  <Svg name="claude-code">
    <path d="M8 1.5v13M1.5 8h13M3.4 3.4l9.2 9.2M12.6 3.4l-9.2 9.2" />
  </Svg>
);

/** Codex: a hexagon with a core (the `>_` box is the Terminals tab). */
const Codex = () => (
  <Svg name="codex">
    <path d="M8 1.5l5.6 3.25v6.5L8 14.5l-5.6-3.25v-6.5z" />
    <circle cx="8" cy="8" r="1.8" />
  </Svg>
);

/** Antigravity CLI: an arrow lifting off. */
const Antigravity = () => (
  <Svg name="antigravity">
    <path d="M8 14.5V2M3.5 6.5L8 2l4.5 4.5M4 14.5h8" />
  </Svg>
);

/** Any other harness: a terminal window. */
const Generic = () => (
  <Svg name="generic">
    <rect x="1.5" y="2.5" width="13" height="11" />
    <path d="M1.5 5.5h13M4 9h5" />
  </Svg>
);

export const HARNESS_ICONS: Record<Harness, () => JSX.Element> = {
  "claude-code": ClaudeCode,
  codex: Codex,
  antigravity: Antigravity,
};

export function HarnessIcon({ harness }: { harness: string }) {
  const Icon = HARNESS_ICONS[harness as Harness] ?? Generic;
  return <Icon />;
}

/** Agent graph: three connected dots. */
export const GraphIcon = () => (
  <Svg name="graph">
    <circle cx="8" cy="3.5" r="2" />
    <circle cx="3.5" cy="12.5" r="2" />
    <circle cx="12.5" cy="12.5" r="2" />
    <path d="M7.1 5.3l-2.7 5.4M8.9 5.3l2.7 5.4" />
  </Svg>
);

/** File changes: a page with plus and minus. */
export const FilesIcon = () => (
  <Svg name="files">
    <path d="M3 1.5h6.5L13 5v9.5H3z" />
    <path d="M8 6v4M6 8h4M6 12h4" />
  </Svg>
);

/** Commits: a dot on a line. */
export const CommitsIcon = () => (
  <Svg name="commits">
    <path d="M1 8h4.3M10.7 8H15" />
    <circle cx="8" cy="8" r="2.7" />
  </Svg>
);

/** Terminals: a `>_` box. */
export const TerminalIcon = () => (
  <Svg name="terminal">
    <rect x="1.5" y="2.5" width="13" height="11" />
    <path d="M4.5 6l2.5 2-2.5 2M8.5 10.5h3" />
  </Svg>
);

/** Shut down (and Start): the power symbol. */
export const PowerIcon = () => (
  <Svg name="power">
    <path d="M8 1.5v6" />
    <path d="M4.5 3.9a5.4 5.4 0 1 0 7 0" />
  </Svg>
);

/** Emergency freeze: pause. */
export const PauseIcon = () => (
  <Svg name="pause">
    <path d="M5.5 3v10M10.5 3v10" stroke-width="2.6" stroke-linecap="butt" />
  </Svg>
);

/** Resume a frozen sandbox: play. */
export const PlayIcon = () => (
  <Svg name="play">
    <path d="M4.5 2.5l9 5.5-9 5.5z" fill="currentColor" />
  </Svg>
);

/** The Guide: a question mark in a circle. */
export const HelpIcon = () => (
  <Svg name="help">
    <circle cx="8" cy="8" r="6.5" />
    <path d="M6.1 6.2a2 2 0 1 1 2.7 1.9c-.5.2-.8.6-.8 1.2v.4M8 11.6v.1" />
  </Svg>
);

/** Settings: a gear. */
export const GearIcon = () => (
  <Svg name="gear">
    <circle cx="8" cy="8" r="2" />
    <circle cx="8" cy="8" r="4.3" />
    <path d="M8 1.2v2.5M8 12.3v2.5M1.2 8h2.5M12.3 8h2.5M3.2 3.2L5 5M11 11l1.8 1.8M12.8 3.2L11 5M5 11l-1.8 1.8" />
  </Svg>
);

/** The phone's menu button: three bars. */
export const MenuIcon = () => (
  <Svg name="menu">
    <path d="M2 4h12M2 8h12M2 12h12" />
  </Svg>
);

/** More actions: three dots. */
export const MoreIcon = () => (
  <Svg name="more">
    <path d="M3 8h.01M8 8h.01M13 8h.01" stroke-width="3" />
  </Svg>
);

/** Collapse (pointing left) or expand (pointing right) the sandbox menu. */
export const ChevronIcon = ({ right }: { right: boolean }) => (
  <Svg name={right ? "expand" : "collapse"}>
    <path d={right ? "M3 3l5 5-5 5M8 3l5 5-5 5" : "M13 3L8 8l5 5M8 3L3 8l5 5"} />
  </Svg>
);

/** The session-list toggle: a panel on the left. */
export const ListIcon = () => (
  <Svg name="list">
    <rect x="1.5" y="2.5" width="13" height="11" />
    <path d="M6 2.5v11M3.2 5.5h1.2M3.2 8h1.2M3.2 10.5h1.2" />
  </Svg>
);

/** The player's ⏮ (go to start): a bar and a triangle pointing left. */
export const StartIcon = () => (
  <Svg name="start">
    <path d="M3.5 3v10M12.5 3.5L6 8l6.5 4.5z" />
  </Svg>
);

/** The player's ⏭ (go to end): a triangle pointing right and a bar. */
export const EndIcon = () => (
  <Svg name="end">
    <path d="M3.5 3.5L10 8l-6.5 4.5zM12.5 3v10" />
  </Svg>
);
