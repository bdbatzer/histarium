import type { ITheme } from "@xterm/xterm";

// Colours checked against their background for WCAG AA (4.5:1) except ANSI "black" in dark mode, which is
// a visible grey on purpose (pure black would vanish).
export const LIGHT: ITheme = {
  background: "#FFFFFF",
  foreground: "#000000",
  cursor: "#1A4DFF",
  cursorAccent: "#FFFFFF",
  selectionBackground: "#1A4DFF40",
  black: "#000000",
  red: "#B00020",
  green: "#006B2B",
  yellow: "#7A5B00",
  blue: "#1A4DFF",
  magenta: "#8E24AA",
  cyan: "#006F7A",
  white: "#595959",
  brightBlack: "#4D4D4D",
  brightRed: "#C4002B",
  brightGreen: "#00763B",
  brightYellow: "#8A6400",
  brightBlue: "#2F55E8",
  brightMagenta: "#A020C0",
  brightCyan: "#00798C",
  brightWhite: "#262626",
};

export const DARK: ITheme = {
  background: "#0A0A0A",
  foreground: "#FFFFFF",
  cursor: "#7A9BFF",
  cursorAccent: "#0A0A0A",
  selectionBackground: "#7A9BFF55",
  black: "#5C5C5C",
  red: "#FF6B7D",
  green: "#5FD38D",
  yellow: "#FFD84D",
  blue: "#7A9BFF",
  magenta: "#E08CFF",
  cyan: "#5FD7E0",
  white: "#E0E0E0",
  brightBlack: "#8C8C8C",
  brightRed: "#FF8FA0",
  brightGreen: "#8BE8AE",
  brightYellow: "#FFE680",
  brightBlue: "#A3BAFF",
  brightMagenta: "#EDB0FF",
  brightCyan: "#8CE8F0",
  brightWhite: "#FFFFFF",
};

export function prefersDark(): boolean {
  const forced = document.documentElement.dataset.theme;
  if (forced === "dark") return true;
  if (forced === "light") return false;
  return typeof matchMedia === "function" && matchMedia("(prefers-color-scheme: dark)").matches;
}

export const currentTheme = (): ITheme => (prefersDark() ? DARK : LIGHT);
