import type { ITheme } from "@xterm/xterm";

// Scriptorium (light) and Darkroom (dark), matching the page: the background is the page's ground (--bg), the
// cursor the theme's accent. Every ANSI colour is at least 4.5:1 against the background, except ANSI "black" in
// Darkroom, which is a visible warm grey on purpose (3.2:1; black on black would vanish).
export const LIGHT: ITheme = {
  background: "#EFE2C6",
  foreground: "#2B1D12",
  cursor: "#8F2A1C",
  cursorAccent: "#EFE2C6",
  selectionBackground: "#C9A22766",
  selectionForeground: "#2B1D12",
  black: "#2B1D12",
  red: "#8F2A1C",
  green: "#3F5F1F",
  yellow: "#7A5600",
  blue: "#2D4F7C",
  magenta: "#7A2A63",
  cyan: "#1F5F63",
  white: "#5C4630",
  brightBlack: "#6B5640",
  brightRed: "#A8321F",
  brightGreen: "#4A6B22",
  brightYellow: "#7F5A00",
  brightBlue: "#36598A",
  brightMagenta: "#8A3373",
  brightCyan: "#24686C",
  brightWhite: "#3A2A1C",
};

export const DARK: ITheme = {
  background: "#14110D",
  foreground: "#EFE5D6",
  cursor: "#F0B65A",
  cursorAccent: "#14110D",
  selectionBackground: "#F0B65A55",
  selectionForeground: "#FBF3E6",
  black: "#716253",
  red: "#E8735C",
  green: "#9BC48A",
  yellow: "#F0C96A",
  blue: "#8FB0D8",
  magenta: "#D7A0C8",
  cyan: "#8CC7C0",
  white: "#D9CDBB",
  brightBlack: "#9A8B78",
  brightRed: "#F29680",
  brightGreen: "#B8DAA8",
  brightYellow: "#F7DC95",
  brightBlue: "#B0C9E8",
  brightMagenta: "#E7BFDC",
  brightCyan: "#ADDCD6",
  brightWhite: "#FBF3E6",
};

export function prefersDark(): boolean {
  const forced = document.documentElement.dataset.theme;
  if (forced === "dark") return true;
  if (forced === "light") return false;
  return typeof matchMedia === "function" && matchMedia("(prefers-color-scheme: dark)").matches;
}

export const currentTheme = (): ITheme => (prefersDark() ? DARK : LIGHT);
