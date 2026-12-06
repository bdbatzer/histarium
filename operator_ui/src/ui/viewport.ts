import { useEffect, useState } from "preact/hooks";

// The phone's on-screen keyboard. Browsers shrink the visual viewport (window.visualViewport) when it opens, not the
// layout viewport, so the page would sit partly behind it. While it is open the shell is sized and placed to the
// visual viewport (the root's --vv-h and --vv-top, and the `kb-open` class), which puts the key bar, the last thing
// in the terminal column, right above the keyboard.

/** Below this many pixels of difference it is browser chrome (the URL bar), not a keyboard. */
export const KEYBOARD_MIN_PX = 150;

export interface ViewportLike {
  height: number;
  offsetTop: number;
  scale: number;
}

export interface SoftKeyboard {
  open: boolean;
  /** The visible height and its top (the page can be panned while the keyboard is up). */
  height: number;
  top: number;
}

/** Whether the keyboard is open, from the layout height and the visual viewport (pinch zoom is not a keyboard). */
export function softKeyboard(innerHeight: number, vv: ViewportLike | null | undefined): SoftKeyboard {
  if (!vv || vv.scale > 1.05) return { open: false, height: innerHeight, top: 0 };
  const open = innerHeight - vv.height > KEYBOARD_MIN_PX;
  return { open, height: open ? vv.height : innerHeight, top: open ? vv.offsetTop : 0 };
}

/** Tracks the keyboard (phone layout only) and fits the shell above it while it is open. */
export function useSoftKeyboard(active: boolean): boolean {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const vv = window.visualViewport;
    const root = document.documentElement;
    const clear = () => {
      root.classList.remove("kb-open");
      root.style.removeProperty("--vv-h");
      root.style.removeProperty("--vv-top");
    };
    if (!active || !vv) {
      setOpen(false);
      return;
    }
    const update = () => {
      const kb = softKeyboard(window.innerHeight, vv);
      setOpen(kb.open);
      if (!kb.open) return clear();
      root.classList.add("kb-open");
      root.style.setProperty("--vv-h", `${Math.round(kb.height)}px`);
      root.style.setProperty("--vv-top", `${Math.round(kb.top)}px`);
    };
    update();
    vv.addEventListener("resize", update);
    vv.addEventListener("scroll", update);
    return () => {
      vv.removeEventListener("resize", update);
      vv.removeEventListener("scroll", update);
      clear();
    };
  }, [active]);
  return open;
}
