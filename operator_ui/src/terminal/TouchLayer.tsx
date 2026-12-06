import type { Terminal } from "@xterm/xterm";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { cellAt, LONG_PRESS_MS, selectionTo, translate, TouchGesture, type BufferCell, type Point, type TermOp } from "./touch";

interface Props {
  term: () => Terminal | null;
  readOnly: boolean;
}

type Menu = { kind: "press"; at: Point } | null;

const screenOf = (term: Terminal): HTMLElement | null => term.element?.querySelector<HTMLElement>(".xterm-screen") ?? null;
const point = (touch: Touch): Point => ({ x: touch.clientX, y: touch.clientY });

function apply(term: Terminal, ops: TermOp[]): void {
  const screen = screenOf(term);
  for (const op of ops) {
    if (op.op === "focus") term.focus();
    else if (op.op === "scrollLines") term.scrollLines(op.lines);
    else if (!screen) continue;
    else if (op.op === "mouse") {
      const init = { bubbles: true, cancelable: true, clientX: op.at.x, clientY: op.at.y, button: 0, buttons: op.type === "mousedown" ? 1 : 0 };
      screen.dispatchEvent(new MouseEvent(op.type, init));
    } else {
      screen.dispatchEvent(
        new WheelEvent("wheel", { bubbles: true, cancelable: true, clientX: op.at.x, clientY: op.at.y, deltaY: op.deltaY, deltaMode: WheelEvent.DOM_DELTA_LINE }),
      );
    }
  }
}

/** Where a buffer cell is, in the layer's own coordinates (its bottom-right corner), or null when scrolled out. */
function cellCorner(term: Terminal, layer: HTMLElement, cell: BufferCell): Point | null {
  const screen = screenOf(term);
  if (!screen) return null;
  const rect = screen.getBoundingClientRect();
  const origin = layer.getBoundingClientRect();
  const row = cell.row - term.buffer.active.viewportY;
  if (row < 0 || row >= term.rows) return null;
  return {
    x: rect.left - origin.left + ((cell.col + 1) * rect.width) / term.cols,
    y: rect.top - origin.top + ((row + 1) * rect.height) / term.rows,
  };
}

const MENU_GAP = 14;
const HANDLE_SLOP = 8;

/**
 * Put an element at a point of the layer (CSSOM custom properties; the CSP allows no style attributes). A menu goes
 * above the point, or below it when there is no room above; it is kept inside the layer horizontally.
 */
function place(el: HTMLElement | null, at: Point | null, layer: HTMLElement | null, menu: boolean): void {
  if (!el || !layer) return;
  if (!at) {
    el.hidden = true;
    return;
  }
  el.hidden = false;
  const half = menu ? el.offsetWidth / 2 : 0;
  const x = menu ? Math.min(layer.clientWidth - half - 4, Math.max(half + 4, at.x)) : at.x;
  const above = at.y - el.offsetHeight - MENU_GAP;
  const y = !menu ? at.y : above >= 4 ? above : at.y + MENU_GAP;
  el.style.setProperty("--x", `${Math.round(x)}px`);
  el.style.setProperty("--y", `${Math.round(y)}px`);
}

/**
 * Touch over the terminal (phones): taps, drags and long presses become clicks, wheel events, scrolling and a
 * selection with one handle (`touch.ts`). It covers the terminal, so xterm sees no touch of its own.
 */
export function TouchLayer({ term, readOnly }: Props) {
  const layer = useRef<HTMLDivElement>(null);
  const pressMenu = useRef<HTMLDivElement>(null);
  const handle = useRef<HTMLDivElement>(null);
  const gesture = useRef<TouchGesture | null>(null);
  const last = useRef<Point | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const [menu, setMenu] = useState<Menu>(null);
  const [selection, setSelection] = useState<{ start: BufferCell; end: BufferCell } | null>(null);
  const [dragging, setDraggingState] = useState(false);
  const draggingRef = useRef(false); // read by the touch handlers between renders
  const setDragging = (on: boolean) => {
    draggingRef.current = on;
    setDraggingState(on);
  };
  const [tick, setTick] = useState(0);

  const bufferCell = (t: Terminal, at: Point): BufferCell | null => {
    const screen = screenOf(t);
    if (!screen) return null;
    const cell = cellAt(at, screen.getBoundingClientRect(), t.cols, t.rows);
    return { col: cell.col, row: cell.row + t.buffer.active.viewportY };
  };

  const clearSelection = () => {
    term()?.clearSelection();
    setSelection(null);
  };

  // The handle and the menus follow the selection as the terminal scrolls.
  useEffect(() => {
    const t = term();
    if (!t || !selection) return;
    const sub = t.onScroll(() => setTick((n) => n + 1));
    return () => sub.dispose();
  }, [selection]);

  useLayoutEffect(() => {
    const t = term();
    const box = layer.current;
    place(pressMenu.current, menu?.at && box ? { x: menu.at.x - box.getBoundingClientRect().left, y: menu.at.y - box.getBoundingClientRect().top } : null, box, true);
    const corner = t && box && selection ? cellCorner(t, box, selection.end) : null;
    place(handle.current, corner, box, false);
  }, [menu, selection, tick]);

  /** A touch on the handle (by position: the browser may aim the touch at another element nearby). */
  const onHandle = (at: Point): boolean => {
    const el = handle.current;
    if (!selection || !el || el.hidden) return false;
    const r = el.getBoundingClientRect();
    return at.x >= r.left - HANDLE_SLOP && at.x <= r.right + HANDLE_SLOP && at.y >= r.top - HANDLE_SLOP && at.y <= r.bottom + HANDLE_SLOP;
  };

  const dragHandle = (t: Terminal, at: Point) => {
    if (!selection) return;
    const cell = bufferCell(t, at);
    if (!cell) return;
    const range = selectionTo(selection.start, cell, t.cols);
    t.select(range.col, range.row, range.length);
    setSelection({ start: selection.start, end: cell }); // the handle follows the end, before or after the start
  };

  const onStart = (event: TouchEvent) => {
    const t = term();
    const touch = event.touches[0];
    if (!t || !touch || event.touches.length !== 1) return;
    event.preventDefault(); // no browser long-press menu, text selection or emulated mouse: the layer decides
    if (onHandle(point(touch))) {
      gesture.current = null;
      setDragging(true);
      return;
    }
    const screen = screenOf(t);
    const cellHeight = screen ? screen.getBoundingClientRect().height / t.rows : 16;
    gesture.current = new TouchGesture(cellHeight);
    gesture.current.begin(point(touch));
    last.current = point(touch);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      const g = gesture.current?.longPress();
      if (g?.kind === "longpress") {
        clearSelection();
        setMenu({ kind: "press", at: g.at });
      }
    }, LONG_PRESS_MS);
  };

  const onMove = (event: TouchEvent) => {
    const t = term();
    const touch = event.touches[0];
    if (!t || !touch) return;
    event.preventDefault();
    if (draggingRef.current) return dragHandle(t, point(touch));
    if (!gesture.current || !last.current) return;
    const at = point(touch);
    const g = gesture.current.move(at, last.current);
    last.current = at;
    if (g) {
      clearTimeout(timer.current);
      apply(t, translate(g, t.modes.mouseTrackingMode !== "none"));
    }
  };

  const onEnd = (event: TouchEvent) => {
    clearTimeout(timer.current);
    if (draggingRef.current) {
      event.preventDefault();
      setDragging(false); // the selection menu comes back
      return;
    }
    const t = term();
    const g = gesture.current?.end() ?? null;
    gesture.current = null;
    if (!t || !g) return;
    event.preventDefault(); // no emulated mouse events or click after a tap
    if (menu || selection) {
      // A tap beside an open menu or a selection dismisses it.
      setMenu(null);
      clearSelection();
      return;
    }
    if (!readOnly) apply(t, translate(g, t.modes.mouseTrackingMode !== "none"));
  };

  const startSelection = () => {
    const t = term();
    const at = menu?.at;
    setMenu(null);
    if (!t || !at) return;
    const cell = bufferCell(t, at);
    if (!cell) return;
    t.select(cell.col, cell.row, 1);
    setSelection({ start: cell, end: cell });
  };

  const paste = () => {
    const t = term();
    setMenu(null);
    if (!t || readOnly) return;
    // Read on this tap (a user gesture); xterm brackets it when the program asked for bracketed paste.
    navigator.clipboard
      .readText()
      .then((text) => {
        if (text) t.paste(text);
      })
      .catch(() => undefined);
  };

  const copy = () => {
    const t = term();
    const text = t?.getSelection() ?? "";
    clearSelection();
    if (text) navigator.clipboard.writeText(text).catch(() => undefined);
  };

  // Listen on the terminal's wrapper, in the capture phase: the browser's touch adjustment can aim a touch at xterm's
  // focused helper textarea instead of this layer, and xterm must never see a touch. The layer's menus keep theirs.
  const handlers = useRef({ onStart, onMove, onEnd });
  handlers.current = { onStart, onMove, onEnd };
  useEffect(() => {
    const wrap = layer.current?.parentElement;
    if (!wrap) return;
    const own = (event: Event) => (event.target as Element | null)?.closest?.(".touch-menu");
    const listen = (type: string, handle: (event: TouchEvent) => void) => {
      const listener = (event: Event) => {
        if (own(event)) return;
        event.stopPropagation();
        handle(event as TouchEvent);
      };
      wrap.addEventListener(type, listener, { capture: true, passive: false });
      return () => wrap.removeEventListener(type, listener, { capture: true });
    };
    const stop = [
      listen("touchstart", (e) => handlers.current.onStart(e)),
      listen("touchmove", (e) => handlers.current.onMove(e)),
      listen("touchend", (e) => handlers.current.onEnd(e)),
      listen("touchcancel", () => {
        clearTimeout(timer.current);
        gesture.current = null;
      }),
    ];
    return () => stop.forEach((off) => off());
  }, []);

  return (
    <div
      ref={layer}
      class="touch-layer"
      data-testid="touch-layer"
      onContextMenu={(e) => e.preventDefault()}
    >
      {menu && (
        <div ref={pressMenu} class="touch-menu" role="menu" aria-label="Terminal" hidden>
          <button type="button" class="menu-item" role="menuitem" onClick={startSelection}>
            Select
          </button>
          <button type="button" class="menu-item" role="menuitem" disabled={readOnly} onClick={paste}>
            Paste
          </button>
        </div>
      )}
      {selection && (
        <>
          <div
            ref={handle}
            class="sel-handle"
            aria-hidden="true"
            hidden
          />
          <div class="touch-menu sel" role="menu" aria-label="Selection" hidden={dragging}>
            <button type="button" class="menu-item" role="menuitem" onClick={copy}>
              Copy
            </button>
            <button type="button" class="menu-item" role="menuitem" onClick={clearSelection}>
              Cancel
            </button>
          </div>
        </>
      )}
    </div>
  );
}
