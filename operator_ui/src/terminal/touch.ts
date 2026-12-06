// The touch layer over a terminal (phones): what a finger does, as pure functions the view wires to xterm.
//
// - A tap is a mouse click at that cell when the program has mouse tracking on (Claude Code and Codex turn it on),
//   and always focuses the terminal, which opens the keyboard.
// - A one-finger vertical drag is mouse-wheel events at that position when mouse tracking is on, else it scrolls
//   xterm's scrollback. Natural direction: dragging down shows what is above.
// - A long press opens a small menu [Select] [Paste]. Select starts a selection at the press point with ONE handle
//   on its end (the start stays fixed, as with a mouse); the end can go forwards or backwards from the start.
//
// Mouse events are dispatched on xterm's screen element as synthetic DOM events, so xterm itself encodes them for
// whatever mouse protocol the program asked for (X10, SGR, ...); nothing here writes escape sequences.

export const TAP_SLOP_PX = 10;
export const LONG_PRESS_MS = 500;

export interface Point {
  x: number;
  y: number;
}

export interface Rect {
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface Cell {
  col: number; // 0-based
  row: number; // 0-based, in the viewport
}

/** The cell under a point of the terminal's screen, clamped to the grid. */
export function cellAt(p: Point, rect: Rect, cols: number, rows: number): Cell {
  const clamp = (v: number, max: number) => Math.min(max - 1, Math.max(0, Math.floor(v)));
  return {
    col: clamp(((p.x - rect.left) / rect.width) * cols, cols),
    row: clamp(((p.y - rect.top) / rect.height) * rows, rows),
  };
}

export type Gesture =
  | { kind: "tap"; at: Point }
  | { kind: "scroll"; lines: number; at: Point } // lines < 0: towards older output (up)
  | { kind: "longpress"; at: Point };

/**
 * One finger's gesture. Feed it the touch's start, moves and end (and `longPress()` when the timer fires): a move past
 * the slop makes it a drag (no tap, no long press), which yields whole lines as the finger travels.
 */
export class TouchGesture {
  private start: Point | null = null;
  private dragging = false;
  private pressed = false;
  private carried = 0; // pixels not yet turned into a line

  constructor(private readonly cellHeight: number) {}

  begin(at: Point): void {
    this.start = at;
    this.dragging = false;
    this.pressed = false;
    this.carried = 0;
  }

  move(at: Point, previous: Point): Gesture | null {
    if (!this.start || this.pressed) return null;
    if (!this.dragging && Math.hypot(at.x - this.start.x, at.y - this.start.y) < TAP_SLOP_PX) return null;
    this.dragging = true;
    this.carried += at.y - previous.y;
    const whole = Math.trunc(this.carried / this.cellHeight);
    if (whole === 0) return null;
    this.carried -= whole * this.cellHeight;
    return { kind: "scroll", lines: -whole, at };
  }

  /** The long-press timer fired: a menu, unless the finger has started dragging. */
  longPress(): Gesture | null {
    if (!this.start || this.dragging || this.pressed) return null;
    this.pressed = true;
    return { kind: "longpress", at: this.start };
  }

  end(): Gesture | null {
    const start = this.start;
    this.start = null;
    if (!start || this.dragging || this.pressed) return null;
    return { kind: "tap", at: start };
  }
}

export type TermOp =
  | { op: "mouse"; type: "mousedown" | "mouseup"; at: Point }
  | { op: "wheel"; deltaY: -1 | 1; at: Point } // in lines (WheelEvent.DOM_DELTA_LINE)
  | { op: "scrollLines"; lines: number }
  | { op: "focus" };

/** What a tap or a drag does to the terminal, given whether the program has mouse tracking on. */
export function translate(gesture: Gesture, mouseTracking: boolean): TermOp[] {
  if (gesture.kind === "tap") {
    const focus: TermOp = { op: "focus" };
    if (!mouseTracking) return [focus];
    return [
      { op: "mouse", type: "mousedown", at: gesture.at },
      { op: "mouse", type: "mouseup", at: gesture.at },
      focus,
    ];
  }
  if (gesture.kind === "scroll") {
    if (!mouseTracking) return [{ op: "scrollLines", lines: gesture.lines }];
    const deltaY = gesture.lines < 0 ? -1 : 1;
    return Array.from({ length: Math.abs(gesture.lines) }, () => ({ op: "wheel" as const, deltaY, at: gesture.at }));
  }
  return [];
}

export interface BufferCell {
  col: number;
  row: number; // in the buffer (scrollback included)
}

/**
 * The selection between the fixed `start` and the handle at `end` (both inclusive), as xterm's
 * `select(col, row, length)` takes it. Only the end moves, as with a mouse: dragged after the start it selects
 * forwards, dragged before it selects backwards from the start.
 */
export function selectionTo(start: BufferCell, end: BufferCell, cols: number): { col: number; row: number; length: number } {
  const offset = (end.row - start.row) * cols + (end.col - start.col);
  const from = offset >= 0 ? start : end;
  return { col: from.col, row: from.row, length: Math.abs(offset) + 1 };
}
