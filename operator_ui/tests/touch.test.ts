import { describe, expect, it } from "vitest";
import { cellAt, selectionTo, TAP_SLOP_PX, translate, TouchGesture } from "../src/terminal/touch";

const CELL_H = 16;

describe("the touch layer", () => {
  it("finds the cell under a finger, clamped to the grid", () => {
    const rect = { left: 10, top: 20, width: 800, height: 400 }; // 100 x 25 cells of 8 x 16
    expect(cellAt({ x: 10, y: 20 }, rect, 100, 25)).toEqual({ col: 0, row: 0 });
    expect(cellAt({ x: 10 + 8 * 5 + 3, y: 20 + 16 * 2 + 15 }, rect, 100, 25)).toEqual({ col: 5, row: 2 });
    expect(cellAt({ x: 5000, y: 5000 }, rect, 100, 25)).toEqual({ col: 99, row: 24 });
    expect(cellAt({ x: -5, y: -5 }, rect, 100, 25)).toEqual({ col: 0, row: 0 });
  });

  it("a tap is a click at that point when the program tracks the mouse, and always focuses (the keyboard)", () => {
    const g = new TouchGesture(CELL_H);
    g.begin({ x: 50, y: 60 });
    expect(g.move({ x: 53, y: 62 }, { x: 50, y: 60 })).toBeNull(); // inside the slop
    const tap = g.end();
    expect(tap).toEqual({ kind: "tap", at: { x: 50, y: 60 } });
    expect(translate(tap!, true)).toEqual([
      { op: "mouse", type: "mousedown", at: { x: 50, y: 60 } },
      { op: "mouse", type: "mouseup", at: { x: 50, y: 60 } },
      { op: "focus" },
    ]);
    expect(translate(tap!, false)).toEqual([{ op: "focus" }]);
  });

  it("a vertical drag is wheel events at the finger with mouse tracking, else scrollback; natural direction", () => {
    const g = new TouchGesture(CELL_H);
    g.begin({ x: 50, y: 100 });
    // Past the slop it is a drag; whole lines come out as the finger travels, the rest carries over.
    expect(g.move({ x: 50, y: 100 + TAP_SLOP_PX }, { x: 50, y: 100 })).toBeNull();
    const down = g.move({ x: 50, y: 100 + 3 * CELL_H + 4 }, { x: 50, y: 100 + TAP_SLOP_PX });
    expect(down).toEqual({ kind: "scroll", lines: -3, at: { x: 50, y: 152 } }); // finger down: older output (up)
    expect(translate(down!, true)).toEqual([
      { op: "wheel", deltaY: -1, at: { x: 50, y: 152 } },
      { op: "wheel", deltaY: -1, at: { x: 50, y: 152 } },
      { op: "wheel", deltaY: -1, at: { x: 50, y: 152 } },
    ]);
    expect(translate(down!, false)).toEqual([{ op: "scrollLines", lines: -3 }]);
    const up = g.move({ x: 50, y: 152 - 2 * CELL_H - 4 }, { x: 50, y: 152 }); // the 4 px carried are used up first
    expect(up?.kind === "scroll" && up.lines).toBe(2);
    expect(g.longPress()).toBeNull(); // a drag never turns into the menu
    expect(g.end()).toBeNull(); // nor into a tap
  });

  it("a long press opens the menu instead of a tap; the press point is kept", () => {
    const g = new TouchGesture(CELL_H);
    g.begin({ x: 70, y: 30 });
    expect(g.longPress()).toEqual({ kind: "longpress", at: { x: 70, y: 30 } });
    expect(g.move({ x: 70, y: 90 }, { x: 70, y: 30 })).toBeNull(); // no scrolling under the menu
    expect(g.end()).toBeNull();
    expect(translate({ kind: "longpress", at: { x: 0, y: 0 } }, true)).toEqual([]);
  });

  it("the handle moves only the end, forwards or backwards from the fixed start", () => {
    const start = { col: 4, row: 10 };
    expect(selectionTo(start, { col: 4, row: 10 }, 80)).toEqual({ col: 4, row: 10, length: 1 });
    expect(selectionTo(start, { col: 10, row: 10 }, 80)).toEqual({ col: 4, row: 10, length: 7 });
    expect(selectionTo(start, { col: 1, row: 12 }, 80)).toEqual({ col: 4, row: 10, length: 2 * 80 - 3 + 1 });
    expect(selectionTo(start, { col: 1, row: 10 }, 80)).toEqual({ col: 1, row: 10, length: 4 }); // left on the line
    expect(selectionTo(start, { col: 0, row: 9 }, 80)).toEqual({ col: 0, row: 9, length: 80 + 4 + 1 }); // up a line
  });
});
