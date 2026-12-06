import { describe, expect, it, vi } from "vitest";
import { isCopyKey, terminalKeyHandler } from "../src/terminal/copy";
import { SAFE_TERMINAL_OPTIONS } from "../src/terminal/hardening";
import { PrefixKeys } from "../src/terminal/prefix";

const key = (init: KeyboardEventInit, type = "keydown") => new KeyboardEvent(type, { cancelable: true, ...init });
const ctrlShiftC = () => key({ key: "C", code: "KeyC", ctrlKey: true, shiftKey: true });
const ctrlC = () => key({ key: "c", code: "KeyC", ctrlKey: true });
const cmdC = () => key({ key: "c", code: "KeyC", metaKey: true });

function setup(selection = "", readOnly = false) {
  const writeClipboard = vi.fn(() => Promise.resolve());
  const run = vi.fn();
  const prefix = new PrefixKeys(run);
  const handler = terminalKeyHandler({ prefix, selection: () => selection, readOnly: () => readOnly, writeClipboard });
  return { handler, writeClipboard, prefix, run };
}

describe("copying out of a terminal", () => {
  it("lets Option-drag select on macOS although the harness tracks the mouse", () => {
    expect(SAFE_TERMINAL_OPTIONS.macOptionClickForcesSelection).toBe(true);
  });

  it("copies the selection on Ctrl-Shift-C and keeps the key from the program", () => {
    const { handler, writeClipboard } = setup("some output");
    const event = ctrlShiftC();
    expect(handler(event)).toBe(false);
    expect(event.defaultPrevented).toBe(true);
    expect(writeClipboard).toHaveBeenCalledWith("some output");
  });

  it("copies in a read-only pane too", () => {
    const { handler, writeClipboard } = setup("frozen output", true);
    expect(handler(ctrlShiftC())).toBe(false);
    expect(writeClipboard).toHaveBeenCalledWith("frozen output");
  });

  it("sends Ctrl-C to the program, with or without a selection", () => {
    for (const selection of ["", "selected"]) {
      const { handler, writeClipboard } = setup(selection);
      const event = ctrlC();
      expect(handler(event)).toBe(true); // xterm turns it into ETX for the PTY
      expect(event.defaultPrevented).toBe(false);
      expect(writeClipboard).not.toHaveBeenCalled();
    }
  });

  it("passes Cmd-C on to xterm, which leaves it to the browser's own copy", () => {
    const { handler, writeClipboard } = setup("selected");
    const event = cmdC();
    expect(handler(event)).toBe(true);
    expect(event.defaultPrevented).toBe(false);
    expect(writeClipboard).not.toHaveBeenCalled();
  });

  it("does nothing special for Ctrl-Shift-C without a selection", () => {
    const { handler, writeClipboard } = setup("");
    const event = ctrlShiftC();
    expect(handler(event)).toBe(true);
    expect(event.defaultPrevented).toBe(false);
    expect(writeClipboard).not.toHaveBeenCalled();
  });

  it("keeps the prefix keys first", () => {
    const { handler, writeClipboard, run } = setup("selected");
    expect(handler(key({ key: " ", code: "Space", ctrlKey: true }))).toBe(false);
    expect(handler(ctrlShiftC())).toBe(false); // an unknown key after the prefix cancels it
    expect(writeClipboard).not.toHaveBeenCalled();
    expect(run).not.toHaveBeenCalled();
  });

  it("only treats a Ctrl-Shift-C keydown as the copy key", () => {
    expect(isCopyKey(ctrlShiftC())).toBe(true);
    expect(isCopyKey(key({ key: "C", code: "KeyC", ctrlKey: true, shiftKey: true }, "keyup"))).toBe(false);
    expect(isCopyKey(key({ key: "C", code: "KeyC", ctrlKey: true, shiftKey: true, altKey: true }))).toBe(false);
    expect(isCopyKey(ctrlC())).toBe(false);
    expect(isCopyKey(cmdC())).toBe(false);
  });
});
