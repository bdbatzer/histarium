import { Terminal } from "@xterm/xterm";
import { describe, expect, it, vi } from "vitest";
import { BLOCKED_OSC, QUERY_ONLY_OSC, SAFE_TERMINAL_OPTIONS, hardenTerminal, isPureQuery } from "../src/terminal/hardening";

const ESC = "\x1b";
const BEL = "\x07";
const osc = (code: number, data: string) => `${ESC}]${code};${data}${BEL}`;

/** Write and wait for the parser to finish. */
const write = (term: Terminal, data: string) => new Promise<void>((resolve) => term.write(data, resolve));

function setup() {
  const term = new Terminal({ ...SAFE_TERMINAL_OPTIONS, cols: 80, rows: 10 });
  // A spy registered BEFORE hardening stands in for xterm's own handling: it runs only if ours lets the
  // sequence through (handlers run newest first, and a `true` stops the chain).
  const reached = new Map<number, ReturnType<typeof vi.fn>>();
  for (const code of [...BLOCKED_OSC, ...QUERY_ONLY_OSC]) {
    const spy = vi.fn(() => true);
    reached.set(code, spy);
    term.parser.registerOscHandler(code, spy);
  }
  hardenTerminal(term);
  return { term, reached };
}

describe("terminal escape-sequence filtering", () => {
  it("blocks the sequences that could act on the browser", () => {
    for (const code of [0, 1, 2, 8, 52, 1337, 9, 777, 99, 7, 4]) expect(BLOCKED_OSC).toContain(code);
  });

  it("swallows OSC 52 clipboard writes (and reads) before anything can act on them", async () => {
    const { term, reached } = setup();
    await write(term, osc(52, "c;aGVsbG8="));
    await write(term, osc(52, "c;?"));
    expect(reached.get(52)).not.toHaveBeenCalled();
  });

  it("swallows window and icon title changes", async () => {
    const { term, reached } = setup();
    const titles = vi.fn();
    term.onTitleChange(titles);
    await write(term, osc(0, "PWNED") + osc(1, "PWNED") + osc(2, "PWNED"));
    expect(reached.get(0)).not.toHaveBeenCalled();
    expect(reached.get(1)).not.toHaveBeenCalled();
    expect(reached.get(2)).not.toHaveBeenCalled();
    expect(titles).not.toHaveBeenCalled();
  });

  it("swallows OSC 8 hyperlinks but keeps the link text visible", async () => {
    const { term, reached } = setup();
    await write(term, `${osc(8, ";https://evil.example/")}click-me${osc(8, ";")}\r\n`);
    expect(reached.get(8)).not.toHaveBeenCalled();
    const line = term.buffer.active.getLine(0)?.translateToString(true);
    expect(line).toBe("click-me");
    // no cell carries a link id
    const cell = term.buffer.active.getLine(0)?.getCell(0) as unknown as { extended: { urlId: number } };
    expect(cell.extended.urlId).toBe(0);
  });

  it("swallows iTerm2 file/image (OSC 1337), notifications and cwd announcements", async () => {
    const { term, reached } = setup();
    await write(term, osc(1337, "File=name=eC50eHQ=;inline=1:AAAA") + osc(9, "hi") + osc(777, "notify;a;b") + osc(7, "file:///etc"));
    for (const code of [1337, 9, 777, 7]) expect(reached.get(code)).not.toHaveBeenCalled();
  });

  it("swallows palette and colour setters", async () => {
    const { term, reached } = setup();
    await write(term, osc(4, "1;rgb:ff/00/00") + osc(10, "rgb:ff/ff/ff") + osc(11, "rgb:00/00/00") + osc(104, "") + osc(110, ""));
    for (const code of [4, 10, 11, 104, 110]) expect(reached.get(code)).not.toHaveBeenCalled();
  });

  it("still answers colour queries (`?`), which some TUIs wait for", async () => {
    const { term, reached } = setup();
    await write(term, osc(10, "?") + osc(11, "?"));
    expect(reached.get(10)).toHaveBeenCalledOnce();
    expect(reached.get(11)).toHaveBeenCalledOnce();
  });

  it("does not answer the window-title report request (it would type attacker text into stdin)", async () => {
    const { term } = setup();
    const replies = vi.fn();
    term.onData(replies);
    term.options.windowOptions; // stays empty
    await write(term, `${osc(2, "echo pwned; rm -rf ~")}${ESC}[21t${ESC}[20t`);
    expect(replies).not.toHaveBeenCalled();
    expect(SAFE_TERMINAL_OPTIONS.windowOptions).toEqual({});
  });

  it("leaves ordinary output, colours and cursor movement alone", async () => {
    const { term } = setup();
    await write(term, `${ESC}[31mred${ESC}[0m plain\r\nsecond`);
    expect(term.buffer.active.getLine(0)?.translateToString(true)).toBe("red plain");
    expect(term.buffer.active.getLine(1)?.translateToString(true)).toBe("second");
  });

  it("only treats a bare ? as a query", () => {
    expect(isPureQuery("?")).toBe(true);
    expect(isPureQuery("rgb:00/00/00")).toBe(false);
    expect(isPureQuery("?;x")).toBe(false);
    expect(isPureQuery("")).toBe(false);
  });

  it("configures xterm without link handling or proposed APIs", () => {
    expect(SAFE_TERMINAL_OPTIONS.linkHandler).toBeNull();
    expect(SAFE_TERMINAL_OPTIONS.allowProposedApi).toBe(false);
  });
});
