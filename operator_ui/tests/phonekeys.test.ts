import { describe, expect, it } from "vitest";
import { controlChar, HARNESS_NEWLINE, newlineFor, phoneInput, SEND } from "../src/terminal/phonekeys";
import { keyBytes } from "../src/terminal/registry";
import { KEYBOARD_MIN_PX, softKeyboard } from "../src/ui/viewport";

describe("the phone keyboard and key bar", () => {
  it("the return key types each harness's own newline; Send ⏎ is Enter", () => {
    expect(HARNESS_NEWLINE["claude-code"]).toBe("\n"); // Ctrl+J: Claude Code's multiline input in any terminal
    expect(HARNESS_NEWLINE.codex).toBe("\n"); // Ctrl+J: Codex's editor.insert_newline
    expect(HARNESS_NEWLINE.antigravity).toBe("\n"); // Ctrl+J: Antigravity CLI's newline
    expect(phoneInput("1", "antigravity", false)).toEqual({ bytes: "1", ctrlUsed: false }); // its permission dialog
    expect(phoneInput("\r", "claude-code", false)).toEqual({ bytes: "\n", ctrlUsed: false });
    expect(phoneInput("\r", "codex", false)).toEqual({ bytes: "\n", ctrlUsed: false });
    expect(newlineFor("something-else")).toBe("\n");
    expect(SEND).toBe("\r");
    expect(keyBytes("send", false)).toBe("\r");
    expect(keyBytes("send", true)).toBe("\r");
  });

  it("other typing passes through unchanged", () => {
    expect(phoneInput("ls -la", "claude-code", false)).toEqual({ bytes: "ls -la", ctrlUsed: false });
    expect(phoneInput("\x1b[200~a\rb\x1b[201~", "codex", false).bytes).toBe("\x1b[200~a\rb\x1b[201~"); // a paste
  });

  it("Ctrl is one-shot: the next typed letter becomes its control character", () => {
    expect(phoneInput("c", "claude-code", true)).toEqual({ bytes: "\x03", ctrlUsed: true });
    expect(phoneInput("C", "codex", true)).toEqual({ bytes: "\x03", ctrlUsed: true });
    expect(phoneInput("d", "codex", true)).toEqual({ bytes: "\x04", ctrlUsed: true });
    expect(phoneInput("[", "codex", true)).toEqual({ bytes: "\x1b", ctrlUsed: true });
    // A key without a control character goes as it is, and Ctrl is spent all the same.
    expect(phoneInput("1", "codex", true)).toEqual({ bytes: "1", ctrlUsed: true });
    // Ctrl, then return: a plain Enter, not the newline.
    expect(phoneInput("\r", "claude-code", true)).toEqual({ bytes: "\r", ctrlUsed: true });
    // Several characters at once (a keyboard suggestion) leave Ctrl armed.
    expect(phoneInput("hello", "codex", true)).toEqual({ bytes: "hello", ctrlUsed: false });
  });

  it("maps the control characters", () => {
    expect(controlChar("a")).toBe("\x01");
    expect(controlChar("z")).toBe("\x1a");
    expect(controlChar("@")).toBe("\x00");
    expect(controlChar(" ")).toBe("\x00");
    expect(controlChar("\\")).toBe("\x1c");
    expect(controlChar("_")).toBe("\x1f");
    expect(controlChar("?")).toBe("\x7f");
    expect(controlChar("é")).toBeNull();
    expect(controlChar("ab")).toBeNull();
  });

  it("tells the on-screen keyboard from browser chrome and pinch zoom", () => {
    expect(softKeyboard(844, { height: 844, offsetTop: 0, scale: 1 }).open).toBe(false);
    expect(softKeyboard(844, { height: 844 - KEYBOARD_MIN_PX + 10, offsetTop: 0, scale: 1 }).open).toBe(false); // URL bar
    expect(softKeyboard(844, { height: 500, offsetTop: 40, scale: 1 })).toEqual({ open: true, height: 500, top: 40 });
    expect(softKeyboard(844, { height: 400, offsetTop: 0, scale: 2 }).open).toBe(false); // zoomed in
    expect(softKeyboard(844, null)).toEqual({ open: false, height: 844, top: 0 });
  });
});
