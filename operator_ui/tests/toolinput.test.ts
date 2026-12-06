import { describe, expect, it } from "vitest";
import type { ToolCallPayload } from "../src/api/types";
import { toolInputText } from "../src/ui/graph";

const call = (input: string, extra: Partial<ToolCallPayload> = {}): ToolCallPayload => ({
  kind: "tool_call",
  tool_use_id: "t1",
  name: "Bash",
  input,
  ...extra,
});

describe("a tool call's input", () => {
  it("is JSON text the recorder never parsed; the browser shows it compact or pretty", () => {
    expect(toolInputText(call('{"command": "ls"}'), false)).toBe('{"command":"ls"}');
    expect(toolInputText(call('{"command": "ls"}'), true)).toBe('{\n  "command": "ls"\n}');
  });

  it("shows a truncated input as its start, with the whole size", () => {
    const text = toolInputText(call('{"content": "xxxx', { input_hash: "a".repeat(64), input_size: 40000 }), true);
    expect(text).toBe('{"content": "xxxx … (40000 bytes in all)');
  });

  it("keeps text that is not JSON as it is", () => {
    expect(toolInputText(call("{cut [REDACTED"), false)).toBe("{cut [REDACTED");
  });
});
