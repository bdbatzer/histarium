import { describe, expect, it } from "vitest";
import { newDeviceNotice } from "../src/state/controller";

const status = (createdAt: string | null) => ({
  enrolled: true,
  authenticated: true,
  session_expires_at: null,
  rp_id: "localhost",
  newest_device: createdAt ? { device_id: "x".repeat(16), label: "Phone", created_at: createdAt, last_used_at: null } : null,
});

describe("new passkey notice", () => {
  const now = Date.parse("2026-11-15T12:00:00Z");

  it("points out a passkey added in the last day", () => {
    expect(newDeviceNotice(status("2026-11-15T09:00:00Z"), now)).toContain('"Phone"');
  });

  it("stays quiet for older passkeys or none", () => {
    expect(newDeviceNotice(status("2026-11-10T09:00:00Z"), now)).toBeNull();
    expect(newDeviceNotice(status(null), now)).toBeNull();
    expect(newDeviceNotice(null, now)).toBeNull();
  });
});
