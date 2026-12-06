import { defineConfig, devices } from "@playwright/test";

// Smoke tests against e2e/mock-server.mjs (which serves the BUILT UI from the control plane's static dir:
// run `npm run build` first).
export default defineConfig({
  testDir: "e2e",
  testMatch: /.*\.spec\.ts/,
  workers: 1,
  timeout: 30_000,
  reporter: [["list"]],
  use: { baseURL: "http://localhost:8765", ...devices["Desktop Chrome"], viewport: { width: 1360, height: 860 } },
  webServer: { command: "node e2e/mock-server.mjs 8765", url: "http://localhost:8765/api/auth/status", reuseExistingServer: true },
});
