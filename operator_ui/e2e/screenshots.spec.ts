// Not part of the normal run: `SHOTS=1 npx playwright test e2e/screenshots.spec.ts` writes docs/ui-screenshots/*.png
import { expect, test, type Page } from "@playwright/test";
import { fileURLToPath } from "node:url";

const OUT = fileURLToPath(new URL("../../docs/ui-screenshots/", import.meta.url));
const MOCK = "http://localhost:8765";
const post = (page: Page, path: string, data: unknown = {}) => page.request.post(`${MOCK}/__mock/${path}`, { data });

test.skip(!process.env.SHOTS, "screenshots only on request");

const SCREEN = [
  "\x1b[1m> claude\x1b[0m\r\n",
  "\x1b[32m●\x1b[0m Reading \x1b[36msrc/server.ts\x1b[0m\r\n",
  "\x1b[33m●\x1b[0m Editing \x1b[36msrc/server.ts\x1b[0m: use PORT from the environment\r\n",
  "  \x1b[31m- const port = 3000;\x1b[0m\r\n  \x1b[32m+ const port = Number(process.env.PORT ?? 3000);\x1b[0m\r\n",
  "\x1b[2mThinking about the login route...\x1b[0m\r\n",
].join("");

const MORE = [
  { prompt: "Why does the integration test for the payment webhook time out on CI but not locally?", status: "waiting_for_input" },
  { prompt: "Add a dark mode toggle to the settings page", status: "turn_finished" },
];

async function prepare(page: Page, withApproval: boolean) {
  await post(page, "reset");
  await page.goto("/");
  const phone = (page.viewportSize()?.width ?? 1360) <= 600;
  // Two more Claude Code sessions with prompts, so the list shows the states; then back to the first one.
  for (const [i, more] of MORE.entries()) {
    if (phone) await page.locator(".drawer-btn").click();
    await page.getByRole("button", { name: "+ New session" }).click();
    await page.getByRole("group", { name: "Choose a harness" }).getByRole("button", { name: "Claude Code" }).click();
    const id = i === 0 ? "c3d4e5f607182930" : `f${String(i + 1).padStart(15, "0")}`;
    await expect(page.getByRole("region", { name: new RegExp(`Terminal: Claude Code ${id.slice(0, 6)}`) })).toBeVisible();
    await post(page, "prompt", { session: id, prompt: more.prompt, status: more.status });
  }
  if (phone) await page.locator(".drawer-btn").click();
  await page.getByRole("button", { name: /^Claude Code: Refactor the login route/ }).click();
  const pane = page.getByRole("region", { name: /Terminal: Claude Code a1b2c3/ });
  await expect(pane.locator(".xterm-rows")).toContainText("histarium mock");
  await post(page, "term-send", { text: SCREEN, session: "a1b2c3d4e5f60718" });
  if (withApproval) await post(page, "approval", { operation: { kind: "egress", host: "registry.npmjs.org", port: 443 } });
  await page.waitForTimeout(500);
}

for (const scheme of ["light", "dark"] as const) {
  test.describe(scheme, () => {
    test.use({ colorScheme: scheme, viewport: { width: 1360, height: 860 } });
    test(`terminals ${scheme}`, async ({ page }) => {
      await prepare(page, true);
      await page.screenshot({ path: `${OUT}desktop-terminals-${scheme}.png` });
    });
    test(`changes ${scheme}`, async ({ page }) => {
      await prepare(page, false);
      await page.getByRole("tab", { name: "File changes" }).click();
      await page.getByRole("button", { name: /src\/server\.ts/ }).click();
      await expect(page.getByRole("region", { name: /^Diff of src\/server\.ts/ })).toBeVisible();
      await page.waitForTimeout(400);
      await page.screenshot({ path: `${OUT}desktop-changes-${scheme}.png` });
    });
    test(`graph ${scheme}`, async ({ page }) => {
      await prepare(page, false);
      await page.getByRole("tab", { name: "Agent graph" }).click();
      // While the Explore subagent ran, with its detail open and its Grep result expanded.
      await page.getByRole("group", { name: "Run player" }).getByRole("button", { name: "Pause" }).click();
      const scrubber = page.getByRole("slider", { name: "Run time" });
      await scrubber.fill(String(Number(await scrubber.getAttribute("max")) - 2400 * 1000));
      await page.locator(".graph-svg").getByRole("button", { name: /^Explore:/ }).click();
      await page.getByRole("list", { name: "Timeline of Explore" }).locator(".tl-head").nth(2).click();
      await page.waitForTimeout(400);
      await page.screenshot({ path: `${OUT}desktop-graph-${scheme}.png` });
    });
  });
}

test.describe("phone", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, colorScheme: "light" });
  test("phone terminals", async ({ page }) => {
    await prepare(page, true);
    await page.screenshot({ path: `${OUT}phone-terminals-light.png` });
    await page.locator(".drawer-btn").click();
    await page.waitForTimeout(300);
    await page.screenshot({ path: `${OUT}phone-sessions-light.png` });
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Session actions" }).click();
    await page.waitForTimeout(200);
    await page.screenshot({ path: `${OUT}phone-actions-light.png` });
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Open the menu" }).click();
    await page.waitForTimeout(300);
    await page.screenshot({ path: `${OUT}phone-menu-light.png` });
  });
  test("phone graph", async ({ page }) => {
    await prepare(page, false);
    await page.getByRole("tab", { name: "Agent graph" }).click();
    await page.locator(".graph-svg").getByRole("button", { name: /^Claude Code:/ }).tap();
    await page.waitForTimeout(400);
    await page.screenshot({ path: `${OUT}phone-graph-light.png` });
  });
});

test.describe("guide and settings", () => {
  test.use({ viewport: { width: 1360, height: 860 }, colorScheme: "light" });
  test("guide", async ({ page }) => {
    await prepare(page, false);
    await page.getByRole("button", { name: "Guide" }).click();
    await page.waitForTimeout(300);
    await page.screenshot({ path: `${OUT}desktop-guide-light.png` });
  });
  test("settings and the security bar expanded", async ({ page }) => {
    await prepare(page, false);
    await page.locator(".events-bar").click();
    await page.getByRole("button", { name: "Settings", exact: true }).click();
    await page.waitForTimeout(300);
    await page.screenshot({ path: `${OUT}desktop-settings-light.png` });
  });
});

test("sign-in", async ({ page }) => {
  await post(page, "set", { authenticated: false, enrolled: true });
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Sign in with passkey" })).toBeVisible();
  await page.screenshot({ path: `${OUT}sign-in.png`, clip: { x: 0, y: 0, width: 1360, height: 520 } });
});
