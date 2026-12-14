import { expect, test, type Page } from "@playwright/test";

const MOCK = "http://localhost:8765";
const mock = async (page: Page, path: string, body?: unknown) =>
  (await page.request.post(`${MOCK}/__mock/${path}`, { data: body ?? {} })).json();
const mockState = async (page: Page) => (await page.request.get(`${MOCK}/__mock/state`)).json();

// A passkey assertion stand-in: the mock server accepts any verify body.
const STUB_PASSKEY = `
  navigator.credentials.get = async () => ({
    id: "stub", rawId: new ArrayBuffer(4), type: "public-key", authenticatorAttachment: "platform",
    response: {}, getClientExtensionResults: () => ({}),
    toJSON: () => ({ id: "stub", rawId: "AAAA", type: "public-key",
      response: { clientDataJSON: "AA", authenticatorData: "AA", signature: "AA" }, clientExtensionResults: {} }),
  });
`;

let violations: string[] = [];

test.beforeEach(async ({ page }) => {
  await mock(page, "reset");
  violations = [];
  page.on("console", (m) => {
    // "Failed to load resource" is Chrome logging the 403/dropped stream these tests provoke on purpose.
    if (/failed to load resource/i.test(m.text())) return;
    if (m.type() === "error" || /content security policy/i.test(m.text())) violations.push(m.text());
  });
  page.on("pageerror", (e) => violations.push(String(e)));
  await page.addInitScript(STUB_PASSKEY);
});

test.afterEach(() => {
  expect(violations, "no console errors or CSP violations").toEqual([]);
});

const openApp = async (page: Page) => {
  await page.goto("/");
  await expect(page.getByRole("navigation", { name: "Projects" })).toBeVisible();
};

test("project list, sessions, and a live coloured terminal under the strict CSP", async ({ page }) => {
  await openApp(page);
  const nav = page.getByRole("navigation", { name: "Projects" });
  await expect(nav.getByRole("button", { name: /web-app/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Codex: .*status unavailable$/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "+ New session" })).toBeEnabled();
  await expect(page.locator(".conn-lost")).toHaveCount(0);

  const pane = page.getByRole("region", { name: /Terminal: Claude Code/ });
  await expect(pane.locator(".xterm-rows")).toContainText("histarium mock");
  // ANSI colour comes from xterm's injected <style>: it only works through the adopted-stylesheet shim.
  const red = pane.locator(".xterm-fg-1").first();
  await expect(red).toHaveCSS("color", "rgb(143, 42, 28)");
  // True colour: xterm writes it as a style attribute, which the shim turns into CSSOM (no CSP violation).
  await mock(page, "term-send", { text: "\x1b[38;2;10;200;30mtruecolour\x1b[0m\r\n", session: SID1 });
  await expect(pane.locator(".xterm-rows span", { hasText: "truecolour" })).toHaveCSS("color", "rgb(10, 200, 30)");

  // Resizes go out as control frames within the server's limits.
  await expect.poll(async () => (await mockState(page)).resizes.length).toBeGreaterThan(0);
  const [resize] = (await mockState(page)).resizes;
  expect(resize.type).toBe("resize");
  expect(resize.cols).toBeGreaterThanOrEqual(20);
  expect(resize.rows).toBeGreaterThanOrEqual(5);

  await pane.locator(".xterm-helper-textarea").focus();
  await page.keyboard.type("ls");
  await expect.poll(async () => (await mockState(page)).inputs.join("")).toContain("ls");
});

test("hostile terminal output cannot set the title, write the clipboard or make links", async ({ page }) => {
  await openApp(page);
  const pane = page.getByRole("region", { name: /Terminal: Claude Code/ });
  await expect(pane.locator(".xterm-rows")).toContainText("histarium mock");
  await page.evaluate(() => {
    (window as unknown as { clipboardWrites: string[] }).clipboardWrites = [];
    navigator.clipboard.writeText = async (t: string) => void (window as unknown as { clipboardWrites: string[] }).clipboardWrites.push(t);
  });
  const payload = [
    "\x1b]0;PWNED TITLE\x07", "\x1b]2;PWNED TITLE\x1b\\", // window title
    "\x1b]52;c;cHduZWQ=\x07", // clipboard write
    "\x1b]8;;https://evil.example/\x07click-me\x1b]8;;\x07", // hyperlink
    "\x1b]1337;File=name=eC50eHQ=;inline=1:AAAA\x07", // iTerm download/image
    "\x1b[21t", // report window title into stdin
    "after-hostile-output\r\n",
  ].join("");
  await mock(page, "term-send", { text: payload });
  await expect(pane.locator(".xterm-rows")).toContainText("after-hostile-output");
  await expect(pane.locator(".xterm-rows")).toContainText("click-me"); // text stays, target is dropped
  expect(await page.title()).toBe("Histarium");
  expect(await page.evaluate(() => (window as unknown as { clipboardWrites: string[] }).clipboardWrites)).toEqual([]);
  await expect(pane.locator("a")).toHaveCount(0);
  expect((await mockState(page)).inputs.join("")).not.toContain("PWNED"); // nothing was typed back
});

test("approval banner shows the exact operation, Approve once sends the digest, the API confirms", async ({ page }) => {
  await openApp(page);
  await mock(page, "approval", { operation: { kind: "egress", host: "api.example.com", port: 443 } });
  const banner = page.getByRole("region", { name: /Approval needed for web-app/ });
  await expect(banner).toContainText("api.example.com:443");
  await banner.getByRole("button", { name: "Approve once" }).click();
  await expect(page.getByRole("heading", { name: "Confirm with your passkey" })).toBeVisible();
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(banner).toHaveCount(0);
  const state = await mockState(page);
  expect(state.decisions[0]).toMatchObject({ verdict: "approve", operation_digest: "a".repeat(64), sandbox: "web-app" });
});

test("emergency freeze, then Resume continues the same sessions with a passkey", async ({ page }) => {
  await openApp(page);
  const head = page.locator("header.sandbox-head");
  await head.getByRole("button", { name: "Emergency freeze", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("freeze timeout (60 min");
  await dialog.getByRole("button", { name: "Freeze now" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Last stop" })).toContainText("freeze confirmed");
  await expect(page.getByRole("status").filter({ hasText: "Last stop" })).toContainText("2 sessions suspended");
  // Visible text next to the frozen state: how long until Histarium shuts it down (no hover needed).
  await expect(head.locator(".freeze-countdown")).toHaveText(/^shut down in (59|60) min$|^shut down in 1 h 00 min$/);
  await expect(page.locator(".head-note.cut")).toContainText("Frozen (Emergency freeze");
  await expect(head.getByRole("button", { name: "Emergency freeze" })).toHaveCount(0);
  await head.getByRole("button", { name: "Resume", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Confirm with your passkey" })).toBeVisible();
  await expect(page.getByText("Resuming continues the same processes and sessions", { exact: false }).first()).toBeVisible();
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(head.getByRole("button", { name: "Emergency freeze", exact: true })).toBeVisible();
  await expect(head.locator(".freeze-countdown")).toHaveCount(0);
  await expect(rows(page)).toHaveCount(2); // the same sessions
  // The freeze closed the shown terminal's connection; after the Resume it attaches to the same session again.
  await expect(page.getByRole("region", { name: A }).locator(".term-overlay")).toHaveCount(0);
  expect((await mockState(page)).attaches.filter((id: string) => id === SID1).length).toBeGreaterThanOrEqual(2);
  expect((await mockState(page)).stopCalls).toEqual([{ route: "security-stop" }, { route: "resume" }]);
});

test("a run over its budget waits for Continue with a passkey", async ({ page }) => {
  await openApp(page);
  await mock(page, "budget-reached");
  const banner = page.getByRole("region", { name: "Budget reached for web-app" });
  await expect(banner).toContainText("This run has used 2,104,332 of 2,000,000 tokens, 57 tool calls.");
  await banner.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("Continue web-app past its budget", { exact: false }).first()).toBeVisible();
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(banner).toHaveCount(0);
  expect((await mockState(page)).stopCalls).toEqual([{ route: "budget/continue" }]);
});

test("emergency freeze, then shut down needs step-up and cuts it off; Start then asks for the passkey", async ({ page }) => {
  await openApp(page);
  const head = page.locator("header.sandbox-head");
  await head.getByRole("button", { name: "Emergency freeze", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Freeze now" }).click();
  await expect(head.getByRole("button", { name: "Resume", exact: true })).toBeVisible();
  await expect(head.getByRole("button", { name: "Start", exact: true })).toHaveCount(0); // the frozen container exists
  await head.getByRole("button", { name: "Shut down", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Confirm with your passkey" })).toBeVisible();
  await expect(page.getByText("destroy its frozen container", { exact: false }).first()).toBeVisible();
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Last stop" })).toContainText("shut down confirmed");
  await expect(head.getByText("access cut off", { exact: true })).toBeVisible();
  await expect(page.locator(".head-note.cut")).toHaveText("Cut off after a security stop: Start asks for your passkey, and earlier tokens stay revoked.");
  const start = head.getByRole("button", { name: "Start", exact: true });
  await expect(start).toBeEnabled(); // one action: Start, which asks for the passkey
  await start.click();
  await expect(page.getByText("after a security stop", { exact: false }).first()).toBeVisible();
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(head.getByRole("button", { name: "Shut down", exact: true })).toBeVisible();
  await expect(head.getByText("access cut off", { exact: true })).toHaveCount(0);
  const calls = (await mockState(page)).stopCalls;
  expect(calls).toEqual([
    { route: "security-stop" },
    { route: "stop" }, // refused once (step-up), then retried after the passkey
    { route: "stop" },
    { route: "start" }, // after the passkey
  ]);
});

test("a start the launcher refuses shows its reason, its message and where the details are", async ({ page }) => {
  await mock(page, "set", {
    startRefusal: { reason: "operator_on_sandbox_network", message: "the operator container is attached to a sandbox network" },
  });
  await openApp(page);
  const lifecycle = page.locator("header.sandbox-head [data-slot=lifecycle] button");
  await lifecycle.click(); // shut down (running, not cut off: no passkey)
  await expect(lifecycle).toHaveAccessibleName("Start");
  await lifecycle.click();
  const alert = page.getByRole("alert");
  await expect(alert).toContainText(
    "Start failed: the operator container is attached to a sandbox network (operator_on_sandbox_network)",
  );
  await expect(alert).toContainText("Details: sudo journalctl -u histarium-launcher on the host");
  await expect(alert.locator("code")).toHaveText("sudo journalctl -u histarium-launcher");
});

const slotBoxes = async (page: Page) => {
  const head = page.locator("header.sandbox-head");
  const lifecycle = await head.locator("[data-slot=lifecycle]").boundingBox();
  const security = await head.locator("[data-slot=security]").boundingBox();
  return { lifecycle, security };
};

const passkey = async (page: Page) => {
  await expect(page.getByRole("heading", { name: "Confirm with your passkey" })).toBeVisible();
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
};

test("header slots keep their places in every state", async ({ page }) => {
  await openApp(page);
  const head = page.locator("header.sandbox-head");
  const lifecycle = head.locator("[data-slot=lifecycle] button");
  const security = head.locator("[data-slot=security] button");
  const expected = await slotBoxes(page);
  const same = async () => expect(await slotBoxes(page)).toEqual(expected);

  // running
  await expect(lifecycle).toHaveAccessibleName("Shut down");
  await expect(security).toHaveAccessibleName("Emergency freeze");
  // frozen: the container exists, so Shut down (with a passkey); Resume in the security slot
  await security.click();
  await page.getByRole("dialog").getByRole("button", { name: "Freeze now" }).click();
  await expect(security).toHaveAccessibleName("Resume");
  await expect(lifecycle).toHaveAccessibleName("Shut down");
  await expect(lifecycle).toBeEnabled();
  await same();
  // resumed: running again, Emergency freeze back
  await security.click();
  await passkey(page);
  await expect(security).toHaveAccessibleName("Emergency freeze");
  await expect(lifecycle).toHaveAccessibleName("Shut down");
  await same();
  // frozen again, then shut down: cut off, Start (which asks for the passkey), Emergency freeze in its slot
  await security.click();
  await page.getByRole("dialog").getByRole("button", { name: "Freeze now" }).click();
  await lifecycle.click();
  await passkey(page);
  await expect(lifecycle).toHaveAccessibleName("Start");
  await expect(lifecycle).toBeEnabled();
  await expect(head.locator("[data-slot=lifecycle]")).toHaveAttribute("title", /needs a passkey confirmation/i);
  await expect(security).toHaveAccessibleName("Emergency freeze");
  await same();
  // started again (after the passkey)
  await lifecycle.click();
  await passkey(page);
  await expect(lifecycle).toHaveAccessibleName("Shut down");
  await same();
});

const SID1 = "a1b2c3d4e5f60718"; // Claude Code, with a long last prompt (the newest of the two)
const SID2 = "b2c3d4e5f6071829"; // Codex, no prompt yet, no hooks
const NEW1_ID = "c3d4e5f607182930"; // the mock's first new session
const NEW2_ID = "f000000000000002"; // its second
const A = /Terminal: Claude Code a1b2c3/;
const CODEX = /Terminal: Codex b2c3d4/;
const NEW1 = /Terminal: Claude Code c3d4e5/;
const LONG_PROMPT =
  "Refactor the login route to use the new session middleware, then add tests for the expired-token and wrong-audience cases and update the docs";

const list = (page: Page) => page.getByRole("complementary", { name: "Sessions" });
const rows = (page: Page) => list(page).locator("button.session-row");
const row = (page: Page, name: RegExp | string) => list(page).getByRole("button", { name });
const toolbar = (page: Page) => page.getByRole("toolbar", { name: "Session" });
const shownPanes = (page: Page) => page.locator(".term-stack > .pane:not([hidden])");
const box = async (page: Page, name: RegExp | string) => {
  const b = await page.getByRole("region", { name }).boundingBox();
  if (!b) throw new Error(`no box for ${name}`);
  return b;
};

test("the menu lists sandboxes only, with read-only details", async ({ page }) => {
  await openApp(page);
  const nav = page.getByRole("navigation", { name: "Projects" });
  await expect(nav.getByRole("button", { name: /web-app/ })).toBeVisible();
  await expect(nav.getByRole("button", { name: /data-pipeline.*shut down/ })).toBeVisible();
  await expect(nav.getByRole("button", { name: /New session|Claude Code/ })).toHaveCount(0); // no sessions, no actions
  await nav.getByText("Details").first().click();
  const details = nav.locator(".project-details").first();
  await expect(details).toContainText("aws-key block");
  await expect(details).toContainText("private-key stop sandbox");
  await expect(details).toContainText("prod-db warn");
  await expect(details).toContainText("github.com, registry.npmjs.org");
  await expect(details).toContainText("16384 MiB, 8 CPUs, 1024 processes");
  await expect(details.getByRole("button")).toHaveCount(0);
  await nav.getByRole("button", { name: /data-pipeline/ }).click();
  await expect(page.getByText("The sandbox is shut down.", { exact: false })).toBeVisible();
  await expect(page.getByText("Use /resume inside Claude Code to continue an earlier conversation.")).toBeVisible();
  await expect(page.getByRole("button", { name: "+ New session" })).toBeDisabled();
  await expect(page.locator("header.sandbox-head [data-slot=lifecycle] button")).toHaveAccessibleName("Start");
});

test("the sandbox header is one compact line without the facts panel", async ({ page }) => {
  await openApp(page);
  const head = page.locator("header.sandbox-head");
  expect((await head.boundingBox())!.height).toBeLessThan(56);
  await expect(head).not.toContainText("Workspace");
  await expect(head).not.toContainText("Egress");
  await expect(head.locator("dl")).toHaveCount(0);
  await expect(page.locator(".head-note.cut")).toHaveCount(0); // no hint while nothing needs deciding
  await expect(head.locator("[data-slot=security]")).toHaveAttribute("title", /suspends all access/i);
});

// The page never scrolls: only the terminal, the session list and the tab views' own panes do.
const VIEWPORTS: [number, number][] = [
  [1360, 860], [1280, 600], [1024, 480], [900, 420], [844, 390], [700, 360], [390, 844], [390, 600], [360, 560],
];
const pageScroll = (page: Page) =>
  page.evaluate(() => {
    window.scrollTo(0, 10_000);
    const main = document.querySelector(".main") as HTMLElement;
    return {
      doc: document.documentElement.scrollHeight - document.documentElement.clientHeight,
      body: document.body.scrollHeight - document.body.clientHeight,
      scrollY: window.scrollY,
      main: main.scrollHeight - main.clientHeight,
    };
  });

const onScreen = async (page: Page, width: number, height: number, minTerminal: number) => {
  const at = `${width}x${height}`;
  expect(await pageScroll(page), at).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
  // The last action on the toolbar: Close on desktop, the ⋯ menu that holds it on a phone.
  const last = width <= 600 ? { name: "Session actions" } : { name: "Close", exact: true };
  const close = (await toolbar(page).getByRole("button", last).boundingBox())!;
  expect(close.y + close.height, `Close on screen at ${at}`).toBeLessThanOrEqual(height);
  const term = (await page.getByRole("region", { name: A }).locator(".term").boundingBox())!;
  expect(term.height, `terminal height at ${at}`).toBeGreaterThan(minTerminal);
  expect(term.y + term.height, `terminal on screen at ${at}`).toBeLessThanOrEqual(height);
};

test("the page never scrolls, and the toolbar and the terminal stay on screen, at any window size", async ({ page }) => {
  await openApp(page);
  for (const [width, height] of VIEWPORTS) {
    await page.setViewportSize({ width, height });
    await page.waitForTimeout(120);
    await onScreen(page, width, height, height >= 600 ? 100 : 40);
  }
  // An approval banner takes room first (it is urgent; on a short phone it may squeeze the terminal out until it is
  // answered); the page still does not scroll and the toolbar stays reachable.
  await mock(page, "approval", { operation: { kind: "egress", host: "registry.npmjs.org", port: 443 } });
  await expect(page.getByRole("region", { name: /Approval needed/ })).toBeVisible();
  for (const [width, height, min] of [[1280, 600, 100], [900, 420, 20], [390, 844, 100], [390, 600, -1]] as const) {
    await page.setViewportSize({ width, height });
    await page.waitForTimeout(120);
    await onScreen(page, width, height, min);
  }
  // The other views scroll inside their own pane, not the page.
  await page.setViewportSize({ width: 1024, height: 480 });
  await page.getByRole("tab", { name: "File changes" }).click();
  await page.getByRole("button", { name: /src\/server\.ts/ }).click();
  expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
});

test("one session is shown; selecting a row switches; rows show the prompt on one line with a tooltip", async ({ page }) => {
  await openApp(page);
  await expect(rows(page)).toHaveCount(2);
  await expect(shownPanes(page)).toHaveCount(1);
  await expect(page.getByRole("region", { name: A }).locator(".xterm-rows")).toContainText("histarium mock");
  // Newest first; the shown session is marked and named in the toolbar.
  const claude = row(page, /^Claude Code: Refactor the login route/);
  const codex = row(page, /^Codex: New session · \d\d:\d\d\. status unavailable/);
  await expect(rows(page).nth(0)).toHaveAttribute("aria-current", "true");
  await expect(claude).toHaveAttribute("title", LONG_PROMPT); // the full text in a tooltip
  await expect(codex).toBeVisible();
  const text = claude.locator(".row-text");
  const metrics = await text.evaluate((el) => ({ scroll: el.scrollWidth, client: el.clientWidth, height: el.getBoundingClientRect().height }));
  expect(metrics.scroll).toBeGreaterThan(metrics.client); // truncated with an ellipsis
  expect(metrics.height).toBeLessThan(24); // one line
  await expect(claude.locator("svg[data-icon=claude-code]")).toHaveCount(1);
  await expect(codex.locator("svg[data-icon=codex]")).toHaveCount(1);
  await expect(toolbar(page)).toContainText("Claude Code");
  await expect(toolbar(page).locator(".term-title")).toHaveAttribute("title", `Claude Code: ${LONG_PROMPT}`);
  await expect(toolbar(page).locator("button")).toHaveText(["", "Interrupt", "Attach", "Close"]); // toggle, then plain buttons
  await expect(page.getByRole("button", { name: "Pane actions" })).toHaveCount(0);

  await codex.click();
  await expect(page.getByRole("region", { name: CODEX })).toBeVisible();
  await expect(page.getByRole("region", { name: A })).toBeHidden();
  await expect(shownPanes(page)).toHaveCount(1);
  await expect(codex).toHaveAttribute("aria-current", "true");
  await expect(toolbar(page)).toContainText("Codex");
  await expectFitted(page, CODEX, SID2);
  // Back to Claude Code: still mounted, so no new attachment and no replay.
  const attaches = (await mockState(page)).attaches.length;
  await claude.click();
  await expect(page.getByRole("region", { name: A })).toBeVisible();
  await expectFitted(page, A, SID1);
  expect((await mockState(page)).attaches.length).toBe(attaches);

  // A new prompt (UserPromptSubmit through the live stream) replaces the row's text.
  await mock(page, "prompt", { session: SID2, prompt: "Run the linter and fix what it finds" });
  await expect(row(page, /^Codex: Run the linter and fix what it finds\. working/)).toBeVisible();
});

test("keyboard: arrows and Enter in the list, Ctrl-Space then up, down and c", async ({ page }) => {
  await openApp(page);
  await expect(page.getByRole("region", { name: A }).locator(".xterm-rows")).toContainText("histarium mock");
  await rows(page).nth(0).focus();
  await page.keyboard.press("ArrowDown");
  await expect(rows(page).nth(1)).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("region", { name: CODEX })).toBeVisible();
  await page.keyboard.press("Control+Space");
  await expect(list(page).getByText(/Ctrl-Space: ↑ ↓ switch/)).toBeVisible();
  await page.keyboard.press("ArrowUp");
  await expect(page.getByRole("region", { name: A })).toBeVisible();
  await page.keyboard.press("Control+Space");
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("region", { name: CODEX })).toBeVisible();
  await page.keyboard.press("Control+Space");
  await page.keyboard.press("c");
  const picker = page.getByRole("group", { name: "Choose a harness" });
  await expect(picker.getByRole("button", { name: "Claude Code" })).toBeFocused(); // two harnesses here: pick one
  await expect(picker.getByRole("button", { name: "Codex" }).locator("svg[data-icon=codex]")).toHaveCount(1);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("region", { name: NEW1 })).toBeVisible();
  await expect(rows(page)).toHaveCount(3);
  await expect(rows(page).nth(0)).toHaveAttribute("aria-current", "true"); // the newest, on top
  await expect(rows(page).nth(0)).toHaveAccessibleName(/^Claude Code: New session/);
  const state = await mockState(page);
  expect(state.sessionOpens).toEqual([{ harness: "claude-code", cols: 120, rows: 40 }]);
  expect(state.inputs.join("")).not.toMatch(/[c\x00]|\x1b\[[AB]/); // no shortcut key reached a terminal
});

test("Close in the toolbar is the only way to close; ended sessions leave the list", async ({ page }) => {
  await openApp(page);
  await expect(list(page).locator("button", { hasText: "×" })).toHaveCount(0);
  await page.getByRole("button", { name: "+ New session" }).click();
  await page.getByRole("group", { name: "Choose a harness" }).getByRole("button", { name: "Claude Code" }).click();
  await expect(page.getByRole("region", { name: NEW1 })).toBeVisible();
  await expect(rows(page)).toHaveCount(3);
  await toolbar(page).getByRole("button", { name: "Close" }).click();
  await expect(rows(page)).toHaveCount(2);
  await expect(page.getByRole("region", { name: NEW1 })).toHaveCount(0);
  expect((await mockState(page)).sessionStops).toEqual([NEW1_ID]);
  await expect(page.getByRole("region", { name: A })).toBeVisible(); // its neighbour is shown
  await expect(page.getByText(/session ended/)).toHaveCount(0); // no note for the operator's own Close

  // The Codex harness exits by itself: its row goes, with a note.
  await mock(page, "exit", { session: SID2, code: 3 });
  await expect(rows(page)).toHaveCount(1);
  await expect(row(page, /^Codex/)).toHaveCount(0);
  await expect(page.getByText(/Codex session ended: The harness exited with code 3/)).toBeVisible();
  // The shown one exits too: the list is empty and so is the terminal area.
  await mock(page, "exit", { session: SID1, code: 0 });
  await expect(rows(page)).toHaveCount(0);
  await expect(page.getByText(/No sessions are open/)).toBeVisible();
  await expect(toolbar(page).getByRole("button", { name: "Close" })).toBeDisabled();
});

// The terminal's grid against its visible box: xterm's screen element is cols x rows cells, and the runner was told
// the same size (the mock records every resize frame per session).
const geometry = (page: Page, name: RegExp | string) =>
  page.getByRole("region", { name }).evaluate((pane) => {
    const host = pane.querySelector(".term")!.getBoundingClientRect();
    const screen = pane.querySelector(".xterm-screen")?.getBoundingClientRect() ?? { width: -1, height: -1 }; // not opened yet
    return { hostW: host.width, hostH: host.height, screenW: screen.width, screenH: screen.height, domRows: pane.querySelectorAll(".xterm-rows > div").length };
  });
const lastResize = async (page: Page, session: string) =>
  ((await mockState(page)).resizes as { session: string; cols: number; rows: number }[]).filter((r) => r.session === session).at(-1);

/** The terminal's grid fills its visible area (within one cell) and the runner's PTY has the same size. */
const expectFitted = async (page: Page, name: RegExp, session: string) => {
  await expect
    .poll(async () => {
      const g = await geometry(page, name);
      const r = await lastResize(page, session);
      if (!r || g.domRows !== r.rows) return `rows: dom ${g.domRows}, runner ${r?.rows}`;
      const cellW = g.screenW / r.cols;
      const cellH = g.screenH / r.rows;
      if (g.screenH > g.hostH + 0.5 || g.hostH - g.screenH >= cellH + 0.5) return `height: screen ${g.screenH}, box ${g.hostH}`;
      if (g.screenW > g.hostW + 0.5 || g.hostW - g.screenW >= cellW + 16) return `width: screen ${g.screenW}, box ${g.hostW}`;
      return "fitted";
    })
    .toBe("fitted");
};

test("the terminal fits after selection changes, list collapse and window resize", async ({ page }) => {
  await openApp(page);
  await expect(page.getByRole("region", { name: A }).locator(".xterm-rows")).toContainText("histarium mock");
  await expectFitted(page, A, SID1);
  const before = (await lastResize(page, SID1))!;
  // Collapse the session list: wider terminal.
  await toolbar(page).getByRole("button", { name: "Hide the session list" }).click();
  await expect(list(page)).toBeHidden();
  await expectFitted(page, A, SID1);
  expect((await lastResize(page, SID1))!.cols).toBeGreaterThan(before.cols);
  // A smaller window while another session is shown; back to the first, it fits the new size.
  await toolbar(page).getByRole("button", { name: "Show the session list" }).click();
  await row(page, /^Codex/).click();
  await expectFitted(page, CODEX, SID2);
  await page.setViewportSize({ width: 1100, height: 640 });
  await expectFitted(page, CODEX, SID2);
  await row(page, /^Claude Code/).click();
  await expectFitted(page, A, SID1);
  expect((await lastResize(page, SID1))!.rows).toBeLessThan(before.rows);
  // The collapsed state is remembered; the list stays a column, never over the terminal.
  await toolbar(page).getByRole("button", { name: "Hide the session list" }).click();
  await page.reload();
  await expect(toolbar(page).getByRole("button", { name: "Show the session list" })).toBeVisible();
  await expect(list(page)).toBeHidden();
});

test("the terminal sends its size again once the harness has drawn (Claude Code misses the first while starting)", async ({ page }) => {
  await openApp(page);
  await expect(page.getByRole("region", { name: A }).locator(".xterm-rows")).toContainText("histarium mock");
  const sizes = async () =>
    ((await mockState(page)).resizes as { session: string; cols: number; rows: number }[])
      .filter((r) => r.session === SID1)
      .map((r) => `${r.cols}x${r.rows}`);
  // On attach, then the same size again after the replayed output settled (the runner turns it into SIGWINCH).
  await expect.poll(async () => {
    const sent = await sizes();
    return sent.length >= 2 && sent.at(-1) === sent.at(-2);
  }).toBe(true);
  // Typing makes output too, but the size is not sent again.
  const count = (await sizes()).length;
  await page.getByRole("region", { name: A }).locator(".xterm-helper-textarea").focus();
  await page.keyboard.type("ls");
  await expect.poll(async () => (await mockState(page)).inputs.join("")).toContain("ls");
  await page.waitForTimeout(800);
  expect(await sizes()).toHaveLength(count);
});

test("the sandbox menu collapses to a rail on desktop, the terminal re-fits, and the choice is remembered", async ({ page }) => {
  await openApp(page);
  const nav = page.getByRole("navigation", { name: "Projects" });
  await expect(page.getByRole("region", { name: A }).locator(".xterm-rows")).toContainText("histarium mock");
  await expectFitted(page, A, SID1);
  const before = (await lastResize(page, SID1))!;
  const widthBefore = (await nav.boundingBox())!.width;
  await nav.getByRole("button", { name: "Hide sandboxes" }).click();
  await expect(nav.getByRole("button", { name: "Show sandboxes" })).toHaveAttribute("aria-expanded", "false");
  await expect.poll(async () => (await nav.boundingBox())!.width).toBeLessThan(widthBefore / 3);
  await expectFitted(page, A, SID1);
  expect((await lastResize(page, SID1))!.cols).toBeGreaterThan(before.cols);
  expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
  // The rail: the toggle and a dot per sandbox (tooltip = name); a dot selects that sandbox.
  await expect(nav.getByRole("button", { name: /web-app/ })).toHaveAttribute("title", "web-app");
  await nav.getByRole("button", { name: /data-pipeline/ }).click();
  await expect(page.getByText("The sandbox is shut down.", { exact: false })).toBeVisible();
  // Remembered across a reload.
  await page.reload();
  await expect(nav.getByRole("button", { name: "Show sandboxes" })).toBeVisible();
  await expect.poll(async () => (await nav.boundingBox())!.width).toBeLessThan(widthBefore / 3);
  await nav.getByRole("button", { name: "Show sandboxes" }).click();
  await expect(nav.getByRole("button", { name: "Hide sandboxes" })).toHaveAttribute("aria-expanded", "true");
  await expect.poll(async () => (await nav.boundingBox())!.width).toBeGreaterThan(200);
  expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
});

test("the cursor line stays in view as output arrives, and the wheel scrolls back", async ({ page }) => {
  await openApp(page);
  const pane = page.getByRole("region", { name: A });
  await expect(pane.locator(".xterm-rows")).toContainText("histarium mock");
  await expectFitted(page, A, SID1);
  const lines = Array.from({ length: 150 }, (_, i) => `line-${String(i).padStart(3, "0")}`).join("\r\n");
  await mock(page, "term-send", { session: SID1, text: `${lines}\r\n$ ` });
  await expect(pane.locator(".xterm-rows")).toContainText("line-149");
  await expect(pane.locator(".xterm-rows")).not.toContainText("line-000");
  await pane.locator(".xterm").click(); // xterm draws the cursor once the terminal has had focus
  // The cursor's cell is inside the terminal box and on screen (the page itself does not hide it).
  const cursor = (await pane.locator(".xterm-cursor").boundingBox())!;
  const host = (await pane.locator(".term").boundingBox())!;
  const viewport = page.viewportSize()!;
  expect(cursor.y).toBeGreaterThanOrEqual(host.y - 0.5);
  expect(cursor.y + cursor.height).toBeLessThanOrEqual(host.y + host.height + 0.5);
  expect(cursor.y + cursor.height).toBeLessThanOrEqual(viewport.height);
  // Wheel up: the viewport shows earlier lines; new output then does not yank it back down.
  await page.mouse.move(host.x + host.width / 2, host.y + host.height / 2);
  const topLine = async () => Number((await pane.locator(".xterm-rows").textContent())?.match(/line-(\d{3})/)?.[1] ?? -1);
  const bottomTop = await topLine();
  await page.mouse.wheel(0, -300);
  await expect.poll(topLine).toBeLessThan(bottomTop);
  // Headless Chrome runs xterm's smooth wheel scrolling slowly, so keep turning the wheel until the top shows.
  const wheelUntil = async (dy: number, done: () => Promise<boolean>) => {
    for (let i = 0; i < 200 && !(await done()); i += 1) {
      await page.mouse.wheel(0, dy);
      await page.waitForTimeout(20);
    }
    expect(await done()).toBe(true);
  };
  await wheelUntil(-1200, async () => (await topLine()) === 0);
  await mock(page, "term-send", { session: SID1, text: "more output\r\n$ " });
  await page.waitForTimeout(200);
  await expect(pane.locator(".xterm-rows")).toContainText("line-000");
  // Wheel down to the bottom: following again.
  await wheelUntil(1200, async () => Boolean((await pane.locator(".xterm-rows").textContent())?.includes("more output")));
  for (let i = 0; i < 5; i += 1) await page.mouse.wheel(0, 1200); // past the last line: at the bottom
  await page.waitForTimeout(200);
  await mock(page, "term-send", { session: SID1, text: "\r\nlatest-line\r\n$ " });
  await expect(pane.locator(".xterm-rows")).toContainText("latest-line");
});

test("only selected sessions attach; the last three stay mounted, older ones reattach with their scrollback", async ({ page }) => {
  await openApp(page);
  await expect(page.getByRole("region", { name: A }).locator(".xterm-rows")).toContainText("histarium mock");
  await page.waitForTimeout(300);
  expect((await mockState(page)).attaches).toEqual([SID1]); // Codex is listed but not attached
  await page.getByRole("region", { name: A }).locator(".xterm").click();
  await page.keyboard.type("echo kept-in-scrollback");
  await expect.poll(async () => (await mockState(page)).inputs.join("")).toContain("kept-in-scrollback");
  for (const _ of [1, 2]) {
    await page.getByRole("button", { name: "+ New session" }).click();
    await page.getByRole("group", { name: "Choose a harness" }).getByRole("button", { name: "Claude Code" }).click();
  }
  await expect(rows(page)).toHaveCount(4);
  await expect(page.locator(".term-stack > .pane")).toHaveCount(3); // SID1 and the two new ones
  await expect.poll(async () => (await mockState(page)).attaches).toEqual([SID1, NEW1_ID, NEW2_ID]);
  await row(page, /^Codex/).click(); // the fourth: SID1, the least recently shown, is unmounted
  await expect(page.getByRole("region", { name: CODEX })).toBeVisible();
  await expect(page.locator(".term-stack > .pane")).toHaveCount(3);
  await expect(page.locator(".term-stack > .pane", { has: page.locator(`[aria-label="Terminal output for Claude Code a1b2c3"]`) })).toHaveCount(0);
  const attaches = (await mockState(page)).attaches.filter((id: string) => id === SID1).length;
  await row(page, /^Claude Code: Refactor/).click();
  await expect(page.getByRole("region", { name: A }).locator(".xterm-rows")).toContainText("kept-in-scrollback"); // replayed
  expect((await mockState(page)).attaches.filter((id: string) => id === SID1).length).toBe(attaches + 1);
  expect((await mockState(page)).sessionOpens).toHaveLength(2);
});

test("frozen or cut off: the list stays, the terminal is read-only, the buttons are off, under a banner", async ({ page }) => {
  await openApp(page);
  await expect(rows(page)).toHaveCount(2);
  await page.locator("header.sandbox-head").getByRole("button", { name: "Emergency freeze" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Freeze now" }).click();
  await expect(page.getByRole("status").filter({ hasText: "terminals are read-only" })).toBeVisible();
  await expect(rows(page)).toHaveCount(2);
  await expect(page.getByRole("button", { name: "+ New session" })).toBeDisabled();
  for (const name of ["Close", "Interrupt", "Attach"]) await expect(toolbar(page).getByRole("button", { name })).toBeDisabled();
  const pane = page.getByRole("region", { name: A });
  await expect(pane.locator(".term-overlay")).toContainText(/frozen/i);
  await row(page, /^Codex/).click(); // switching still works, read-only
  await expect(page.getByRole("region", { name: CODEX })).toBeVisible();
  await page.getByRole("region", { name: CODEX }).locator(".xterm").click();
  await page.keyboard.type("rm -rf");
  await page.keyboard.press("Control+Space");
  await page.keyboard.press("c");
  await page.waitForTimeout(300);
  const state = await mockState(page);
  expect(state.inputs.join("")).not.toContain("rm -rf");
  expect(state.sessionOpens).toEqual([]);
});

test("reload reselects the shown session and reattaches it with its scrollback", async ({ page }) => {
  await openApp(page);
  await row(page, /^Codex/).click();
  const codex = page.getByRole("region", { name: CODEX });
  await expect(codex.locator(".xterm-rows")).toContainText("histarium mock");
  await codex.locator(".xterm").click();
  await page.keyboard.type("echo before-reload");
  await expect.poll(async () => (await mockState(page)).inputs.join("")).toContain("before-reload");
  const attaches = (await mockState(page)).attaches.length;
  await page.reload();
  await expect(row(page, /^Codex/)).toHaveAttribute("aria-current", "true");
  await expect(page.getByRole("region", { name: CODEX }).locator(".xterm-rows")).toContainText("before-reload");
  expect((await mockState(page)).attaches.length).toBe(attaches + 1); // only the shown one reattached
  expect((await mockState(page)).sessionOpens).toEqual([]); // nothing new started
  // Once that session has ended, a reload shows the remaining one.
  await mock(page, "exit", { session: SID2, code: 0 });
  await page.reload();
  await expect(rows(page)).toHaveCount(1);
  await expect(row(page, /^Claude Code/)).toHaveAttribute("aria-current", "true");
});
// ---- replay: the player, File changes, Commits, past runs ----------------------------------------------------

const player = (page: Page) => page.getByRole("group", { name: "Run player" });
const playerTime = async (page: Page) => (await player(page).locator(".player-time").textContent()) ?? "";
const fileRow = (page: Page, path: RegExp) => page.getByRole("region", { name: "Changed files" }).getByRole("button", { name: path });
const fileRows = (page: Page) => page.getByRole("region", { name: "Changed files" }).locator(".file-row");
/** Moves the scrubber to `secondsAgo` before now (the live run started 3600 s before the mock was reset). */
const scrubTo = async (page: Page, secondsAgo: number) => {
  const scrubber = player(page).getByRole("slider", { name: "Run time" });
  const max = Number(await scrubber.getAttribute("max"));
  await scrubber.fill(String(Math.max(0, max - secondsAgo * 1000)));
};
const openFiles = async (page: Page) => {
  await openApp(page);
  await page.getByRole("tab", { name: "File changes" }).click();
  await expect(player(page)).toBeVisible();
};

test("the player follows the live run; pause, scrub, go to start, speed and play; go to end follows again", async ({ page }) => {
  await openFiles(page);
  await expect(player(page).getByRole("button", { name: "Pause" })).toBeVisible(); // following: time moves
  await expect(fileRows(page)).toHaveCount(4); // following: everything recorded so far
  const before = await playerTime(page);
  await expect.poll(() => playerTime(page)).not.toBe(before); // the clock follows now
  // ⏮ and ⏭ are icon buttons; there is no Live button.
  await expect(player(page).getByRole("button", { name: "Go to start" }).locator("svg[data-icon=start]")).toHaveCount(1);
  await expect(player(page).getByRole("button", { name: "Go to end" }).locator("svg[data-icon=end]")).toHaveCount(1);
  await expect(page.getByRole("button", { name: /^(back to )?live$/i })).toHaveCount(0);
  await player(page).getByRole("button", { name: "Pause" }).click();
  await expect(player(page).getByRole("button", { name: "Play" })).toBeVisible();
  const paused = await playerTime(page);
  await page.waitForTimeout(1300);
  expect(await playerTime(page)).toBe(paused);
  await player(page).getByRole("button", { name: "Go to start" }).click();
  await expect(page.getByText("No files changed yet")).toBeVisible();
  for (let i = 0; i < 3; i++) await player(page).getByRole("button", { name: /^Speed/ }).click();
  await expect(player(page).getByRole("button", { name: /^Speed/ })).toHaveText("8×");
  const start = await playerTime(page);
  await player(page).getByRole("button", { name: "Play" }).click();
  await expect(player(page).getByRole("button", { name: "Pause" })).toBeVisible();
  await expect.poll(() => playerTime(page)).not.toBe(start);
  await player(page).getByRole("button", { name: "Pause" }).click();
  await scrubTo(page, 2700); // after the first edit of src/server.ts only
  await expect(fileRows(page)).toHaveCount(1);
  await expect(fileRow(page, /src\/server\.ts/).locator(".counts")).toHaveText("+1 −1");
  await player(page).getByRole("button", { name: "Step back 10 seconds" }).click();
  await expect(fileRows(page)).toHaveCount(1);
  await player(page).getByRole("button", { name: "Go to end" }).click();
  await expect(fileRows(page)).toHaveCount(4);
  await expect(player(page).getByRole("button", { name: "Pause" })).toBeVisible(); // following now again
  const followed = await playerTime(page);
  await expect.poll(() => playerTime(page)).not.toBe(followed);
  await expect(page.getByRole("tab", { name: "Terminals" })).toBeVisible(); // still the live run
});

test("file changes at t: counts against the run's start, versions with agents, per-version diffs, binary", async ({ page }) => {
  await openFiles(page);
  await expect(page.getByRole("heading", { name: "4 files changed" })).toBeVisible();
  await expect(fileRow(page, /src\/server\.ts/).locator(".counts")).toHaveText("+2 −1");
  await expect(fileRow(page, /src\/routes\/login\.ts/).locator(".chg")).toHaveText("A");
  await expect(fileRow(page, /docs\/old-notes\.md/).locator(".chg")).toHaveText("D");
  await expect(fileRow(page, /assets\/data\.bin/).locator(".counts")).toHaveText("binary");
  await fileRow(page, /src\/server\.ts/).click();
  const all = page.getByRole("region", { name: "Diff of src/server.ts: all changes since the run started" });
  await expect(all.locator(".dl.add")).toHaveCount(2);
  await expect(all.locator(".dl.remove")).toHaveCount(1);
  const versions = page.getByRole("list", { name: "Versions of src/server.ts" }).locator(".version-row");
  await expect(versions).toHaveCount(3); // "All changes" plus two versions, newest first
  await expect(versions.nth(1)).toContainText("unattributed");
  await expect(versions.nth(2)).toContainText("Claude Code session (inferred)");
  await versions.nth(2).click(); // the first edit only
  const edit = page.getByRole("region", { name: /^Diff of src\/server\.ts: the edit at / });
  await expect(edit.locator(".dl.add")).toHaveText(["+const port = Number(process.env.PORT ?? 3000);"]);
  await expect(edit.locator(".dl.remove")).toHaveText(["−const port = 3000;"]);
  // Scrubbing back before the second edit: the file's state and versions at that time.
  await player(page).getByRole("button", { name: "Pause" }).click();
  await fileRow(page, /src\/server\.ts/).click();
  await scrubTo(page, 2100);
  await expect(fileRow(page, /src\/server\.ts/).locator(".counts")).toHaveText("+1 −1");
  await expect(page.getByRole("list", { name: "Versions of src/server.ts" }).locator(".version-row")).toHaveCount(2);
});

test("a new file version on the live stream appears while following; nothing is refetched while time stands still", async ({ page }) => {
  await openFiles(page);
  await expect(fileRows(page)).toHaveCount(4);
  await page.waitForTimeout(1000);
  const fetched = (await mockState(page)).runRequests.filter((r: string) => r.startsWith("files")).length;
  await page.waitForTimeout(1000);
  expect((await mockState(page)).runRequests.filter((r: string) => r.startsWith("files")).length).toBe(fetched); // following, no news
  await mock(page, "run-entry", { path: "README.md", change: "added", text: "hello\n" });
  await expect(fileRows(page)).toHaveCount(5);
  await expect(fileRow(page, /README\.md/).locator(".counts")).toHaveText("+1 −0");
  // Paused in the past, a new entry does not change what is shown.
  await scrubTo(page, 2700);
  await expect(fileRows(page)).toHaveCount(1);
  await mock(page, "run-entry", { path: "LATER.md", change: "added" });
  await page.waitForTimeout(800);
  await expect(fileRows(page)).toHaveCount(1);
});

test("commits at t: observed time, the claimed date, the inferred agent", async ({ page }) => {
  await openApp(page);
  await page.getByRole("tab", { name: "Commits" }).click();
  const list = page.locator(".commit-list li");
  await expect(list).toHaveCount(1);
  await expect(list.first()).toContainText("Add login route");
  await expect(list.first()).toContainText("Claude Code session (inferred from its git commit call)");
  await expect(list.first()).toContainText(/seen \d\d:\d\d:\d\d · claimed /);
  await player(page).getByRole("button", { name: "Pause" }).click();
  await scrubTo(page, 2100); // before the commit was seen
  await expect(page.getByText("No commits yet")).toBeVisible();
  await player(page).getByRole("button", { name: "Go to end" }).click();
  await mock(page, "run-entry", { kind: "commit", message: "Second commit" });
  await expect(list).toHaveCount(2);
  await expect(list.first()).toContainText("Second commit");
});

test("past runs: no Terminals, the run's range, the player over it, File changes, Commits, the agent graph; delete", async ({ page }) => {
  await openApp(page);
  await page.locator(".project.selected .project-runs summary").click();
  const runRows = page.locator(".project.selected .run-label");
  await expect(runRows).toHaveCount(2);
  await expect(runRows.first()).toHaveText(/^Live · since \d\d:\d\d$/);
  await runRows.nth(1).click();
  const head = page.locator("header.sandbox-head");
  await expect(head.locator(".head-run")).toContainText(/^Run .+, \d\d:\d\d↺ Replay$/);
  await expect(head.locator(".head-run")).toHaveAttribute("title", /Past run .* ended: shut down; 1 agent/);
  await expect(head.locator("[data-slot]")).toHaveCount(0); // nothing acts on the sandbox from a replay
  await expect(page.getByRole("tab", { name: "Terminals" })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "File changes" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("region", { name: /Terminal:/ })).toHaveCount(0);
  await expect(fileRows(page)).toHaveCount(1);
  await expect(fileRow(page, /notes\.txt/).locator(".counts")).toHaveText("+1 −0");
  await expect(page.getByRole("button", { name: /^(back to )?live$/i })).toHaveCount(0);
  await player(page).getByRole("button", { name: "Go to start" }).click();
  await expect(page.getByText("No files changed yet")).toBeVisible();
  await page.getByRole("tab", { name: "Commits" }).click();
  await expect(page.getByText("No commits yet")).toBeVisible();
  await player(page).getByRole("button", { name: "Play" }).click(); // 1×: not enough to reach the commit
  await expect(player(page).getByRole("button", { name: "Pause" })).toBeVisible();
  await player(page).getByRole("button", { name: "Pause" }).click();
  await scrubTo(page, 0);
  await expect(page.locator(".commit-list li")).toContainText(["Initial notes"]);
  // The same tree, read-only: at the run's end its session had closed; earlier it was alive. No "Open terminal".
  await page.getByRole("tab", { name: "Agent graph" }).click();
  await player(page).getByRole("slider", { name: "Run time" }).fill(String(4000 * 1000));
  await expect(page.getByText("No agents running at this time.")).toBeVisible();
  await player(page).getByRole("slider", { name: "Run time" }).fill(String(1000 * 1000));
  await graphNode(page, /^Claude Code: Start a notes file/).click();
  const detail = page.getByRole("complementary", { name: "Agent: Claude Code" });
  await expect(detail.getByRole("list", { name: "Timeline of Claude Code" }).locator(".tl-row")).toHaveCount(1);
  await expect(detail.getByRole("button", { name: "Open terminal" })).toHaveCount(0);
  await page.getByRole("button", { name: /^Delete the run / }).click();
  await expect(page.getByText(/Delete the run of /)).toBeVisible();
  await passkey(page);
  await expect(runRows).toHaveCount(1);
  await expect(page.getByRole("tab", { name: "Terminals" })).toBeVisible(); // back to the live run
});

// ---- the agent graph (replay step 3) ----------------------------------------------------------------------------

const graphNode = (page: Page, name: RegExp) => page.locator(".graph-svg").getByRole("button", { name });
const graphNodes = (page: Page) => page.locator(".graph-svg .node");
const agentDetail = (page: Page, label: string) => page.getByRole("complementary", { name: `Agent: ${label}` });
const openGraph = async (page: Page) => {
  await openApp(page);
  await page.getByRole("tab", { name: "Agent graph" }).click();
  await expect(page.locator(".graph-svg")).toBeVisible();
};
/** The canvas transform: translate(x y) scale(k). */
const graphView = async (page: Page) => {
  const t = (await page.locator(".graph-svg > g").getAttribute("transform")) ?? "";
  const [x, y, k] = (t.match(/-?[\d.]+/g) ?? []).map(Number);
  return { x: x ?? 0, y: y ?? 0, k: k ?? 0 };
};

test("agent graph: the agents alive now, subagents at an earlier time, the detail panel and its timeline", async ({ page }) => {
  await openGraph(page);
  // Live: the two harness sessions are roots; the Explore subagent has ended; side requests are never nodes.
  await expect(graphNodes(page)).toHaveCount(2);
  const claude = graphNode(page, /^Claude Code: Refactor the login route/);
  const codex = graphNode(page, /^Codex: Add a health check endpoint/);
  await expect(claude.locator("svg[data-icon=claude-code]")).toHaveCount(1);
  await expect(codex.locator("svg[data-icon=codex]")).toHaveCount(1);
  await expect(claude).toHaveClass(/flagged/); // a security event was credited to it
  await expect(claude.locator(".node-counts")).toHaveText("edits 1 · commits 1 · security 1");
  await expect(codex).not.toHaveClass(/flagged/);
  await expect(page.locator(".graph-svg .edge")).toHaveCount(0);
  await expect(page.locator(".graph-svg").getByRole("button", { name: /side requests|title/i })).toHaveCount(0);

  // Scrubbed back to while Explore ran: it is Claude Code's child, below it, with a connector line.
  await player(page).getByRole("button", { name: "Pause" }).click();
  await scrubTo(page, 2400);
  await expect(graphNodes(page)).toHaveCount(3);
  const explore = graphNode(page, /^Explore: Find where sessions are validated/);
  await expect(page.locator(".graph-svg .edge")).toHaveCount(1);
  expect((await explore.boundingBox())!.y).toBeGreaterThan((await claude.boundingBox())!.y + 40);
  await expect(explore.locator(".node-counts")).toHaveText("edits 1 · commits 0 · security 0");
  await expect(claude).not.toHaveClass(/flagged/); // the security event comes later

  // Its detail: identity, spawn prompt, the timeline up to the player's time; a result expands to the stored content.
  await explore.click();
  const detail = agentDetail(page, "Explore");
  await expect(detail).toBeVisible();
  await expect(explore).toHaveAttribute("aria-pressed", "true");
  await expect(detail.locator(".detail-facts")).toContainText("Parent");
  await expect(detail.locator(".detail-facts")).toContainText("Claude Code");
  await expect(detail.locator(".detail-facts")).toContainText("running at this time");
  await expect(detail.getByRole("region", { name: "Spawn prompt" })).toContainText("Find where sessions are validated");
  const timeline = detail.getByRole("list", { name: "Timeline of Explore" }).locator(".tl-row");
  await expect(timeline).toHaveCount(3); // the prompt, the Grep call and its result; the answer comes later
  await expect(timeline.nth(1)).toContainText('Grep {"pattern":"validateSession"');
  await expect(timeline.nth(2)).toContainText("Grep: [");
  await timeline.nth(2).getByRole("button").click();
  await expect(timeline.nth(2).locator(".tl-full")).toContainText("export function validateSession(token)");
  await expect(timeline.nth(2).getByRole("button")).toHaveAttribute("aria-expanded", "true");
  await expect(detail.locator(".side-requests")).toHaveCount(0); // subagents have none

  // Go to end (following again): Explore has left the tree; its panel stays, now with its end time and its answer.
  await player(page).getByRole("button", { name: "Go to end" }).click();
  await expect(graphNodes(page)).toHaveCount(2);
  await expect(detail.locator(".detail-facts")).toContainText(/Ended\s*\d\d:\d\d:\d\d/);
  await expect(timeline).toHaveCount(4);
  await detail.getByRole("button", { name: "Close the agent detail" }).click();
  await expect(detail).toHaveCount(0);

  // A session's side requests: a collapsed section of its panel, with their messages.
  await claude.click();
  const session = agentDetail(page, "Claude Code");
  const side = session.locator(".side-requests");
  await expect(side.locator("summary")).toHaveText("Side requests (1)");
  await expect(side.getByText("Write a 5-word title")).toBeHidden();
  await side.locator("summary").click();
  await expect(side.getByText("Write a 5-word title")).toBeVisible();
  await expect(session.getByRole("list", { name: "Timeline of Claude Code" })).toContainText("Agent {");
  expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
});

test("agent graph: Open terminal shows the session's terminal; a subagent routes to its parent session", async ({ page }) => {
  await openGraph(page);
  await graphNode(page, /^Codex:/).click();
  await agentDetail(page, "Codex").getByRole("button", { name: "Open terminal" }).click();
  await expect(page.getByRole("tab", { name: "Terminals" })).toHaveAttribute("aria-selected", "true");
  await expect(row(page, /^Codex/)).toHaveAttribute("aria-current", "true");
  await expect(page.getByRole("region", { name: CODEX })).toBeVisible();
  // A live subagent opens its top-level session's terminal (subagents run inside it).
  await mock(page, "run-entry", { kind: "subagent", id: "7".repeat(32), label: "Plan", prompt: "Plan the migration" });
  await page.getByRole("tab", { name: "Agent graph" }).click();
  await graphNode(page, /^Plan: Plan the migration/).click();
  await agentDetail(page, "Plan").getByRole("button", { name: "Open terminal" }).click();
  await expect(row(page, /^Claude Code/)).toHaveAttribute("aria-current", "true");
  // Closing the session ends it, and its subagent with it, in the tree.
  await toolbar(page).getByRole("button", { name: "Close" }).click();
  await expect(rows(page)).toHaveCount(1);
  await page.getByRole("tab", { name: "Agent graph" }).click();
  await expect(graphNodes(page)).toHaveCount(1);
  // No double-click shortcut: the panel opens under the pointer, and the second click never opens the terminal.
  await graphNode(page, /^Codex:/).dblclick();
  await expect(page.getByRole("tab", { name: "Agent graph" })).toHaveAttribute("aria-selected", "true");
  const panel = agentDetail(page, "Codex");
  await expect(panel.getByRole("button", { name: "Open terminal" })).toBeVisible();
  // Once its session has ended there is no Open terminal.
  await mock(page, "exit", { session: SID2, code: 0 });
  await expect(panel.getByRole("button", { name: "Open terminal" })).toHaveCount(0);
  await expect(graphNodes(page)).toHaveCount(0);
  await expect(panel.locator(".detail-facts")).toContainText(/Ended\s*\d\d:\d\d:\d\d/);
});

test("agent graph: follows the live run as subagents start and end", async ({ page }) => {
  await openGraph(page);
  await expect(graphNodes(page)).toHaveCount(2);
  await mock(page, "run-entry", { kind: "subagent", id: "8".repeat(32), label: "general-purpose", prompt: "Write the tests" });
  await expect(graphNode(page, /^general-purpose: Write the tests/)).toBeVisible();
  await expect(page.locator(".graph-svg .edge")).toHaveCount(1);
  await mock(page, "run-entry", { kind: "subagent_end", id: "8".repeat(32) });
  await expect(graphNodes(page)).toHaveCount(2);
});

const agentsList = (page: Page) => page.getByRole("region", { name: "Agents" });
const agentRow = (page: Page, name: RegExp) => agentsList(page).getByRole("button", { name });

test("agent graph: the Agents list finds short-lived agents; picking one pauses there and selects it", async ({ page }) => {
  await openGraph(page);
  const toggle = page.locator(".graph-tools").getByRole("button", { name: "Agents" });
  await expect(toggle).toHaveAttribute("aria-expanded", "false"); // collapsed by default
  await expect(agentsList(page)).toHaveCount(0);
  await expect(graphNodes(page)).toHaveCount(2); // live: the Codex threads and Explore have ended
  await toggle.click();
  await expect(agentsList(page)).toBeVisible();
  // Every agent so far, ended ones too, in start order, nested under its parent; side requests are never listed.
  const tree = agentsList(page).locator(".agent-tree");
  await expect(tree.locator(":scope > li > .agent-row .agent-row-top strong")).toHaveText(["Claude Code", "Codex"]);
  await expect(tree.locator(":scope > li").nth(0).locator("ul .agent-row strong")).toHaveText(["Explore"]);
  await expect(tree.locator(":scope > li").nth(1).locator("ul .agent-row strong")).toHaveText(["python_summary", "docs_summary"]);
  await expect(agentsList(page).getByRole("button", { name: /side requests|title/i })).toHaveCount(0);
  const python = agentRow(page, /^python_summary\. \d\d:\d\d:\d\d · 8 s$/); // no prompt: its task was encrypted
  const docs = agentRow(page, /^docs_summary: Summarize the docs folder\. \d\d:\d\d:\d\d · 12 s\. Security event$/);
  await expect(python).toBeVisible();
  await expect(docs.locator(".sec-mark")).toHaveCount(1);
  await expect(python.locator(".sec-mark")).toHaveCount(0);
  await expect(agentRow(page, /^Codex: Add a health check endpoint\. .* · running$/)).toBeVisible();
  await expect(agentRow(page, /^Explore: .* · 3 min 20 s$/)).toBeVisible();

  // Picking python_summary: the player pauses at its start, the tree shows it under Codex, its panel opens.
  await python.click();
  await expect(player(page).getByRole("button", { name: "Play" })).toBeVisible();
  const node = graphNode(page, /^python_summary/);
  await expect(node).toBeVisible();
  await expect(node).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".graph-svg .edge")).toHaveCount(1); // Codex -> python_summary (docs_summary not yet)
  await expect(agentDetail(page, "python_summary").locator(".detail-facts")).toContainText("running at this time");
  // At that time the list holds only what had started by then, and python_summary was running.
  await expect(agentRow(page, /^docs_summary/)).toHaveCount(0);
  await expect(agentRow(page, /^python_summary\. .* · running$/)).toHaveAttribute("aria-current", "true");

  // The open list is remembered per browser; closing it is too.
  await page.reload();
  await page.getByRole("tab", { name: "Agent graph" }).click();
  await expect(agentsList(page)).toBeVisible();
  await page.locator(".graph-tools").getByRole("button", { name: "Agents" }).click();
  await expect(agentsList(page)).toHaveCount(0);
  await page.reload();
  await page.getByRole("tab", { name: "Agent graph" }).click();
  await expect(page.locator(".graph-svg")).toBeVisible();
  await expect(agentsList(page)).toHaveCount(0);
  expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
});

test("agent graph: dragging the scrubber updates the tree while dragging, not only on release", async ({ page }) => {
  await openGraph(page);
  await expect(graphNodes(page)).toHaveCount(2);
  const scrubber = player(page).getByRole("slider", { name: "Run time" });
  const box = (await scrubber.boundingBox())!;
  const max = Number(await scrubber.getAttribute("max"));
  const xAt = (secondsAgo: number) => box.x + 8 + ((max - secondsAgo * 1000) / max) * (box.width - 16);
  const graphRequests = async () => ((await mockState(page)).runRequests as string[]).filter((r) => r === "graph@").length;
  const y = box.y + box.height / 2;
  await page.mouse.move(xAt(0), y);
  await page.mouse.down();
  const before = await graphRequests();
  // Back through time at a steady pace, without pausing, to while Explore ran.
  const steps = 40;
  for (let i = 1; i <= steps; i += 1) {
    await page.mouse.move(xAt((2400 * i) / steps), y);
    await page.waitForTimeout(30);
  }
  expect(await graphRequests()).toBeGreaterThanOrEqual(before + 4); // throttled requests during the drag
  // Still pressed: the tree already shows the agents alive then.
  await expect(graphNodes(page)).toHaveCount(3);
  await expect(graphNode(page, /^Explore/)).toBeVisible();
  await page.mouse.up();
  await expect(graphNodes(page)).toHaveCount(3);
});

test("agent graph: drag pans, the wheel zooms, Fit brings the tree back; a drag is not a click", async ({ page }) => {
  await openGraph(page);
  await expect(graphNodes(page)).toHaveCount(2);
  const fitted = await graphView(page);
  const canvas = (await page.locator(".graph-svg").boundingBox())!;
  const node = (await graphNode(page, /^Claude Code:/).boundingBox())!;
  // A drag that starts on a node pans and does not select it.
  await page.mouse.move(node.x + 20, node.y + 20);
  await page.mouse.down();
  await page.mouse.move(node.x + 120, node.y + 80, { steps: 5 });
  await page.mouse.up();
  await expect.poll(async () => Math.round((await graphView(page)).x - fitted.x)).toBe(100);
  await expect(page.locator(".graph-detail")).toHaveCount(0);
  await page.mouse.move(canvas.x + canvas.width / 2, canvas.y + canvas.height / 2);
  await page.mouse.wheel(0, -400);
  await expect.poll(async () => (await graphView(page)).k).toBeGreaterThan(fitted.k);
  await page.mouse.wheel(0, 2000);
  await expect.poll(async () => (await graphView(page)).k).toBeLessThan(fitted.k);
  await page.getByRole("button", { name: "Fit" }).click();
  expect(await graphView(page)).toEqual(fitted);
  expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
});

test("go to end in a past run stops at the run's end and never leaves the run; only the Runs menu switches", async ({ page }) => {
  await openApp(page);
  await page.locator(".project.selected .project-runs summary").click();
  const runRows = page.locator(".project.selected .run-label");
  await runRows.nth(1).click();
  const head = page.locator("header.sandbox-head .head-run");
  await expect(head).toContainText("Replay");
  await expect(fileRows(page)).toHaveCount(1); // a past run opens at its end
  const atEnd = await playerTime(page);
  await expect(page.getByRole("button", { name: /^(back to )?live$/i })).toHaveCount(0);
  // From the start, playing: ⏭ jumps to the end and stays paused there, in the same run.
  await player(page).getByRole("button", { name: "Go to start" }).click();
  await expect(page.getByText("No files changed yet")).toBeVisible();
  await player(page).getByRole("button", { name: "Play" }).click();
  await expect(player(page).getByRole("button", { name: "Pause" })).toBeVisible();
  await player(page).getByRole("button", { name: "Go to end" }).click();
  await expect(player(page).getByRole("button", { name: "Play" })).toBeVisible();
  await expect(fileRows(page)).toHaveCount(1);
  expect(await playerTime(page)).toBe(atEnd);
  await player(page).getByRole("button", { name: "Go to end" }).click(); // again: still there
  await page.waitForTimeout(800);
  expect(await playerTime(page)).toBe(atEnd);
  await expect(head).toContainText("Replay");
  await expect(page.getByRole("tab", { name: "Terminals" })).toHaveCount(0);
  await expect(page.locator(".project.selected .run.selected .run-label")).toHaveText(await runRows.nth(1).innerText());
  // The Runs menu is the way back to the live run.
  await runRows.first().click();
  await expect(head).toContainText("Live");
  await expect(page.getByRole("tab", { name: "Terminals" })).toBeVisible();
});

test("the tab views have no explanatory note; the Guide explains Agent graph, File changes and Commits", async ({ page }) => {
  await openApp(page);
  for (const tab of ["Agent graph", "File changes", "Commits"]) {
    await page.getByRole("tab", { name: tab }).click();
    await expect(player(page)).toBeVisible();
    await expect(page.locator(".panel p.note")).toHaveCount(0);
  }
  await expect(page.getByText(/player's time/)).toHaveCount(0);
  await page.getByRole("navigation", { name: "Projects" }).getByRole("button", { name: "Guide" }).click();
  const guide = page.getByRole("dialog", { name: "Guide" });
  await expect(guide).toContainText("inferred from the model traffic");
  await expect(guide).toContainText("compared with the workspace when the run started");
  await expect(guide).toContainText("so they are untrusted");
  await expect(guide).toContainText("⏭ follows again");
});

test("connection loss is shown, then recovers", async ({ page }) => {
  await openApp(page);
  await expect(page.locator(".conn-lost")).toHaveCount(0);
  await mock(page, "drop-live");
  await expect(page.getByText(/Connection lost/)).toBeVisible();
  await expect(page.locator(".conn-lost")).toHaveCount(0, { timeout: 15_000 });
});

test("attach uploads then types the sandbox path into the terminal", async ({ page }) => {
  await openApp(page);
  const pane = page.getByRole("region", { name: /Terminal: Claude Code/ });
  await expect(pane.locator(".xterm-rows")).toContainText("histarium mock");
  await expect(toolbar(page).getByRole("button", { name: "Attach" })).toBeEnabled();
  await toolbar(page).locator('input[type="file"]').setInputFiles({ name: "my notes.txt", mimeType: "text/plain", buffer: Buffer.from("hello") });
  await expect.poll(async () => (await mockState(page)).inputs.join("")).toContain("/attachments/my_notes.txt");
  expect((await mockState(page)).uploads[0]).toMatchObject({ contentType: "application/octet-stream", size: 5 });
});

test("enrollment screen when no device is enrolled; sign-in screen when signed out", async ({ page }) => {
  await mock(page, "set", { authenticated: false, enrolled: false });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Set up the first device" })).toBeVisible();
  await expect(page.getByLabel("Enrollment code")).toBeVisible();
  await mock(page, "set", { enrolled: true });
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Sign in with passkey" })).toBeVisible();
  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  await expect(page.getByRole("navigation", { name: "Projects" })).toBeVisible();
});

// ---- the consolidated layout: header, Guide, Settings, the security bar -------------------------------------------

test("the header: the sandbox and its live run, icon-and-label tabs, icon-only Shut down and Emergency freeze", async ({ page }) => {
  await openApp(page);
  const head = page.locator("header.sandbox-head");
  await expect(page.locator(".topbar")).toHaveCount(0); // no app bar: HISTARIUM heads the menu
  await expect(page.getByRole("navigation", { name: "Projects" }).locator(".wordmark")).toHaveText("HISTARIUM");
  await expect(head.getByRole("heading", { name: "web-app" })).toBeVisible();
  await expect(head.locator(".head-run")).toContainText(/^Run \d\d:\d\d● Live$/);
  // The tabs: an inline SVG icon and a label each, in this order; one line with the name and the buttons.
  const tabs = head.getByRole("tab");
  await expect(tabs).toHaveText(["Agent graph", "File changes", "Commits", "Terminals"]);
  const icons = ["graph", "files", "commits", "terminal"];
  for (const [i, tab] of (await tabs.all()).entries()) {
    await expect(tab.locator(`svg[data-icon=${icons[i]}]`)).toHaveCount(1);
    await expect(tab.locator(".tab-label")).toBeVisible();
  }
  expect((await head.boundingBox())!.height).toBeLessThan(56);
  // Icon-only buttons with accessible names; the freeze is red.
  const power = head.getByRole("button", { name: "Shut down", exact: true });
  const freeze = head.getByRole("button", { name: "Emergency freeze", exact: true });
  await expect(power).toHaveText("");
  await expect(power.locator("svg[data-icon=power]")).toHaveCount(1);
  await expect(freeze.locator("svg[data-icon=pause]")).toHaveCount(1);
  await expect(freeze).toHaveCSS("background-color", "rgb(143, 42, 28)");
  // The player has its own line on Agent graph, File changes and Commits, never on Terminals.
  await expect(player(page)).toHaveCount(0);
  for (const name of ["Agent graph", "File changes", "Commits"]) {
    await page.getByRole("tab", { name }).click();
    await expect(player(page)).toBeVisible();
  }
  await page.getByRole("tab", { name: "Terminals" }).click();
  await expect(player(page)).toHaveCount(0);
  // Frozen: ▶ Resume replaces the pause, and the time left before the shut down shows next to the frozen state.
  await freeze.click();
  await page.getByRole("dialog").getByRole("button", { name: "Freeze now" }).click();
  const resume = head.getByRole("button", { name: "Resume", exact: true });
  await expect(resume.locator("svg[data-icon=play]")).toHaveCount(1);
  await expect(head.locator(".head-run")).toContainText("frozen");
  await expect(head.locator(".head-run")).toContainText("shut down in");
});

test("narrow windows: the tabs show icons only, then move to a line of their own", async ({ page }) => {
  await openApp(page);
  const head = page.locator("header.sandbox-head");
  const name = head.getByRole("heading", { name: "web-app" });
  const tab = head.getByRole("tab", { name: "File changes" });
  await page.setViewportSize({ width: 1100, height: 700 });
  await expect(tab.locator(".tab-label")).toBeHidden();
  await expect(tab).toHaveAttribute("title", "File changes"); // the label stays the name and the tooltip
  let n = (await name.boundingBox())!;
  let t = (await tab.boundingBox())!;
  expect(Math.abs(t.y + t.height / 2 - (n.y + n.height / 2))).toBeLessThan(10); // still one line
  await page.setViewportSize({ width: 800, height: 700 });
  await expect(tab.locator(".tab-label")).toBeHidden();
  n = (await name.boundingBox())!;
  t = (await tab.boundingBox())!;
  expect(t.y).toBeGreaterThan(n.y + n.height - 2); // wrapped below the name
  expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
  await page.setViewportSize({ width: 1360, height: 860 });
  await expect(tab.locator(".tab-label")).toBeVisible();
});

test("the Guide explains the header, the tabs, the player, Runs, the security bar and the phone", async ({ page }) => {
  await openApp(page);
  const nav = page.getByRole("navigation", { name: "Projects" });
  await nav.getByRole("button", { name: "Guide" }).click();
  const guide = page.getByRole("dialog", { name: "Guide" });
  await expect(guide).toBeVisible();
  await expect(guide.getByRole("heading", { level: 3 })).toHaveText([
    "The header", "The tabs", "The player", "Runs in the menu", "The security bar", "Notifications", "On a phone",
  ]);
  await expect(guide).toContainText("Emergency freeze");
  await expect(guide).toContainText("Resume");
  await expect(guide).toContainText("freeze timeout");
  await expect(guide).toContainText("Open terminal");
  await expect(guide).toContainText("Option and drag on a Mac");
  await expect(guide).toContainText("Send ⏎");
  await guide.getByRole("button", { name: "Close" }).click();
  await expect(guide).toHaveCount(0);
  // Collapsed to the rail, the Guide and Settings stay.
  await nav.getByRole("button", { name: "Hide sandboxes" }).click();
  await expect(nav.getByRole("button", { name: "Guide" })).toBeVisible();
  await expect(nav.getByRole("button", { name: "Settings" })).toBeVisible();
  await nav.getByRole("button", { name: "Show sandboxes" }).click();
});

test("Settings: the theme and sign out, in a small menu at the bottom of the sandbox menu", async ({ page }) => {
  await openApp(page);
  const nav = page.getByRole("navigation", { name: "Projects" });
  const gear = nav.getByRole("button", { name: "Settings" });
  // The menu's foot is the security bar's strip.
  const foot = (await nav.locator(".sidebar-foot").boundingBox())!;
  const bar = (await page.locator(".events-bar").boundingBox())!;
  expect(Math.round(foot.y + foot.height)).toBe(Math.round(bar.y + bar.height));
  expect(Math.round(foot.height)).toBe(Math.round(bar.height + 2));
  await gear.click();
  const menu = page.getByRole("menu", { name: "Settings" });
  await expect(menu.getByRole("menuitemradio", { name: "Theme: system" })).toHaveAttribute("aria-checked", "true");
  await menu.getByRole("menuitemradio", { name: "Theme: dark" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(menu.getByRole("menuitemradio", { name: "Theme: dark" })).toHaveAttribute("aria-checked", "true"); // stays open
  await page.keyboard.press("Escape");
  await expect(menu).toHaveCount(0);
  await expect(gear).toBeFocused();
  await gear.click();
  await page.getByRole("menu", { name: "Settings" }).getByRole("menuitemradio", { name: "Theme: system" }).click();
  await page.getByRole("menu", { name: "Settings" }).getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in with passkey" })).toBeVisible();
});

const securityEvent = (seq: number, severity: string, summary: string) => ({
  kind: "security_event",
  data: {
    type: "security_event",
    seq,
    event: { event_id: `e${seq}`, sandbox: "web-app", session_id: null, source: "control_plane", kind: "egress_denied", severity,
      occurred_at: new Date().toISOString(), summary, rule_name: null, rule_action: null },
  },
});

test("the security bar: one line, N new, red for an unseen warning, remembered; approvals never collapse", async ({ page }) => {
  await openApp(page);
  const strip = page.getByRole("region", { name: "Security events" });
  const bar = strip.locator(".events-bar");
  // Collapsed by default: the count of unseen events, the latest summary, red (a critical one is unseen).
  await expect(bar).toHaveAttribute("aria-expanded", "false");
  await expect(bar).toContainText("Security events · 3 new");
  await expect(bar).toContainText("Secret rule aws-key matched");
  await expect(bar).toHaveCSS("background-color", "rgb(143, 42, 28)");
  expect((await bar.boundingBox())!.height).toBeLessThan(40);
  await bar.click();
  await expect(strip.locator(".event")).toHaveCount(3);
  await expect(strip.getByRole("button", { name: "All events" })).toBeVisible();
  await strip.getByRole("button", { name: "Collapse the security events" }).click();
  await expect(bar).toContainText(/^▲ Security events/);
  await expect(bar).not.toContainText("new");
  await expect(bar).not.toHaveCSS("background-color", "rgb(143, 42, 28)");
  // Remembered across a reload, with what was seen.
  await page.reload();
  await expect(bar).toHaveAttribute("aria-expanded", "false");
  await expect(bar).not.toContainText("new");
  // A new info event: counted, not red; a warning: red.
  await mock(page, "emit", securityEvent(10, "info", "Sandbox started again"));
  await expect(bar).toContainText("Security events · 1 new");
  await expect(bar).toContainText("Sandbox started again");
  await expect(bar).not.toHaveCSS("background-color", "rgb(143, 42, 28)");
  await mock(page, "emit", securityEvent(11, "warning", "Connection to example.org:443 refused"));
  await expect(bar).toContainText("Security events · 2 new");
  await expect(bar).toHaveCSS("background-color", "rgb(143, 42, 28)");
  // Expanded is remembered too.
  await bar.click();
  await page.reload();
  await expect(strip.getByRole("button", { name: "Collapse the security events" })).toBeVisible();
  // Approval banners are not part of it and have nothing to collapse them.
  await mock(page, "approval", { operation: { kind: "egress", host: "registry.npmjs.org", port: 443 } });
  const banner = page.getByRole("region", { name: /Approval needed/ });
  await expect(banner).toBeVisible();
  await expect(banner.getByRole("button", { name: /collapse|hide/i })).toHaveCount(0);
});

test.describe("phone layout", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

  test("header: ☰, the name over the run, ⏻ and ⏸ at touch size; icon tabs; the session line and its ⋯ menu", async ({ page }) => {
    await page.goto("/");
    const head = page.locator("header.sandbox-head");
    const pane = page.getByRole("region", { name: A });
    await expect(pane.locator(".xterm-rows")).toContainText("histarium mock");
    const term = (await pane.boundingBox())!;
    expect(term.x).toBeLessThan(2);
    expect(term.width).toBeGreaterThan(385); // full width: the session list is a drawer
    // The name over the run, in two short rows; the buttons at full touch size; the tabs on a row of their own.
    const name = (await head.getByRole("heading", { name: "web-app" }).boundingBox())!;
    const run = (await head.locator(".head-run").boundingBox())!;
    expect(run.y).toBeGreaterThanOrEqual(name.y + name.height - 2);
    await expect(head.locator(".head-run")).toContainText(/^Run \d\d:\d\d● Live$/);
    for (const label of ["Open the menu", "Shut down", "Emergency freeze"]) {
      const b = (await head.getByRole("button", { name: label, exact: true }).boundingBox())!;
      expect(b.height, label).toBeGreaterThanOrEqual(44);
      expect(b.width, label).toBeGreaterThanOrEqual(44);
    }
    const tabs = page.getByRole("tab");
    await expect(tabs).toHaveCount(4);
    for (const tab of await tabs.all()) {
      await expect(tab.locator(".tab-label")).toBeHidden(); // icons only
      expect((await tab.boundingBox())!.y).toBeGreaterThan(run.y + run.height - 2);
    }
    // One session line: the harness icon, the last prompt, the status and "▾ 2" open the session switcher.
    const line = toolbar(page).getByRole("button", { name: /^Sessions \(2 open\)\. Shown: Claude Code: Refactor/ });
    await expect(line).toContainText("Refactor the login");
    await expect(line).toContainText("▾ 2");
    await expect(line.locator("svg[data-icon=claude-code]")).toHaveCount(1);
    await expect(line.locator(".dot")).toHaveCount(1);
    await line.tap();
    await expect(list(page)).toBeVisible();
    await expect(rows(page)).toHaveCount(2);
    await expect(rows(page).nth(0)).toBeFocused();
    for (const r of await rows(page).all()) expect((await r.boundingBox())!.height).toBeGreaterThanOrEqual(44);
    await row(page, /^Codex/).tap();
    await expect(list(page)).toBeHidden(); // picking closes the drawer
    await expect(page.getByRole("region", { name: CODEX })).toBeVisible();
    await toolbar(page).getByRole("button", { name: /^Sessions/ }).tap();
    await page.keyboard.press("Escape");
    await expect(list(page)).toBeHidden();
    // ⋯ holds Interrupt, Attach file and Close session as large rows; there are no toolbar buttons for them.
    await expect(toolbar(page).getByRole("button", { name: "Interrupt" })).toHaveCount(0);
    await toolbar(page).getByRole("button", { name: "Session actions" }).tap();
    const actions = page.getByRole("menu", { name: "Session actions" });
    await expect(actions.getByRole("menuitem")).toHaveText(["Interrupt", "Attach file", "Close session"]);
    for (const item of await actions.getByRole("menuitem").all()) expect((await item.boundingBox())!.height).toBeGreaterThanOrEqual(44);
    await actions.getByRole("menuitem", { name: "Interrupt" }).tap();
    await expect(actions).toHaveCount(0);
    await expect.poll(async () => (await mockState(page)).interrupts.length).toBe(1);
    // The collapsed security bar under the terminal; nothing scrolls.
    await expect(page.locator(".events-bar")).toBeVisible();
    expect((await page.locator(".events-bar").boundingBox())!.y).toBeGreaterThan(term.y + 200);
    expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
    // ☰: the menu as a drawer, with the Guide and Settings labelled at its bottom.
    await head.getByRole("button", { name: "Open the menu" }).tap();
    const nav = page.getByRole("navigation", { name: "Projects" });
    await expect(nav).toBeVisible();
    await expect(nav.getByRole("button", { name: "Guide" })).toContainText("Guide");
    await expect(nav.getByRole("button", { name: "Settings" })).toContainText("Settings");
    await expect(nav.getByRole("button", { name: "Hide sandboxes" })).toBeHidden();
  });

  test("the key bar shows only while the keyboard is open: return is a newline, Send ⏎ is Enter, Ctrl is one-shot", async ({ page }) => {
    // A stand-in visualViewport the test can shrink, as a phone keyboard does.
    await page.addInitScript(() => {
      const vv = Object.assign(new EventTarget(), { height: window.innerHeight, width: window.innerWidth, offsetTop: 0, offsetLeft: 0, scale: 1 });
      Object.defineProperty(window, "visualViewport", { value: vv, configurable: true });
      (window as unknown as { setKeyboard: (h: number) => void }).setKeyboard = (h: number) => {
        vv.height = window.innerHeight - h;
        vv.dispatchEvent(new Event("resize"));
      };
    });
    await page.goto("/");
    const pane = page.getByRole("region", { name: A });
    await expect(pane.locator(".xterm-rows")).toContainText("histarium mock");
    const bar = page.getByRole("group", { name: "Terminal keys" });
    await expect(bar).toHaveCount(0);
    await page.evaluate(() => (window as unknown as { setKeyboard: (h: number) => void }).setKeyboard(344));
    await expect(bar).toBeVisible();
    // Right above the keyboard: the shell is fitted to the visible 500 px and the bar is its last row.
    const b = (await bar.boundingBox())!;
    expect(Math.round(b.y + b.height)).toBeLessThanOrEqual(500);
    expect(Math.round(b.y + b.height)).toBeGreaterThanOrEqual(496);
    await expect(bar.getByRole("button")).toHaveText(["Esc", "Tab", "↑", "↓", "Send ⏎", "Ctrl"]);
    for (const key of await bar.getByRole("button").all()) expect((await key.boundingBox())!.height).toBeGreaterThanOrEqual(44);
    await expect(page.locator(".events-bar")).toBeHidden(); // the keyboard needs the room
    const input = async () => (await mockState(page)).inputs.join("");
    await pane.locator(".xterm-helper-textarea").focus();
    await page.keyboard.type("ab");
    await page.keyboard.press("Enter"); // the keyboard's return: a newline in Claude Code's prompt
    await page.keyboard.type("c");
    await expect.poll(input).toContain("ab\nc");
    await bar.getByRole("button", { name: "Send (Enter)" }).click();
    await expect.poll(input).toContain("ab\nc\r");
    await expect(pane.locator(".xterm-helper-textarea")).toBeFocused(); // the keys never take the keyboard away
    const ctrl = bar.getByRole("button", { name: /^Control/ });
    await ctrl.click();
    await expect(ctrl).toHaveAttribute("aria-pressed", "true");
    await page.keyboard.type("c");
    await expect.poll(input).toContain("\r\x03");
    await expect(ctrl).toHaveAttribute("aria-pressed", "false"); // one-shot
    await page.keyboard.type("c");
    await expect.poll(input).toContain("\x03c");
    await bar.getByRole("button", { name: "Escape" }).click();
    await bar.getByRole("button", { name: "Arrow up" }).click();
    await bar.getByRole("button", { name: "Tab" }).click();
    await expect.poll(input).toContain("\x03c\x1b\x1b[A\t");
    await page.evaluate(() => (window as unknown as { setKeyboard: (h: number) => void }).setKeyboard(0));
    await expect(bar).toHaveCount(0);
    await expect(page.locator(".events-bar")).toBeVisible();
  });

  test("touch: a tap clicks when the program tracks the mouse, a drag wheels or scrolls, long-press Select/Copy and Paste", async ({ page, context }) => {
    test.setTimeout(60_000);
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await page.goto("/");
    const pane = page.getByRole("region", { name: A });
    await expect(pane.locator(".xterm-rows")).toContainText("histarium mock");
    const layer = pane.getByTestId("touch-layer");
    await expect(layer).toBeVisible();
    const screen = (await pane.locator(".xterm-screen").boundingBox())!;
    const rowsCount = await pane.locator(".xterm-rows > div").count();
    const cellH = screen.height / rowsCount;
    const cellW = await pane.evaluate((el) => {
      const row = el.querySelector(".xterm-rows > div") as HTMLElement;
      const span = document.createElement("span");
      span.textContent = "W".repeat(10);
      row.appendChild(span);
      const w = span.getBoundingClientRect().width / 10;
      span.remove();
      return w;
    });
    const at = (col: number, row: number) => ({ x: screen.x + (col + 0.5) * cellW, y: screen.y + (row + 0.5) * cellH });
    const cdp = await context.newCDPSession(page);
    const touch = (type: "touchStart" | "touchMove" | "touchEnd", p?: { x: number; y: number }) =>
      cdp.send("Input.dispatchTouchEvent", { type, touchPoints: p ? [{ x: p.x, y: p.y }] : [] });
    const input = async () => (await mockState(page)).inputs.join("");

    // No mouse tracking: a tap only focuses (the phone keyboard opens), nothing is sent.
    const quiet = await input();
    await page.touchscreen.tap(at(3, 3).x, at(3, 3).y);
    await expect(pane.locator(".xterm-helper-textarea")).toBeFocused();
    await page.waitForTimeout(100);
    expect(await input()).toBe(quiet);
    // Mouse tracking on (SGR): a tap is a click at that cell (1-based column and row), press then release.
    await mock(page, "term-send", { text: "\x1b[?1000h\x1b[?1006h", session: SID1 });
    await page.waitForTimeout(100);
    await page.touchscreen.tap(at(4, 2).x, at(4, 2).y);
    await expect.poll(input).toContain("\x1b[<0;5;3M\x1b[<0;5;3m");
    // A drag down is the wheel up (older output) at the finger, one event per line.
    await touch("touchStart", at(10, 5));
    await touch("touchMove", { x: at(10, 5).x, y: at(10, 5).y + 14 });
    await touch("touchMove", { x: at(10, 5).x, y: at(10, 5).y + 14 + 2 * cellH });
    await touch("touchEnd");
    await expect.poll(input).toMatch(/\x1b\[<64;\d+;\d+M/);
    // Tracking off: a drag scrolls xterm's own scrollback instead.
    await mock(page, "term-send", { text: "\x1b[?1000l\x1b[?1006l", session: SID1 });
    const lines = Array.from({ length: 120 }, (_, i) => `line ${String(i).padStart(3, "0")}`).join("\r\n");
    await mock(page, "term-send", { text: `\r\n${lines}\r\n`, session: SID1 });
    await expect(pane.locator(".xterm-rows")).toContainText("line 119");
    const sentBefore = (await mockState(page)).inputs.length;
    await touch("touchStart", at(10, 3));
    for (let i = 1; i <= 6; i++) await touch("touchMove", { x: at(10, 3).x, y: at(10, 3).y + i * 3 * cellH });
    await touch("touchEnd");
    await expect(pane.locator(".xterm-rows")).not.toContainText("line 119");
    expect((await mockState(page)).inputs.length).toBe(sentBefore);
    // Back to the bottom, then a fresh screen to select from.
    await mock(page, "term-send", { text: "\x1b[2J\x1b[HCOPYME here\r\n", session: SID1 });
    for (let drag = 0; drag < 2; drag++) {
      await touch("touchStart", at(10, 20));
      for (let i = 1; i <= 6; i++) await touch("touchMove", { x: at(10, 20).x, y: at(10, 20 - i * 3).y });
      await touch("touchEnd");
    }
    await expect(pane.locator(".xterm-rows")).toContainText("COPYME here");
    const copyRow = await pane.locator(".xterm-rows > div").evaluateAll((rows) => rows.findIndex((r) => r.textContent?.startsWith("COPYME")));
    expect(copyRow).toBeGreaterThanOrEqual(0);
    // Long press: [Select] [Paste]; Select starts at the press point with one handle; drag it right; Copy.
    await touch("touchStart", at(0, copyRow));
    await page.waitForTimeout(700);
    await touch("touchEnd");
    const press = page.getByRole("menu", { name: "Terminal" });
    await expect(press.getByRole("menuitem")).toHaveText(["Select", "Paste"]);
    await press.getByRole("menuitem", { name: "Select" }).tap();
    const handle = pane.locator(".sel-handle");
    await expect(handle).toBeVisible();
    const h = (await handle.boundingBox())!;
    const grip = { x: h.x + h.width / 2, y: h.y + 8 };
    await touch("touchStart", grip);
    await touch("touchMove", { x: at(3, copyRow).x, y: at(3, copyRow).y });
    await touch("touchMove", { x: at(5, copyRow).x, y: at(5, copyRow).y });
    await touch("touchEnd");
    const selection = page.getByRole("menu", { name: "Selection" });
    await expect(selection.getByRole("menuitem")).toHaveText(["Copy", "Cancel"]);
    await selection.getByRole("menuitem", { name: "Copy" }).tap();
    await expect(selection).toHaveCount(0);
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("COPYME");
    // Paste reads the clipboard on that tap and writes it to the PTY (bracketed when the program asked for it).
    await page.evaluate(() => navigator.clipboard.writeText("echo pasted"));
    await mock(page, "term-send", { text: "\x1b[?2004h", session: SID1 });
    await touch("touchStart", at(8, 8));
    await page.waitForTimeout(700);
    await touch("touchEnd");
    await press.getByRole("menuitem", { name: "Paste" }).tap();
    await expect.poll(input).toContain("\x1b[200~echo pasted\x1b[201~");
  });

  test("the player compacts to play/pause, the scrubber and ⏭; File changes and Commits work", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("tab", { name: "File changes" }).click();
    const bar = player(page);
    await expect(bar.getByRole("button", { name: "Pause" })).toBeVisible();
    await expect(bar.getByRole("slider", { name: "Run time" })).toBeVisible();
    await expect(bar.getByRole("button", { name: "Go to end" })).toBeVisible();
    await expect(page.getByRole("button", { name: /^(back to )?live$/i })).toHaveCount(0);
    for (const hidden of ["Go to start", "Step back 10 seconds"]) await expect(bar.getByRole("button", { name: hidden })).toHaveCount(0);
    await expect(bar.getByRole("button", { name: /^Speed/ })).toHaveCount(0);
    await expect(bar.locator(".player-time")).toBeVisible();
    expect((await bar.boundingBox())!.height).toBeLessThan(60); // one line
    expect((await bar.boundingBox())!.width).toBeLessThanOrEqual(390);
    // Go to start, step back and speed are in a small menu.
    await bar.getByRole("button", { name: "More player controls" }).tap();
    const more = page.getByRole("menu", { name: "More player controls" });
    await expect(more.getByRole("menuitem")).toHaveText(["Go to start", "Step back 10 seconds", "Speed 1× (change)"]);
    await more.getByRole("menuitem", { name: "Go to start" }).tap();
    await expect(bar.getByRole("button", { name: "Play", exact: true })).toBeVisible(); // no longer following
    await expect(page.getByText("No files changed yet")).toBeVisible();
    await bar.getByRole("button", { name: "Go to end" }).tap();
    await expect(bar.getByRole("button", { name: "Pause" })).toBeVisible(); // following now again
    await expect(fileRows(page)).toHaveCount(4);
    await fileRow(page, /src\/server\.ts/).click();
    await expect(page.getByRole("region", { name: /^Diff of src\/server\.ts/ })).toBeVisible();
    await page.getByRole("tab", { name: "Commits" }).click();
    await expect(page.locator(".commit-list li")).toHaveCount(1);
    expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
  });

  test("the agent graph: tap a node for a bottom sheet", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("tab", { name: "Agent graph" }).click();
    await graphNode(page, /^Claude Code:/).tap();
    const sheet = agentDetail(page, "Claude Code");
    await expect(sheet).toBeVisible();
    const b = (await sheet.boundingBox())!;
    expect(b.width).toBeGreaterThan(385);
    expect(b.y).toBeGreaterThan(250);
    await sheet.getByRole("button", { name: "Close the agent detail" }).tap();
    await expect(sheet).toHaveCount(0);
    expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
  });

  test("the Agents list is a drawer: picking a row closes it and opens the agent's bottom sheet", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("tab", { name: "Agent graph" }).click();
    await page.locator(".graph-tools").getByRole("button", { name: "Agents" }).tap();
    const drawer = agentsList(page);
    await expect(drawer).toBeVisible();
    expect((await drawer.boundingBox())!.width).toBeLessThanOrEqual(345);
    const row = agentRow(page, /^python_summary/);
    expect((await row.boundingBox())!.height).toBeGreaterThanOrEqual(44);
    await row.tap();
    await expect(drawer).toHaveCount(0);
    await expect(agentDetail(page, "python_summary")).toBeVisible();
    await expect(graphNode(page, /^python_summary/)).toBeVisible();
    // Esc closes it too; it is never remembered open on a phone.
    await page.locator(".graph-tools").getByRole("button", { name: "Agents" }).tap();
    await agentRow(page, /^Codex/).focus();
    await page.keyboard.press("Escape");
    await expect(drawer).toHaveCount(0);
    expect(await pageScroll(page)).toEqual({ doc: 0, body: 0, scrollY: 0, main: 0 });
  });
});

// -- provider sign-in from "New session" ------------------------------------------------------------------

test("New session asks the provider first: a ChatGPT device-code sign-in, then the session opens", async ({ page }) => {
  await openApp(page);
  await mock(page, "provider", { provider: "openai", status: { state: "needs_sign_in", credential: "none", reason: "not signed in" } });
  await page.getByRole("button", { name: "+ New session" }).click();
  await page.getByRole("group", { name: "Choose a harness" }).getByRole("button", { name: "Codex" }).click();
  const dialog = page.getByRole("dialog", { name: "Sign in to OpenAI" });
  await expect(dialog).toContainText("never reaches this browser or a sandbox");
  expect((await mockState(page)).sessionOpens).toEqual([]); // nothing started yet
  await dialog.getByRole("button", { name: "Sign in to OpenAI" }).click();
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toContainText("Sign in to OpenAI (ChatGPT)");
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(dialog.getByLabel("One-time code")).toHaveText("WXYZ-6789");
  const link = dialog.getByRole("link", { name: "https://auth.openai.com/codex/device" });
  await expect(link).toHaveAttribute("rel", "noopener noreferrer");
  await mock(page, "device-approve");
  await expect(dialog).toHaveCount(0, { timeout: 8000 });
  await expect.poll(async () => (await mockState(page)).sessionOpens).toEqual([{ harness: "codex", cols: 120, rows: 40 }]);
  expect((await mockState(page)).signIns).toEqual(["openai"]);
});

test("Antigravity CLI signs in to Google with a pasted code, then its session opens", async ({ page }) => {
  await openApp(page);
  await mock(page, "provider", { provider: "google", status: { state: "needs_sign_in", credential: "none", reason: "not signed in" } });
  await page.getByRole("button", { name: "+ New session" }).click();
  const picker = page.getByRole("group", { name: "Choose a harness" });
  await expect(picker.getByRole("button", { name: "Antigravity CLI" }).locator("svg[data-icon=antigravity]")).toHaveCount(1);
  await picker.getByRole("button", { name: "Antigravity CLI" }).click();
  const dialog = page.getByRole("dialog", { name: "Sign in to Google" });
  await dialog.getByRole("button", { name: "Sign in to Google" }).click();
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toContainText("Sign in to Google (Antigravity CLI)");
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(dialog.getByRole("link", { name: "Google's sign-in page" })).toHaveAttribute("rel", "noopener noreferrer");
  await dialog.getByLabel("2. Paste the code the page shows, or the page's whole address").fill("4/0AGoogleCode");
  await dialog.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect.poll(async () => (await mockState(page)).sessionOpens).toEqual([{ harness: "antigravity", cols: 120, rows: 40 }]);
  expect((await mockState(page)).signInCodes).toEqual(["4/0AGoogleCode"]);
});

test("an unreachable provider is explained and starts nothing (not a security event)", async ({ page }) => {
  await openApp(page);
  await mock(page, "provider", { provider: "anthropic", status: { state: "unreachable", reason: "DNS lookup for api.anthropic.com failed" } });
  const before = await page.locator(".events-strip").textContent();
  await page.getByRole("button", { name: "+ New session" }).click();
  await page.getByRole("group", { name: "Choose a harness" }).getByRole("button", { name: "Claude Code" }).click();
  const dialog = page.getByRole("dialog", { name: "Anthropic can't be reached" });
  await expect(dialog).toContainText("DNS lookup for api.anthropic.com failed");
  await expect(dialog).toContainText("The session was not started");
  await expect(dialog.getByRole("button", { name: /Sign in/ })).toHaveCount(0);
  await dialog.getByRole("button", { name: "Close" }).click();
  const state = await mockState(page);
  expect(state.sessionOpens).toEqual([]);
  expect(state.statusChecks).toEqual(["anthropic"]);
  expect(await page.locator(".events-strip").textContent()).toBe(before);
});

test("a refused API key offers no sign-in", async ({ page }) => {
  await openApp(page);
  await mock(page, "provider", { provider: "openai", status: { state: "needs_sign_in", credential: "api_key", sign_in: null, reason: "the API key was refused (HTTP 401 from api.openai.com)" } });
  await page.getByRole("button", { name: "+ New session" }).click();
  await page.getByRole("group", { name: "Choose a harness" }).getByRole("button", { name: "Codex" }).click();
  const dialog = page.getByRole("dialog", { name: "OpenAI API key refused" });
  await expect(dialog).toContainText("/etc/histarium/credentials");
  await expect(dialog.getByRole("button", { name: /Sign in/ })).toHaveCount(0);
});

test("a credential notice marks the provider's sessions and opens the Claude sign-in", async ({ page }) => {
  await openApp(page);
  await expect(page.getByRole("region", { name: A })).toBeVisible();
  await mock(page, "provider", { provider: "anthropic", status: { state: "needs_sign_in", credential: "claude_sign_in", reason: "the sign-in was refused (HTTP 401 from api.anthropic.com)" } });
  await mock(page, "notices", { notices: [{ provider: "anthropic", credential: "claude_sign_in", reported_at: new Date().toISOString() }] });
  await expect(row(page, /^Claude Code: .*Anthropic sign-in expired: sign in again$/)).toBeVisible();
  await expect(row(page, /^Codex: /)).not.toHaveAccessibleName(/sign-in expired/);
  await page.getByRole("button", { name: "Anthropic sign-in expired: sign in again", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Sign in to Anthropic" });
  await dialog.getByRole("button", { name: "Sign in to Anthropic" }).click();
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(dialog.getByRole("link", { name: "Anthropic's sign-in page" })).toHaveAttribute("target", "_blank");
  await dialog.getByLabel("2. Paste the code the page shows").fill("wrong-code");
  await dialog.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText("refused the code");
  await dialog.getByRole("button", { name: "Try again" }).click();
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await dialog.getByLabel("2. Paste the code the page shows").fill("the-code#s");
  await dialog.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.locator(".notice")).toContainText("Signed in to Anthropic");
  await expect(page.getByRole("button", { name: "Anthropic sign-in expired: sign in again", exact: true })).toHaveCount(0);
  const state = await mockState(page);
  expect(state.signInCodes).toEqual(["wrong-code", "the-code#s"]);
  expect(state.sessionOpens).toEqual([]); // a notice's sign-in starts no session
});
