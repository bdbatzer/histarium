# operator_ui

The operator web UI: TypeScript, Preact, xterm.js 6, Vite. It talks only to the
control plane's operator port (`control_plane/src/operator_app/`, API in `control_plane/AGENTS.md`).

## Build output is committed

`npm run build` writes `app.js`, `app.css`, `index.html` and `fonts/` into
`control_plane/src/operator_app/static/` (emptied first; do not edit by hand). It is committed, so the
control-plane image needs no Node and the Dockerfile is unchanged. Reasons: one fewer build stage in a
security-sensitive image, no registry access at image build, and the diff of the built bundle is reviewable.
Cost: rebuild and commit after every source change; `npm run check:dist` fails when the committed output is
stale. File names are fixed (no hashes) because the control plane serves everything `Cache-Control: no-store`.

```
npm ci
npm run build        # tsc --noEmit, then vite build
npm test             # vitest: API client, escape filtering, framing and the size re-send, SSE, session list rules, the provider check and sign-in, player, replay helpers and the at-time loader, agent graph and the Agents list, the phone keys and the keyboard detection, the touch translation, the security bar, notifications (`push.test.ts`), static/CSP/manifest checks
npm run test:e2e     # Playwright smoke vs e2e/mock-server.mjs (needs `npx playwright install chromium`; run build first)
npm run check:dist   # rebuild and fail if the committed output differs
node e2e/mock-server.mjs 8765   # mock operator port at http://localhost:8765 for manual work
SHOTS=1 npx playwright test e2e/screenshots.spec.ts   # refresh docs/ui-screenshots/
node scripts/icons.mjs   # re-render the PNG app icons from public/icons/icon.svg (committed)
```

`public/` also holds the web app manifest (`manifest.webmanifest`: `display: standalone`, start and scope `/`,
Darkroom's warm black `#14110d` as its theme and background colour, since a manifest has only one) and its icons (`icons/icon.svg` and the PNGs made from it), so the operator page can be added to a phone's home
screen. They are plain same-origin static files under `/static/`, so the CSP is unchanged (`manifest-src` falls back to
`default-src 'self'`); `index.html` links them and sets the light and dark `theme-color` (Scriptorium's parchment `#efe2c6`, Darkroom's
`#14110d`). The icon is still the black square with a white H.

`public/sw.js` is the service worker, plain JavaScript outside the build (served by the control plane at `/sw.js`, so
its scope is the whole app; `worker-src` falls back to `script-src 'self'`). It does two things: on `push` it shows
a fixed text for the notice's kind (`approval_needed`, `turn_finished`, `turn_failed`, `security_stop`, `test`; never
anything from the payload but the kind, the sandbox and the session, each checked against its pattern), and on a tap
it focuses an open window (and posts it `{type: "open", url}`) or opens `/?sandbox=&session=`. No fetch handler and
no caching. `ui/push.ts` is the page's side: the subscription (Settings › "Notifications on this device", shown only
where the browser can get Web Push and the server sends it), re-sent at every sign-in and dropped if it was made
for another server key, and what a tapped notification opens (`Controller.openTarget`: the sandbox's Terminals with
that session). Notifications on screen are closed when the app comes to the front.

All dependencies are pinned exactly (`package.json`, `package-lock.json`). Fonts (`public/fonts/`, latin subset
woff2 from the Fontsource packages of the Google Fonts releases, all SIL OFL 1.1; each family's licence is next to the
files as `OFL-<family>.txt`, and `tests/static.test.ts` checks they ship): Cormorant SC 600/700 and Cormorant Garamond
500/600/700 (Scriptorium), Oswald 500/600 and IBM Plex Sans Condensed 400/600/700 (Darkroom), IBM Plex Mono 400/700
(both). `src/styles/fonts.css` loads them with `@font-face` from `/static/fonts/` (the CSP allows only 'self'); a face
standing in for a neighbouring weight says so in its weight range (Cormorant Garamond 500 serves 400, for instance).

## Themes

Two themes, chosen by the system light/dark setting or by Settings (system, light, dark: `data-theme` on the root).
They change only the look: the layout, sizes, DOM and behaviour are the same in both. All colours are custom
properties in the token block at the top of `styles/app.css` (Scriptorium on `:root`, Darkroom in the two identical
dark blocks); rules use only the tokens.

- **Scriptorium (light).** Parchment ground (`--bg` #efe2c6, the menu `--side` #e4d1a9, player and toolbars `--pane`
  #e7d7b4), iron-gall ink (#2b1d12, muted #5c4630, rules #a48a5f). The selection (selected tab, rows, project, graph
  node) is ink with parchment text. Rubric red #8f2a1c marks what needs attention: LIVE, the freeze/resume button, the
  security bar's alarm, red alerts, and the scrubber. Labels (headings, tabs, chips, the wordmark) in Cormorant SC,
  text in Cormorant Garamond; status chips have a 1px rule and 2px corners.
- **Darkroom (dark).** Warm black (#14110d, menu #1a1611, pane #211b15, text #efe5d6, muted #b8a994, rules #3d3329).
  Safelight amber #f0b65a is the selection and the scrubber fill; red #c8432f is LIVE and the freeze button and
  #9e2f1d the security bar's alarm. Labels in Oswald, in capitals with 0.08em tracking; text in IBM Plex Sans
  Condensed; square chips. A row of film sprocket holes runs along the top and bottom of the player line: a
  `repeating-linear-gradient` background in its 4px padding (`--sprocket`), so it adds no height, is not drawn on a
  phone (2px padding) and is invisible to assistive technology.
- **Shared roles.** `--cool` (lapis #2d4f7c / green #8cc59a) is the "working" status, tool-call tags and links, so red
  stays for alarms and the accent for the selection. `--approval` (gold leaf #c9a227 with ink / pale amber #f7e3a8
  with warm black) is the approval banners, the credential notice, "waiting" status and warnings; it is distinct
  from the red alerts. `--stop-text` is red used as text (Darkroom's lighter #e8735c, since #c8432f is under 4.5:1 as
  text). Code, terminals, diffs and paths are IBM Plex Mono in both. Lining figures are forced everywhere (Cormorant's
  old-style figures made "10s" read "ios").
- **Sizes.** One size scale for both themes: Cormorant is small on its body, so its faces are scaled up with the
  `size-adjust` descriptor (Garamond 118%, SC 110%) and Oswald down (92%); the header row, list rows and terminal
  keep their sizes. The Playwright header test (slots never move, frozen state at 1360px) is what bounds the SC scale.
- **Contrast.** Every text pair is at least 4.5:1 and every control border, the red buttons and the status fills at
  least 3:1 against their ground; re-check any changed token (a WCAG relative-luminance script over the token block).
- **Terminal.** `terminal/themes.ts` holds an xterm theme per theme: the page's ground as background, the accent as
  cursor, a translucent gold (light) or amber (dark) selection, and an ANSI palette whose colours are all at least
  4.5:1 on the ground except Darkroom's ANSI black (a visible warm grey, 3.2:1).

## Layout (`src/`)

| Path | Role |
|---|---|
| `api/client.ts` | `ApiClient`: CSRF header on every request, JSON content type, `ApiError`, per-action step-up: on 403 `step_up_required` it asserts with the options the server bound to that action and retries ONCE with `X-Histarium-Step-Up` (prompts queued, one per action, no loop), 401 hook |
| `api/endpoints.ts`, `api/types.ts` | typed routes and the wire shapes (hand-copied from `shared_data/operator_api.py`; keep in sync) |
| `api/webauthn.ts` | passkey create/get (browser JSON helpers, manual fallback) |
| `api/live.ts` | SSE stream: EventSource reconnect plus manual reconnect with `?after=` cursor and backoff after HTTP errors; connection state |
| `state/` | `Store`, `AppState`, `Controller` (all actions; state changes only from API answers or live frames, never optimistically), `sessions.ts` (the single-session view's rules: list order, selection after a session ends, mounted terminals, row titles and status dots; pure functions, unit-tested) |
| `terminal/` | `TerminalPane` (xterm + WebSocket), `hardening.ts` (escape-sequence policy), `copy.ts` (selection copy keys), `csp_styles.ts`, `connection.ts` (framing helpers), `registry.ts` (key bar and attach write into a pane; keyboard focus), `prefix.ts` (the Ctrl-Space shortcuts), `themes.ts`, `phonekeys.ts` (each harness's newline, Send, the one-shot Ctrl), `touch.ts` and `TouchLayer.tsx` (the phone's touch layer) |
| `views/`, `ui/` | sidebar (`Sidebar.tsx`: HISTARIUM, sandboxes and their read-only details and runs, the foot strip with the Guide, Settings and the collapse toggle), header (`SandboxHeader.tsx` with the tabs; `ui/header.ts`: the two fixed icon slots), `Workspace.tsx` (the session list, the toolbar, one terminal and the phone key bar), `ui/icons.tsx` (inline SVG icons: harnesses, tabs, buttons), `ui/Menu.tsx` (the small pop-up menus), `Guide.tsx`, approvals, the security bar (`EventsStrip.tsx` with `ui/eventsbar.ts`), `ui/viewport.ts` (the phone keyboard), `ui/push.ts` (Web Push: subscription and what a notification opens), the replay views (`Player.tsx` with `ui/player.ts`, `FileChanges.tsx`, `RunCommits.tsx`, `AgentGraph.tsx`, `AgentList.tsx` and `AgentDetail.tsx` with `ui/graph.ts`, `replayData.ts`, `DiffView.tsx`, `ui/replay.ts`), dialogs; `Dialog` is the native `<dialog>` |
| `ui/provider.ts`, `views/ProviderDialog.tsx` | the provider check before "New session" and the sign-in dialog (below, "Provider sign-in"); pure helpers unit-tested in `tests/provider.test.ts` |
| `api/runlive.ts` | the live run's timeline stream (`.../runs/{id}/live`, from `RunSummary.last_seq`; reconnects with `?after=`) |
| `styles/` | `app.css` (one stylesheet: the theme tokens, then the rules; phone rules at 600px), `fonts.css` (`@font-face`) |

## Layout, menu, header and the single-session view

The layout agreed with the operator on 2026-12-02 (style D: 2px rules, square corners, hard-shadowed menus), themed
since 2026-12-05 as Scriptorium and Darkroom (above). There is no app bar: the left menu (titled HISTARIUM) and the main column fill the window; the main column is the
approval banners, a "Connection lost" line only while the live stream is down, one red line per active system
alarm (`system_alarms` live frames: faults of the control plane itself, such as an access snapshot not published or failed recording writes;
never security events; shown until the control plane clears them), the sandbox header, the player line
(not on Terminals), a notice, the tab panel and the security bar at the bottom.

- **Page.** Locked to the viewport (`100dvh`, `overflow: hidden` on the page and the main column). Only the terminal
  (xterm's own viewport), the session list and the tab views' own panes scroll, so no control can end up below the
  fold. An approval banner takes room first (capped at a third of the height). The Playwright suite checks this at
  window sizes from 1360x860 down to 700x360 and on phones. Pane widths are fixed (menu 280px, session list 260px,
  Agents list 300px, agent detail 420px; smaller below 1000px); the menu and the
  session list collapse.
- **Menu** (`views/Sidebar.tsx`): HISTARIUM at the top, then sandboxes only, each with its state badge (running, frozen,
  shut down), next to it for a frozen sandbox the time left before Histarium shuts it down ("shut down in 42 min",
  `views/AccessBadge.tsx`, re-read every 15 s) or "access cut off" after a security stop, and a `<details>` of
  read-only facts: harnesses, providers, extra domains, secret rules, limits, the freeze timeout (from
  `sandbox.yaml`; the UI never changes it), workspace. "Secret rules" is one plain list of the sandbox's own `sandbox.yaml` rules, name plus action
  (never matchers or literals; `PolicySummary.secret_rules`), or "None defined". There are no global rules, and the
  control plane's fixed upstream-credential tripwire is not shown. No sessions, no actions; selecting one opens it in
  the main area.
  - **Runs** (`ui/runs.ts`): a second collapsible `<details>` per sandbox listing its runs (Start to
    Shut down) from `GET /api/sandboxes/{name}/runs` (also loaded whenever a sandbox is selected, since its live run
    drives the player, and again when its state changes): the live run first ("Live · since HH:MM", which shows the
    sandbox itself), then past runs newest first with their date and time range. A past run opens past-run mode
    (below). **Delete** on a past run calls `DELETE .../runs/{id}`; the
    server asks for a passkey bound to that run (the client's step-up flow) and the live run cannot be deleted.
  - **Foot strip**, the security bar's height (`--strip-h`), aligned with it: the **Guide** button (`views/Guide.tsx`:
    a dialog of short static sections on the header, the tabs, the player, Runs, the security bar and the phone
    controls), the **Settings** gear (`ui/Menu.tsx`: a small menu with the theme as three radio items, which keep it
    open, and Sign out) and the collapse toggle. Icons only on desktop; labelled in the phone drawer.
  - **Collapsible on desktop.** The toggle ("Hide sandboxes" / "Show sandboxes", `aria-expanded`) shrinks the menu
    to a 52px rail: "G", one state dot per sandbox (tooltip and accessible name carry the sandbox name; clicking
    selects it), and at the bottom the Guide and Settings stacked above the expand control. The main column takes the
    width and the terminal re-fits through its ResizeObserver. The choice is kept in
    `localStorage["histarium.menuCollapsed"]` (try/catch). The phone drawer ignores it (toggle and rail hidden).
- **Header** (`views/SandboxHeader.tsx`, `ui/header.ts`, `headerSlots`): ONE line per sandbox. Left: the name and the
  shown run, "demo · Run 20:58 ● LIVE" for the live run (`runTitle`) or "demo · Run Dec 1, 20:58 ↺ REPLAY" for a past
  run (its range, end and agent count in the tooltip), plus the state badge when the sandbox is not simply running
  (frozen, shut down, unknown) and the access badge (`AccessBadge`: "shut down in 42 min" while frozen, as visible
  text; "access cut off" after a security stop). Middle: the tabs. Right: two fixed icon-only slots with accessible
  names, so no button moves: lifecycle ⏻ (Shut down; Start when there is no container, absent or stopped; the
  server asks for a passkey to shut down a frozen or cut-off sandbox, and to Start one cut off after a security
  stop: one button, and the hint says it needs the passkey) and security, a red ⏸ (Emergency freeze, with its
  confirmation dialog, which names the freeze timeout) that becomes ▶ (Resume) while the sandbox is frozen (access
  `suspended`). Resume's passkey step-up is the confirmation: the server's text says what froze the sandbox (the
  operator, the definition's rule names, Histarium's credential tripwire) and when, and that the same processes
  continue; afterwards the terminals the freeze closed attach again (`shouldReattach`). A past run shows nothing in
  the slots. Under the header, only when needed: the hint (a red line; `headerHint`) and the last stop's outcome.
  The hint says only what the launcher reported: "Frozen (<cause>, <time>)" with the time Histarium shuts it down only
  when it observed the container frozen; while a freeze or shut down is not confirmed
  (`SandboxSummary.outcome_request`) "Freeze requested, not confirmed: the launcher reports it running (<its
  message>)" or "...: the launcher could not be reached", and the control plane keeps asking; an unconfirmed shut
  down also says that the run stays open and recording. While a freeze is unconfirmed, ▶ Resume is disabled and the
  hint says so inline (the server refuses it too, `outcome_unconfirmed`); Shut down is the way out. The
  header is a size container: below 900px of header width the tabs show icons only (the label stays their accessible
  name and tooltip), below 680px they move to a line of their own.
- **Tabs**: Agent graph (three connected dots), File changes (a page with ±), Commits (a dot on a line), Terminals (a
  `>_` box), inline stroke SVGs (`ui/icons.tsx`; the Codex harness icon is a hexagon so the `>_` box means only the
  Terminals tab). Terminals only for the live run.
  **Past-run mode** (a past run selected in the Runs menu): the header shows REPLAY and no buttons, the player is over
  the run, and the tabs have no Terminals. Only the Runs menu switches runs (back to the live run too); nothing in
  the player or the tabs does.
- **Player** (`views/Player.tsx`, `ui/player.ts`): its own compact line under the header, shown only on
  Agent graph, File changes and Commits, over the shown run (the selected sandbox's live run, or a past run): the
  time, ⏮ (Go to start), step back (10 s), play/pause, speed (1×, 2×, 4×, 8×), ⏭ (Go to end) and a scrubber from the
  run's start to its end (to now for the live run). ⏮ and ⏭ are inline stroke SVGs (`StartIcon`, `EndIcon` in
  `ui/icons.tsx`). In the live run it follows now (the play button shows Pause; the header's ● LIVE names the run)
  until the operator pauses, drags, goes to the start or steps back; ⏭ (`goEnd`) returns to now and follows again, as
  does playing that catches up with now. In a past run ⏭ moves to the run's end and stays paused there. There is no
  Live button. A past run opens at its end and stops there. It drives File changes, Commits and the agent graph, never the
  terminals, which are always live. Timeline time is the entries' `at` (the control-plane time something happened),
  not their sequence numbers: the two control-plane processes write through separate queues, so write order is not the
  order things happened; the server breaks ties by sequence. On a phone: play/pause, the time, the scrubber and ⏭,
  with go to start, step back and speed in a ⋯ menu.
- **Tab views carry no explanatory line.** Agent graph, File changes and Commits start with their content; what they
  show, what is inferred and what is untrusted (the sandbox writes file names, contents and commit metadata) is in the
  Guide's section on the tabs.
- **Security bar** (`views/EventsStrip.tsx`, `ui/eventsbar.ts`): the security events panel at the bottom of the main
  column collapses to one line, "▲ Security events · N new", the latest summary and ▴; N counts events newer than the
  newest one shown when the operator last expanded or collapsed it, and the bar turns red while one of those is a
  warning or worse. Expanded: the newest three, "All events" (the paging dialog) and ▾. Collapsed is the default;
  the state and the last seen `seq` are kept in `localStorage["histarium.eventsBar"]` (try/catch). Approval banners
  (gold in Scriptorium, pale amber in Darkroom, at the top) are separate and never collapse.
- **Terminals** (`views/Workspace.tsx`, `state/sessions.ts`). Histarium-native: every row is one live runner session
  with its own token and hook status, and exactly one is shown.
  - **Session list** (260px, collapsible from the toolbar; the choice is kept in `localStorage`). At the top
    "+ New session" (with a harness picker when the sandbox has several). One row per LIVE session, newest first:
    the harness icon (`ui/icons.tsx`: inline SVG per harness, Claude Code first, a generic fallback; no external
    assets), the session's last submitted prompt on one line, cut with an ellipsis (the full text in a tooltip), and a
    status dot from hooks only (working, waiting for input or permission, finished, failed in red, unavailable;
    Antigravity CLI's also from its OSC 7501 terminal status, read by the runner). Before the first
    prompt a row says "New session · HH:MM". Ended or closed sessions are not listed; there is no × on rows. The prompt
    is sandbox-reported (redacted by the control plane) and rendered as a text node only. Keys: ↑ ↓ Home End move
    between rows, Enter shows one.
  - **Provider sign-in** (`Controller.newSession`, `ui/provider.ts`, `views/ProviderDialog.tsx`). Picking a
    harness first asks the control plane for its provider's status (`GET /api/providers/{p}/status`; the
    harness-to-provider map mirrors `shared_data/definitions.py`). `ok` opens the session at once.
    `unreachable`: a dialog names the provider and the reason (DNS, connect, TLS, a provider error) and says it
    is not a security event; the session is not started. `needs_sign_in` with an API key: "<provider> API key
    refused", replace it on the server; no flow. Otherwise "Sign in to <provider>": the button starts the sign-in
    in the control plane (`POST .../sign-in`; the server asks for a passkey, the client's step-up flow), then
    OpenAI shows the device URL and the one-time code and polls every 2 s until the control plane reports the
    end, and Anthropic and Google (Antigravity CLI; Google has no API-key mode) show a link to the sign-in page and
    a field for the code the page shows (Google: or the page's whole address; submitted to `.../code`). A finished sign-in opens the session that was asked for; a failed one shows why with "Try
    again". Closing the dialog stops polling. Provider links open in a new tab with `noopener noreferrer`; no
    credential ever reaches the browser.
  - **Credential notices**. The live stream's `credential_notices` frame lists the providers that refused the
    control plane's credential during a session. Every listed session of that provider's harness gets a small
    "!" (and the notice in its accessible name), and the shown session gets a line in the approval colour under the toolbar with
    one button, "OpenAI sign-in expired: sign in again" ("... refused the API key: replace it on the server"
    for a key). That button is the only way from a session to the dialog: it checks the provider again (`ok`:
    the notice was stale, "works again") and offers the same sign-in, which starts no session.
  - **Toolbar** above the terminal, one line: the list toggle, the title (harness icon and name, the truncated prompt,
    the status dot), then plain buttons **Interrupt** (the harness's own interrupt key, Esc for Claude Code, typed by
    the runner), **Attach** and **Close** (stops the session and revokes its token). Close is the only way to close.
  - **Selection** (`Controller.reconcileSessions`, `nextSelection`). The server's session list is the source of truth.
    When the shown session ends (Close, the runner's `exited` frame, the server reporting it ended, Shut down), its
    neighbour in the list is shown; with nothing selected, the newest live session. A session that ended by itself
    gets a short note; one the operator closed does not.
  - **Mounted terminals** (`MOUNTED_TERMINALS` = 3). The selected terminal and the two most recently selected others
    (across sandboxes) stay mounted, hidden, with their sockets, so switching back is instant; any other session
    attaches when selected and the runner replays its 256 KiB scrollback. Why not one live xterm per session: each
    holds a 5000-line buffer in the browser and a relayed connection through the control plane to the runner; why not
    only the selected one: re-attaching on every switch repaints from the replay, which is slower and loses the
    scroll position. Unselected sessions in the list never attach until shown.
  - **Terminal size and scrolling** (`TerminalPane.tsx`). The terminal is opened, fitted (FitAddon) and connected only
    once its container has a size and the fonts are ready (bounded wait), so a terminal mounted hidden connects when
    first shown and the scrollback replay renders at the real width. A ResizeObserver on the terminal box re-fits
    (debounced 40 ms) after each selection change, list collapse, window resize or phone drawer; a font that loads later
    makes xterm re-measure. Each changed size goes to the runner as a `resize` frame (de-duplicated per socket); a
    hidden terminal is never resized. Once a connection's first output has settled (300 ms quiet, at most 2 s after it
    began: `outputSettle` in `connection.ts`) the size goes once more even if unchanged, and the runner turns a
    same-size resize into SIGWINCH: a session starts at 120x40, and Claude Code, which reads its size while it starts
    and only later listens for SIGWINCH, missed the first resize and drew at 120x40 until the operator resized the pane
    (Codex re-reads its size and was never affected). The box is absolutely inset with `overflow: hidden`, so only xterm's own viewport
    scrolls (5000 lines; wheel and trackpad; on a phone through the touch layer, below). Output keeps the cursor line in
    view unless the operator has scrolled up. A focus request made before the terminal opened is honoured once it
    opens, unless the operator has moved to another control.
  - **Persistence.** `localStorage["histarium.session.v1:<rp_id>:<sandbox>"]` holds the selected session id only,
    nothing secret (the RP ID stands for the operator: one operator per control plane). It is checked against the
    session-id pattern because it comes back from the browser, and used only if that session is still live; it then
    reattaches with the scrollback replay.
- **Keys** (`terminal/prefix.ts`). Prefix **Ctrl-Space** (Ctrl-B belongs to the programs in the terminals), then:
  ↑ / ↓ the previous / next session in the list, `c` a new session (the harness picker when there are several),
  Ctrl-Space again sends a literal NUL, Esc cancels. No shortcut closes a session. The prefix lasts 3 s. Consumed keys
  never reach a terminal: xterm's custom key handler asks the prefix first, and a window listener covers focus
  elsewhere. The prefix is a constant (`PREFIX_LABEL`), not configurable yet.
- **Copying from a terminal** (`terminal/copy.ts`). Claude Code and Codex turn on mouse tracking, so a plain drag goes
  to the program: **Option-drag on a Mac** (`macOptionClickForcesSelection`) or Shift-drag elsewhere selects text,
  then **Cmd-C** (the browser's own copy, which xterm fills from its selection) or **Ctrl-Shift-C** (any OS; the
  pane's key handler writes the selection with `navigator.clipboard.writeText`) copies it, also in a read-only pane.
  Plain Ctrl-C always goes to the program. Only the operator's keypress writes the clipboard; OSC 52 stays swallowed.
- **States.** Shut down: an empty state, and Start in the header. Frozen or cut off: the list stays visible and
  switching works, the terminal is read-only (no input), Interrupt, Attach, Close and New session are disabled, under
  a banner. Freezing marks sessions `unknown`, not ended, so they stay listed; the terminal sockets are closed
  (4409 `access_revoked`) and refused (`access_suspended`) and the terminal says so. After a Resume the same
  sessions continue: the panes the freeze closed connect again on their own. Only the runner's `exited` frame (or the
  server saying the session is gone, 410/404) shows a pane as ended (`closeState`); every other close is a
  disconnection with Reconnect, retried on its own after 4503 (`runner_disconnected`, `slow_consumer`).
- **Phone** (600px or less). Earlier conversations are continued with `/resume` inside the harness, through the
  persistent harness state; the runner's optional `--continue` is not offered here.
  - **Header**: ☰ (the menu as a drawer, with Guide and Settings labelled at its bottom), the sandbox name over "Run
    20:58 ● LIVE" in two short rows, then ⏻ and the red ⏸/▶ at full touch size (44px). Below, a row of four icon-only
    tabs (three in a replay). With no sandbox shown, a bare ☰ line.
  - **Terminals**: one session line (the harness icon, the last prompt, the status dot and "▾ N", all one button that
    opens the session switcher: the list as a slide-over drawer, same rows, 44px targets, closed by a pick or Esc) and
    ⋯ ("Session actions": Interrupt, Attach file, Close session as large rows; there are no toolbar buttons for them
    on a phone), then the terminal, then the collapsed security bar.
  - **Key bar** (`Workspace.tsx` `KeyBar`, `ui/viewport.ts`): only while the on-screen keyboard is open, detected from
    `window.visualViewport` (the layout height minus the visual height over 150 px, not while pinch-zoomed). While it
    is open the shell is sized and placed to the visual viewport (`kb-open` on the root, `--vv-h`, `--vv-top`) and the
    security bar is hidden, so the key bar, the terminal column's last row, sits right above the keyboard. Keys: Esc,
    Tab, ↑, ↓, **Send ⏎** (Enter, CR) and **Ctrl**, a one-shot modifier (pressed state; the next typed letter goes as
    its control character, then it turns off). The buttons never take the focus, so the keyboard stays up. The phone
    keyboard's own return key types a NEW LINE in the prompt: `terminal/phonekeys.ts` holds each harness's newline in
    one place (Claude Code 2.1.325, Codex 0.169.0 and Antigravity CLI 1.5.23: Ctrl+J, LF; Claude Code documents Ctrl+J
    as its multiline key in any terminal, Codex binds it to `editor.insert_newline`). Antigravity's permission dialog
    takes the phone keyboard's digits 1-4, or ↑/↓ and Send ⏎ from the bar, which stays as it is.
  - **Touch layer** (`terminal/TouchLayer.tsx`, `terminal/touch.ts`; phone layout on a touch device): it covers the
    terminal and listens on its wrapper in the capture phase (the browser's touch adjustment can aim a touch at xterm's
    focused textarea), so xterm sees no touch. A tap is a mouse click at that cell when the program has mouse tracking
    on (synthetic `mousedown`/`mouseup` on xterm's screen, so xterm encodes them for the program's protocol), and always
    focuses the terminal (the keyboard opens). A one-finger vertical drag is wheel events at that position with mouse
    tracking on (one per line, natural direction), else it scrolls xterm's scrollback. A long press (500 ms) shows
    [Select] [Paste]. Select starts a selection at the press point with ONE handle (found by position) that the operator
    drags right and down (`term.select`), and [Copy] [Cancel] at the top of the terminal; Copy writes the selection with
    `navigator.clipboard.writeText`. Paste reads the clipboard on that tap (`navigator.clipboard.readText`, allowed by the
    control plane's `Permissions-Policy: clipboard-read=(self)`) and writes it with `term.paste`, bracketed when the
    program asked for bracketed paste. Menus and the handle are D style (2px rules, square, a hard shadow) in the theme's colours.
  - **Agent graph**: the compact player line, the tree with Agents and Fit, and the
    detail panel as a bottom sheet with Open terminal.
## File changes and Commits

- **Loading by time** (`views/replayData.ts`, `ui/replay.ts`). Each view asks the server for the state at the
  player's time (`.../files?at=`, `.../commits?at=`); while following the live run it asks without a time. An answer
  carries the newest change at or before the time and the first one after it, and holds while the time stays between
  them: playing or dragging inside that interval fetches nothing, and a long run is never loaded whole. A new entry of
  the right kind on the live run's stream narrows the interval, so a followed view refreshes at once and a paused one
  when the time reaches it. Dragging across changes updates the views continuously (`atTimeLoader`): at most one
  request per 100 ms, each for the latest time when it goes out; an answer is shown only if no newer request's answer
  was shown and the time has not moved back into the shown answer's interval (latest position wins), and an entry that
  arrived while a request was out narrows that request's answer too.
- **File changes** (`views/FileChanges.tsx`): every file changed in the run up to the time, against the run's start:
  A, M, D (A→D for added and deleted again), the server's +/− counts ("not stored", "binary" or the size when there
  are none). Clicking a file shows its versions up to the time (newest first, with the time and the attributed agent
  marked "inferred", or "unattributed") and a diff: by default all changes since the run started, or, after clicking a
  version, that one edit against the previous version. Every version's content is stored; one too large to diff
  shows "Too large to diff." and no line counts. This replaced "Unreviewed changes" and Accept changes (removed with the
  accepted baseline); the export gate is the deferred decontamination process for finished runs.
- **Commits** (`views/RunCommits.tsx`): commits observed up to the time, newest first: Histarium's observation time, the
  claimed date, author and message (untrusted, written by the sandbox) and the agent inferred from its `git commit`
  shell call.

## Agent graph

- **The tree** (`views/AgentGraph.tsx`, `ui/graph.ts`). The agents alive at the player's time, top-down: top-level
  harness sessions as roots (start order), their subagents as children, square connector lines from the parent's
  bottom to the child's top (leaves left to right, each parent centred over its children). Data: `.../graph?at=`
  (`RunGraph`) through `useAtPlayerTime`, like File changes (any new entry on the live stream can change a node, so
  every kind narrows the window). The server lists every session and subagent started by then, an agent's
  `ended_at` only when it had ended by then; `aliveTree` keeps those not ended and not belonging to a closed session
  (a closed session takes its subagents with it). Side requests (utility agents) are never nodes.
- **A node** (SVG, 236x78): the harness icon (`ui/icons.tsx`, the same as the session list; a hook-reported
  subagent takes its session's), the label (harness name, or the subagent type such as "Explore"), the last user
  prompt on one line (a delivered subagent report does not count), a status dot, and `edits n · commits n ·
  security n` credited to it so far. Security events mark it red (red outline and bar). Status: while following the
  live run, a session shows its hook status (as in the session list); otherwise, and for subagents, "working" when
  it had an entry in the last 30 s before the time, else idle (a ring). The node is a `role="button"` with the whole
  description as its name; Enter or Space selects it.
- **Pan and zoom.** Drag anywhere (also on a node: a drag past 4 px is never a click) pans; the wheel or trackpad
  zooms around the pointer (a trackpad pinch is a wheel event with ctrlKey); two fingers pinch-zoom on a phone
  (`touch-action: none`). **Fit** shows the whole tree (never zoomed in past 1); the view fits itself as the tree or
  the canvas changes until the operator pans or zooms. The transform is an SVG attribute, not a style.
- **Detail panel** (`views/AgentDetail.tsx`), opened by clicking a node, closed with ×; on a phone a bottom sheet over
  the canvas. Identity (harness, role and how it was linked, parent, start, end or "running at this time"), a
  subagent's spawn prompt (its first user message), and its timeline up to the player's time (all of the time while
  following): messages, tool calls and results by `at`, each a one-line preview (`entryPreview`; a result is named
  after its call) that expands to the full content; a tool result's content is fetched from `.../blobs/{hash}` when
  expanded (JSON pretty-printed). A reply that was in flight at a freeze has a "Freeze" row saying whether it was
  delivered on Resume or discarded at the shut down (`response_held`, visible text). The agent's entries are loaded once when it is selected (`useAgentEntries`: every
  page of `.../entries?agent=&kind=message&kind=tool_call&kind=tool_result`) plus what the live stream adds; the time
  only filters them. A session's side requests are a collapsed "Side requests (n)" section (n: their prompts by then).
  An agent that ended stays in the panel (with its end time) after it left the tree; scrubbed before its start, the
  panel says so.
- **Open terminal** (`Controller.openTerminal`): only in the live run and only while the agent's top-level session is
  listed (open): the Terminals tab with that session shown. A subagent routes to its parent session, which its
  harness runs in. It is the only way from the graph to a terminal: no double-click shortcut, and the button ignores
  the second click of a double-click (the panel can open under the pointer).
- **Agents list** (`views/AgentList.tsx`, `allTree`, `listTiming`, `showTime` in `ui/graph.ts`), for finding
  short-lived agents in a long run. The **Agents** button at the top left of the canvas shows it left of the canvas
  (300px); closed by default, the choice kept in `localStorage["histarium.agentsList"]`; on a phone a
  drawer (never remembered open) that closes on a pick, Esc, × or the scrim. It lists every agent of the run up to the
  player's time, ended ones included, in start order and nested under its parent (sessions and subagents; side
  requests never), from the same `graph?at=` answer as the tree. A row: the harness icon, the label, the last prompt on
  one line (none for a Codex thread whose task was encrypted), the start time and how long it ran ("19:35:15 · 8 s",
  "running" if it had not ended by then; a subagent still running when its session closed ended with it), and a small
  red mark if a security event was credited to it by then. Picking a row pauses the player just after that agent's
  start (`seek`; the server's times have microseconds), so the tree shows it, and selects it (its detail panel). It is
  a plain list on purpose: the operator rejected timeline lanes as unclear.
- Past runs: the same view, driven by the same player, without Open terminal.

## Security rules (checked by `tests/static.test.ts` and `tests/hardening.test.ts`)

- Everything from the API or a terminal is untrusted: JSX text nodes only; no `innerHTML`, `dangerouslySetInnerHTML`,
  `eval`; no inline `<script>`, `<style>` or `style=` attributes (CSP `default-src 'self'`, `style-src 'self'`).
- Terminal: `hardening.ts` swallows OSC 0/1/2 (title), 8 (links), 52 (clipboard), 1337 (iTerm files and images),
  notifications, cwd and colour setters; colour queries (`OSC 10/11 ;?`) still answer. No WebLinksAddon, no image
  addon, `windowOptions` empty (so `CSI 21 t` cannot type a title into stdin). Add a test with any new sequence handling.
- **xterm and the CSP.** xterm.js 6 creates `<style>` elements from script (scrollbar colours, DOM-renderer theme).
  `style-src 'self'` blocks those, which would lose ANSI colours. `terminal/csp_styles.ts` hands xterm a hidden
  stand-in whose `textContent` goes into a constructable stylesheet (`adoptedStyleSheets`), which the CSP does not
  govern. Its DOM renderer also sets `style` attributes on cell spans (true-colour cells and every selected cell); the
  shim routes `setAttribute("style", ...)` on spans to `style.cssText` (CSSOM, allowed). The CSP in `guard.py` is
  unchanged. Re-verify after any xterm upgrade (the Playwright test checks a palette and a true colour).
- **Clipboard.** `Permissions-Policy` allows `clipboard-read` for the operator page itself only (`guard.py`; the mock
  sends the same, checked by `static.test.ts`): the phone's Paste reads it on the operator's tap. Writing stays the
  operator's own action (Copy, Cmd-C, Ctrl-Shift-C); the sandbox can never write the clipboard (OSC 52 is swallowed).
- Attach uploads first and types `/attachments/<name>` only after the API confirmed the upload.

## Known limits

- No automated WebAuthn test (the e2e stubs `navigator.credentials.get`); the real ceremony is exercised in the VM.
- Phone: the key bar's keyboard detection and placement, the touch layer (tap, drag, long-press timing, the handle)
  and the return-key newline are tested in Playwright with an emulated touch device and a stand-in visualViewport,
  not on real phones; tuning on iOS Safari and Android Chrome waits for the server. On a short phone with an approval
  banner up, the terminal can be squeezed out until the approval is answered (the toolbar stays reachable).
- Ctrl-Space is the prefix on every OS; on macOS it may be bound to input-source switching, which then wins.
