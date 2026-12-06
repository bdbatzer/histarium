# src/runner

The session runner: the sandbox container's main process (under docker-init
when the launcher passes `--init`, PID 1 otherwise). Contracts:
`shared_data/sessions.py` (commands, `RunnerReply`, `RunnerSessionList`,
terminal framing, `HookEventReport`) and `shared_data/runner_auth.py`
(authentication).

## Modules

| Module | Role |
| --- | --- |
| `__main__.py` | Entrypoint (`python -I -m runner`, from `/`): pops `HISTARIUM_RUNNER_SECRET`, refuses to start unless the interpreter is isolated (`-I`: no working directory or `PYTHONPATH` on `sys.path`, so a planted `/workspace/runner` or shadow module is never imported outside the cage), `disable_process_dumping()`, refuses to start if any step fails, serves on `0.0.0.0:7000`. Checks: `tests/test_runner_entrypoint.py`, `checks/probe-image.sh`. |
| `config.py` | `RunnerConfig`: image defaults plus launcher env overrides; `load_mcp_tools`. |
| `server.py` | aiohttp app: routes and WebSocket handlers. |
| `auth.py` | HMAC challenge-response, runner side: `NonceStore` (single use, 30 s, at most 16 outstanding per peer address and 1024 in total) and the middleware guarding every path except `POST /auth/challenge`, including unknown paths and WebSocket upgrades; adds `Histarium-Runner-Proof`. |
| `sessions.py` | `SessionManager` and `Session`: directories, PTY, spawn, output fan-out, input, resize, interrupt, stop, exit and cleanup. |
| `cage.py` | Cage launcher, run as `python -I cage.py`: takes the PTY as controlling terminal, requires Landlock ABI 6, applies the filesystem grants and signal / abstract-socket scoping (TCP bind is left unrestricted), resets SIGPIPE/SIGXFSZ, execs the harness. Fails closed with a status byte (`STATUS_MESSAGES`, logged by the runner). Standard library + `security.landlock` only. |
| `reaper.py` | SIGCHLD reaper: delivers exit statuses of launched sessions; also reaps orphans when the runner is PID 1. |
| `hooks.py` | Per-session Unix-socket hook endpoint; peer check; hook message -> `HookEventReport`. |
| `hook_helper.py` | `histarium-hook`, installed as `/usr/local/bin/histarium-hook`; standard library only. |
| `events.py` | `EventHub`: `/events` fan-out with a bounded replay backlog. |
| `streams.py` | `Outbox` (bounded per-consumer queue) and the WebSocket `pump`. |
| `adapters/` | Per-harness launch line, environment, config and interrupt key: `claude_code.py`, `codex.py`, `antigravity.py` (registered in `adapters/__init__.py`; a harness not installed in the image gets `harness_unavailable`). |
| `osc7501.py` | Antigravity CLI's OSC 7501 status sequences, read from the PTY output and reported like hook events (waiting for permission or input, working again, interrupted, failed). |
| `userinfo_ca.py` | Antigravity sessions: fetch the proxy's userinfo CA (`GET <forward proxy>/histarium/userinfo-ca.pem`, Bearer session token) and write the system roots plus it where `SSL_CERT_FILE` points. |

## API

Who connects: the control plane's operator container, which holds the runner secret, is on
no sandbox network; its requests arrive through the proxy container's runner relay
(`control_plane/src/sandbox_facing/relay.py`), so the peer address is the proxy's on the sandbox network
(`control-plane`). The relay only moves bytes: the MAC, the runner proof and the sealed channel below are
between the operator and this runner, and the relay holds no secret, so it can only deny.

Authentication (details in `shared_data/runner_auth.py`): `POST /auth/challenge`
returns `{"nonce", "expires_in": 30}`; every other request carries
`Authorization: Histarium-HMAC nonce=<n>,mac=<hex>,cnonce=<c>` (the `cnonce` is
mandatory; a request without one is refused), the MAC being
HMAC-SHA256(secret, tag, nonce, cnonce, method, target as sent, SHA-256 of the body).
The nonce is consumed before the MAC is checked (one attempt each). The reply
(including a WebSocket 101) carries
`Histarium-Runner-Proof: HMAC(secret, other tag, nonce, cnonce)`, so the control
plane can tell the real runner from an impersonator before sending session
tokens or keystrokes. Any failure: 401 `WWW-Authenticate: Histarium-HMAC`. The
body is read (8 KiB limit plus the seal, 413 beyond) only after a valid nonce
is presented.

Sealed channel (`RunnerChannel`, review M3): both ends derive one key per
direction with HKDF-SHA256 from the secret, salted with a connection id from the
nonce and the cnonce, and seal with ChaCha20-Poly1305 (`cryptography`, pinned
and hash-locked in `uv.lock`), the nonce being the direction's sequence number
and the associated data the direction, connection id, message type and a
reply's status. The middleware opens the request
body (handlers read it from `request[BODY_KEY]`) and seals every non-WebSocket
response body bound to its status code; WebSocket handlers get a
`SealedSocket` (`auth.py`) that seals every frame sent and opens every frame
received, each direction with its own sequence number. A frame that fails to
open closes the socket. The proxy's relay in between sees only ciphertext.

- `POST /commands`: one `SessionCommand` (at most 8 KiB) -> one `RunnerReply`.
  HTTP status mirrors the error: 200, 400 `invalid_command` (then `command`
  and `session_id` are null), 404 `unknown_session`, 409 `session_exists` /
  `already_exited`, 422 `harness_unavailable`, 503 `launch_failed` (also when
  16 sessions are already running).
- `GET /sessions`: `RunnerSessionList` (running plus up to 32 recently exited).
- `WS /sessions/{id}/terminal`: binary frames are PTY output (runner -> client)
  and keyboard input (client -> runner); text frames are `TerminalControlFrame`s
  (`resize` from the client, `exited` from the runner, then close 1000; a
  `resize` to the size the PTY already has sends SIGWINCH to its foreground
  group, since the kernel signals only a change and the operator UI sends its
  size again once a harness has drawn, for Claude Code, which can miss the
  first one while it starts). New
  attachments get the scrollback (256 KiB) first; attaching after exit gets the
  scrollback, `exited` and close. Unknown or oversized frames close with 1008 /
  1009. Several clients may attach; each has its own 1 MiB budget and is
  closed with 1013 `slow consumer: output buffer overflow` when it falls
  behind. The harness is never blocked or killed for a slow client.
- `WS /events`: one `HookEventReport` per text frame for all sessions, after a
  replay of the last 256 events (receivers drop duplicates by `seq`). A
  subscriber more than 1024 events behind is closed with 1013. Any message from
  the client closes with 1008. WebSocket rather than SSE: same client stack,
  auth and framing as the terminal, ping/pong liveness, and a close code for the
  slow-consumer case.

## Session lifecycle

1. `start_session`: refuses duplicates and harnesses without an adapter or
   install; creates `<root>/<id>/` (0700), `home/`, `tmp/` (0700); if the
   launcher mounted persistent harness state (`/harness-state`), makes
   `/harness-state/<harness>/` (see "Persistent harness state"); the adapter
   writes its config into `home/`; opens `hook.sock` (0600) in `<root>/<id>/`.
   `resume: true` starts the harness on its last conversation (Claude Code
   `--continue`; with none it prints "No conversation found to continue" and
   exits. Codex `resume --last`; with none it starts a new one).
2. Spawns the cage with `posix_spawn` (the runner is multi-threaded) in a new
   session, PTY slave on fds 0-2, an **empty** environment and two inherited
   pipes: the harness environment as JSON (never argv: `/proc/<pid>/cmdline`
   is world-readable) and a status pipe. EOF with no byte means execve
   succeeded; any byte means the cage refused (`launch_failed`), the session
   is removed and its directory deleted.
3. Harness environment, built from scratch: `PATH` (adapter bin dir + system),
   `HOME`, `TMPDIR`, `TERM=xterm-256color`, `SHELL=/bin/bash`, `LANG` (from
   `SessionEnv`, default `C.UTF-8`), `TZ` (if given),
   `HTTPS_PROXY`/`https_proxy=http://histarium:<session token>@control-plane:8080`
   (the control plane's CONNECT proxy; `HISTARIUM_FORWARD_PROXY_URL` overrides
   the address), `NO_PROXY`/`no_proxy=control-plane,localhost,127.0.0.1,::1`
   and `GIT_HTTP_PROXY_AUTHMETHOD=basic` (git sends the token at once instead of
   probing without it), `GIT_AUTHOR_NAME`/`GIT_AUTHOR_EMAIL`/`GIT_COMMITTER_NAME`/`GIT_COMMITTER_EMAIL`
   when the project's `sandbox.yaml` sets `git_identity` (the launcher passes it as
   `HISTARIUM_RUNNER_GIT_IDENTITY`; `.git/config` is read-only in the sandbox), then the adapter's
   `ANTHROPIC_BASE_URL`, `CLAUDE_CODE_OAUTH_TOKEN=<session token>`,
   `DISABLE_AUTOUPDATER=1`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`,
   `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1`, `DISABLE_TELEMETRY=1`,
   `DISABLE_ERROR_REPORTING=1` (why each: `adapters/claude_code.py` and
   `docs/harness-notes.md`, section 1.3). Codex instead gets
   `CODEX_HOME=$HOME/.codex` and `CODEX_REFRESH_TOKEN_URL_OVERRIDE` (the
   proxy's `/proxy/openai/oauth/token`, which refuses it); its session token is
   in its stand-in login file, not the environment (below). Antigravity CLI gets
   `CLOUD_CODE_URL` (`HISTARIUM_GOOGLE_BASE_URL`, default
   `http://control-plane:8080/proxy/google`), `SSL_CERT_FILE` (the system roots plus
   the proxy's userinfo CA) and `AGY_CLI_OSC7501=on`, `AGY_CLI_OSC7501_MESSAGES=brief`;
   its session token is in its stand-in token file.
4. Interrupt: the adapter's `interrupt_key` typed into the PTY (Claude Code,
   Codex and Antigravity CLI: Esc, their "stop what you're doing" key), as a person at the terminal would. A raw-mode
   TUI reads Ctrl-C as a byte, not a signal, and Claude Code exits on a real SIGINT,
   so a signal ended the session instead of the turn. Only an adapter with
   `interrupt_key = None` gets SIGINT to the PTY's foreground process group (right
   for a cooked-mode program). Stop: SIGHUP +
   SIGTERM to the session's groups (and on Linux every process in its PTY
   session), SIGKILL after 5 s. When the harness exits, everything left in its
   group and PTY session is killed, output is drained (1 s), the hook socket
   is closed, the session directory is deleted, then the `exited` frame is
   sent. A process that calls `setsid` escapes all of this; only the
   launcher's freeze/kill of the container is a security stop.

## What the cage's domain blocks (and why)

Every sandbox process is uid 1000, so without Landlock a harness could read
the runner secret from `/proc/1/environ` (docker-init) or the runner's
initial environ block, kill the runner, bind port 7000 and impersonate it to
the control plane (receiving session tokens and operator keystrokes). Each
session's domain blocks the first two: ptrace scoping (inherent in Landlock,
any ABI) denies the environ reads; `LANDLOCK_SCOPE_SIGNAL` (ABI 6) denies
signals to processes outside the domain. Abstract Unix sockets are scoped too.
TCP bind is deliberately **not** restricted (decided, `docs/roadmap.md`, "Open
items"): harnesses may run dev servers and local test servers on any port.
Port 7000 still cannot be taken over: the runner holds it (a second bind gets
`EADDRINUSE`), the runner cannot be signalled, the container stops if the
runner dies, and the control plane checks the runner's proof on every
connection. The cage still has `--allow-bind-port` (which turns on
`LANDLOCK_ACCESS_NET_BIND_TCP` with only the given ports allowed), but the
runner never passes it. The VM probe (`checks/probe-image.sh`) checks
both: port 7000 is refused as in use and a dev server on 127.0.0.1:8000 binds.

## Persistent harness state

The launcher mounts `<harness_state_root>/<sandbox>` read-write at
`/harness-state` (`HISTARIUM_RUNNER_HARNESS_STATE`); it outlives the container.
Each session gets `/harness-state/<harness>/` granted read-write by the cage
(not the whole mount). The Claude Code adapter links `~/.claude/projects` to
`/harness-state/claude-code/projects`: the transcripts (and Claude Code's
auto-memory notes beside them), so `claude --continue`, `--resume` and
`/resume` find earlier conversations after a shut down and start. The Codex
adapter links `$CODEX_HOME/sessions` to `/harness-state/codex/sessions` (the
rollouts; Codex rebuilds its thread index from them), so `codex resume --last`
and `/resume` work the same way. The Antigravity adapter links
`~/.gemini/antigravity-cli/{conversations,brain,conversation_summaries.db}` to
`/harness-state/antigravity/` (all three or none; `ensure_private_file` for the
database), so `agy --continue` finds the last conversation (checked with agy 1.5.23 in
the VM; the project file it needs is written fresh). Everything
else in HOME stays per session: `settings.json` (hooks), `.claude.json` (MCP
servers, trust), Codex's `config.toml` and `auth.json` are written fresh every start, so nothing planted in the
state can register a hook or an MCP server. The state is as untrusted as the
workspace (any session can write it): the runner makes its directories with
`mkdir` relative to a directory fd and opens them with `O_NOFOLLOW`, never
changing an existing entry; a symlink or file where a directory belongs turns
persistence off for that session instead of being followed. Persisted
auto-memory reaches later sessions' context, like a `CLAUDE.md` in the
workspace. Without the mount (tests) nothing persists.

## Hooks

The Claude Code adapter registers `histarium-hook --socket <root>/<id>/hook.sock <kind>`
for `SessionStart`, `UserPromptSubmit`, `Notification` (`permission_prompt`,
`idle_prompt`), `Stop`, `SubagentStart`, and `SubagentStop` in
`$HOME/.claude/settings.json` (0444; no `SessionEnd`: Claude Code also sends it on `/resume` and `/clear` while
its process keeps running, and a real exit is observed from the process), which also sets `skipWebFetchPreflight`
(WebFetch would otherwise ask `api.anthropic.com` first, which the proxy denies). The helper forwards at most
`hook_event_name`, `notification_type`, `message`, `agent_id`, `agent_type`
(1024 chars each; never tool input) and, for `prompt_submitted` only, the start
of Claude Code's `UserPromptSubmit` input field `prompt` (escape sequences and
control, format and separator characters removed, whitespace collapsed to one
line, first 500 characters: `HOOK_PROMPT_MAX_CHARS`), always exits 0 and
prints nothing. The runner cleans and bounds the prompt again
(`shared_data.sessions.clean_display_text`) and drops it on any other kind; it
is display-only text for the operator UI's session list. The runner accepts a connection only from a process in the harness's
PTY session or (Linux) a descendant of the harness, validates the message,
stamps `seq` (per session, from 0) and `reported_at`, and publishes it. The
event is bound to the socket's session; nothing in the message can rebind it.
Not a security control: same uid, writable HOME.

## Antigravity CLI (`adapters/antigravity.py`)

agy 1.5.23 runs with a per-session `~/.gemini` written fresh at every start: the stand-in token file
(`antigravity-cli/antigravity-oauth-token`, 0600: the session token as the access token, a placeholder refresh
token, expiry 2099, so agy never refreshes), the onboarding cache and default project id, `settings.json` (colour
scheme, `/workspace` trusted, no tips or feedback survey, agy's own terminal sandbox off), the CLI project's file,
`config/mcp_config.json` (the sandbox's in-cage MCP servers) and `config/hooks.json` (0444). Before the cage starts
the runner fetches the proxy's userinfo CA (`userinfo_ca.py`) and writes the bundle `SSL_CERT_FILE` names; no CA
means `launch_failed`, since agy fails every prompt when its token check (`www.googleapis.com/oauth2/v2/userinfo`,
answered by the forward proxy for agy sessions only) fails.

Hooks: `SessionStart`, `PreInvocation` and `Stop` run `histarium-hook --socket <sock> antigravity`, which maps them
itself (`hook_helper.antigravity_kind`): the root conversation's start, the first model call of a turn
(`invocationNum` 0, the prompt from `lastUserInput`) and its end (`turn_failed` when `terminationReason` is
`ERROR`); a subagent's start and end. The helper prints nothing, which agy accepts. `PreToolUse` answers
`{"decision":"ask"}` (agy's own permission dialog; an empty answer would deny every tool). No `SessionEnd`: no hook
ends a session. agy runs hooks only when Google's `listExperiments` answer turns on `enable-customization-kind-hooks`.

OSC 7501 (`osc7501.py`): `blocked:kind=permission` -> `waiting_for_permission`, `blocked:kind=question` ->
`waiting_for_input`, `working` after a wait -> `working`, `idle` after `working` or a wait (Esc, no `Stop`) ->
`waiting_for_input`, `error` -> `turn_failed`; `done`, `idle` at rest and the brief `blocked:kind=auth` at start report
nothing. Sandbox-reported display data, like hooks.

TCP bind stays unrestricted (`tests/test_antigravity_adapter.py`): agy's in-process language server binds two random
loopback ports at every start.

## Codex (`adapters/codex.py`)

Codex 0.169.0 runs with `--dangerously-bypass-hook-trust` (Codex runs a hook only
once it is trusted by a hash it computes; untrusted hooks block the TUI) and a
per-session `CODEX_HOME` holding:

- `auth.json` (0600): the stand-in login `{"auth_mode": "apikey", "OPENAI_API_KEY":
  <session token>}`. No OpenAI credential, no refresh token, no account id; the
  control plane swaps in an API key or its own ChatGPT login. A ChatGPT-mode
  stand-in was rejected (the TUI insists on ChatGPT workspace routing, which
  cannot go through the proxy; `docs/harness-notes.md`, section 2.2).
- `config.toml` (0444): a custom provider `histarium` (`base_url` =
  `HISTARIUM_OPENAI_BASE_URL`, default `http://control-plane:8080/proxy/openai/v1`,
  `requires_openai_auth`, no WebSockets), `chatgpt_base_url` at the proxy too,
  `sandbox_mode = "danger-full-access"` and `approval_policy = "on-request"`,
  update checks, analytics, feedback, OTLP, request compression, plugins,
  connectors, the background daemon and web search off (with its own sandbox off Codex declares only live web
  search, which the proxy refuses), the workspace trusted, the hooks and
  the sandbox's MCP servers.

Hooks: `SessionStart` -> `session_started`, `UserPromptSubmit` -> `prompt_submitted`
(the input's `prompt`, as for Claude Code), `PermissionRequest` ->
`waiting_for_permission`, `Stop` -> `turn_finished`, `Interrupt` (Esc during a
turn) -> `waiting_for_input`, `SubagentStop` -> `subagent_finished` (no `SessionEnd`: a
real exit is observed from the process); 3 s timeouts (Codex clamps `Interrupt` to that). Codex runs
hook commands in a new session: the hook socket admits them on Linux as
descendants of the harness.

## Gotchas

- Unix socket paths are limited to ~104 bytes on macOS: tests use short dirs
  under `/tmp`.
- The cage checks `sys.platform == "linux"` before probing Landlock: the raw
  syscall numbers mean something else on macOS.
- Tests replace Landlock only through a wrapper script around the real
  `cage.main` (`tests/conftest.py::fake_cage_command`); production code has no
  skip switch.
- On macOS the hook socket admits only processes in the harness's PTY session, so
  Codex's hooks (spawned in a new session) are refused there; Linux checks
  descent too. The tests' fake Codex runs hooks in the session.
- On macOS, CoreFoundation adds `__CF_USER_TEXT_ENCODING` inside every new
  process, and Python coerces an unavailable `LANG` by adding `LC_CTYPE`; the
  environment tests account for both.
