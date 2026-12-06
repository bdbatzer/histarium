# Harness notes

What the pinned harness versions actually do, as far as Histarium relies on it: the endpoints and headers they
send, the provider features they ask for, their background traffic and how it is switched off, their sign-in, hook
and terminal behaviour. The provider allowlists (`shared_data/definitions.py` `PROVIDER_ENDPOINTS`,
`control_plane/src/providers.py`, `control_plane/src/provider_features.py`), the forward proxy's quiet refusals
(`control_plane/src/sandbox_facing/forward_proxy.py`) and the runner adapters (`sandbox/src/runner/adapters/`) cite
the sections below.

Pinned versions (`sandbox/Dockerfile`): Claude Code 2.1.325, Codex CLI 0.169.0, Antigravity CLI (agy) 1.5.23.
Everything here was observed against those versions, with no real credential unless a section says otherwise. A
harness bump invalidates this file until it is checked again (section 4).

## 1. Claude Code 2.1.325

### 1.1 Running under the cage

- Claude Code runs headless and interactively with Landlock applied before `exec` (the cage,
  `sandbox/src/runner/cage.py`). Its native `Read`/`Write`/`Edit` tools and every child process are bound by the
  kernel; `--add-dir` (Claude Code's own permission layer) does not widen the grant.
- It keeps config, memory and project state under `$HOME/.claude` and creates a socket under `/tmp/cc-socks/`, so
  each session gets its own writable HOME and TMPDIR (the runner never grants the shared `/tmp`).
- The session's token goes in `CLAUDE_CODE_OAUTH_TOKEN`; the proxy swaps in the real bearer.

### 1.2 Inference endpoints

With `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and `ANTHROPIC_BASE_URL` at the proxy, inference is only `POST
/v1/messages` and `POST /v1/messages/count_tokens` (with the `beta` query parameter).

The CLI's OAuth account endpoints (`/api/oauth/profile`, `/api/oauth/usage`, `/api/claude_code/...`) use a built-in
`https://api.anthropic.com` that `ANTHROPIC_BASE_URL` does not move (only `CLAUDE_CODE_CUSTOM_OAUTH_URL` does, and it
accepts only Anthropic's own hosts). None was seen with a session token in `CLAUDE_CODE_OAUTH_TOKEN`; if one appears
(for example after `/usage`) the forward proxy denies it, which is harmless. Anthropic hosts stay out of
`extra_domains`.

### 1.3 Background egress

Without these settings, Claude Code in a sandbox sends CONNECTs for `downloads.claude.ai`, `github.com` and
`api.anthropic.com`, even with `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and `DISABLE_AUTOUPDATER=1`:

| Connection | Cause | Setting (in `sandbox/src/runner/`) |
| --- | --- | --- |
| `downloads.claude.ai` at start-up | auto-install of the official plugin marketplace; not covered by the essential-traffic mode; retried every session because HOME is fresh | `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1` (adapter env) |
| `github.com` at start-up, first without a token | the same auto-install's fallback, `git clone https://github.com/anthropics/claude-plugins-official`. The tokenless attempt is git: libcurl with `CURLAUTH_ANY` connects without credentials to learn the scheme, then retries with Basic after the 407 | the setting above; and `GIT_HTTP_PROXY_AUTHMETHOD=basic` (runner env, every harness) so git sends the proxy token at once |
| `api.anthropic.com` on WebFetch | WebFetch's preflight `GET https://api.anthropic.com/api/web/domain_info?domain=<host>` (a fixed host). Denied, it made every WebFetch fail with "Unable to verify if domain ... is safe to fetch" | `skipWebFetchPreflight: true` in the session's `settings.json` |

Also set: `DISABLE_TELEMETRY=1` and `DISABLE_ERROR_REPORTING=1` (implied by the essential-traffic mode; kept
explicitly).

### 1.4 Provider features

What a request may ask Anthropic to run (`provider_features.py`; anything else is refused before it goes upstream):

- Every tool of a main turn is declared without a `type` (client-executed): Agent, Bash, Edit, Read, Write, Skill,
  ToolSearch, WebFetch, WebSearch, ... WebFetch is client-side: one `CONNECT <host>:443` through the forward proxy.
- WebSearch is a separate `POST /v1/messages` whose only tool is `{"type": "web_search_20250305", "name":
  "web_search", "max_uses": 8}` (provider-run). The only typed tools in the binary are `web_search_20250305` and
  `advisor_20260301` (the opt-in advisor; refused).
- `anthropic-beta` values come from the bundle's feature registry (`provider_features.ANTHROPIC_BETAS`). A main
  turn sent `claude-code-20250219, oauth-2025-04-20, interleaved-thinking-2025-05-14,
  context-management-2025-06-27, per-turn-control-2026-07-01, mid-conversation-tool-changes-2026-07-01,
  thinking-token-count-2026-05-13, advanced-tool-use-2025-11-20, effort-2025-11-24, dangerous-tool-use-2026-09-03,
  thinking-display-updates-2026-08-18, afk-mode-2026-01-31, extended-cache-ttl-2025-04-11`; the WebSearch request
  added `redact-thinking-2026-02-12`. Left out of the allowlist: `mcp-servers-2025-12-04`, `files-api-2025-04-14`,
  `environments-2025-11-01`, `ccr-byoc-2025-07-29`, `tool-provenance-2026-10-26` and `advisor-tool-2026-03-01`.
- With `mid-conversation-tool-changes-2026-07-01` and `inline-tools-2026-09-15`, tool declarations also arrive inside
  the conversation: a system message with `{"type": "tool_addition", "tool": {"type": "tool_reference", "name":
  ...}}` or `{"type": "tool_addition", "tool": {"type": "tool_definition", "definition": <a tool>}}`, and
  `{"type": "tool_removal", ...}`. `provider_features.py` checks every `tool_definition` like `tools` and walks the
  whole payload for provider-tool-shaped objects.
- Request headers forwarded, by exact name: `x-stainless-arch`, `-lang`, `-os`, `-package-version`,
  `-retry-count`, `-runtime`, `-runtime-version`, `-timeout`, `-helper-method` (and Codex's, section 2.5).

## 2. Codex CLI 0.169.0

The adapter is `sandbox/src/runner/adapters/codex.py`; the proxy side is `control_plane/src/chatgpt_login.py` and
`control_plane/src/sandbox_facing/model_proxy.py`. `codex --strict-config` rejects any config key the version does
not know, which is how the adapter's `config.toml` is checked.

### 2.1 How Codex talks upstream

- ChatGPT mode (built-in `openai` provider): `POST https://chatgpt.com/backend-api/codex/responses`, first as a
  WebSocket upgrade (`openai-beta: responses_websockets=2026-02-06`), then plain HTTP with SSE, with `Authorization:
  Bearer <access token>`, `ChatGPT-Account-Id`, `originator`, `version`, `session-id`, `thread-id`,
  `x-client-request-id`, `x-codex-*` and a zstd-compressed body.
- API-key mode: `https://api.openai.com/v1/responses` with the key as the bearer.
- `openai_base_url` moves the built-in provider (`chatgpt_base_url` does not: it is the ChatGPT backend for plugins,
  accounts and analytics). A custom `[model_providers.<id>]` with `base_url`, `wire_api = "responses"`,
  `requires_openai_auth = true` and `supports_websockets = false` sends plain HTTP only. Compaction is a plain
  `POST .../responses` too.

### 2.2 Why the sandbox's stand-in is an API-key login

A ChatGPT-mode stand-in (`auth_mode: chatgpt`, placeholder tokens) works for `codex exec`, but the TUI first runs
"workspace routing discovery": `GET <chatgpt_base_url>/wham/accounts/check` must list the account with an HTTPS
`workspace_backend_origin`, or the TUI exits (`account/read failed: workspace routing discovery failed`). That
origin becomes the ChatGPT backend, which cannot be `http://control-plane:8080`. ChatGPT mode also sends plugin,
connector, account-settings and analytics calls and refreshes its tokens on a schedule.

With an API-key stand-in (`auth_mode: apikey`, the session token as the key) Codex sends nothing but `POST
<base_url>/responses` and never refreshes. The control plane maps that one route onto the ChatGPT backend when it
holds a ChatGPT login.

### 2.3 Refresh

What the control plane's own ChatGPT login sends: `POST https://auth.openai.com/oauth/token`, `Content-Type:
application/json`, body `{"client_id": "app_EMoamEEZ73f0CkXaXp7hrann", "grant_type": "refresh_token",
"refresh_reason": "scheduled", "refresh_token": ...}`. The adapter sets
`CODEX_REFRESH_TOKEN_URL_OVERRIDE=http://control-plane:8080/proxy/openai/oauth/token`, which the proxy refuses (not
an allowed endpoint), so even a refresh attempt never reaches OpenAI.

### 2.4 Background egress

With a fresh `CODEX_HOME`, and what turns each off (all in the adapter's `config.toml`):

| Seen | Cause | Setting |
| --- | --- | --- |
| `GET .../backend-api/ps/plugins/installed`, `.../ps/plugins/suggested/codex`, `POST .../ps/mcp` | remote plugins and the connectors MCP | `features.plugins`, `remote_plugin`, `apps`, `tool_suggest` = false (and the API-key stand-in) |
| `GET .../backend-api/wham/accounts/check`, `.../wham/settings/user` | ChatGPT account and settings | the API-key stand-in |
| `POST .../backend-api/codex/analytics-events/events` | analytics | `[analytics] enabled = false` |
| `CONNECT ab.chatgpt.com:443` | OTLP metrics | `[otel]` exporters `none` |
| request body `Content-Encoding: zstd` | request compression | `features.enable_request_compression = false` (the proxy scans plain JSON; a zstd body is refused) |
| WebSocket upgrade on `/responses` | Responses over WebSocket | custom provider with `supports_websockets = false` |
| release checks | update check | `check_for_update_on_startup = false`, `features.in_app_updates = false` |
| shared background app server | daemon | `features.daemon_auto_start = false` |
| `CONNECT raw.githubusercontent.com:443` at TUI start | the announcement tip (`openai/codex/main/announcement_tip.toml`) | none in 0.169.0 (`tui.show_tooltips = false` does not stop it); denied by the forward proxy, harmless |

### 2.5 Provider features

- With the adapter's config and its default model (code mode) the tools are declared in an `additional_tools`
  input item: `namespace` groups of `custom` (`exec`) and `function` tools; no `tools` field. With `-m gpt-5.5` the
  request's `tools` are `function` and `custom` tools, `{"type": "tool_search", "execution": "client"}` and
  `{"type": "web_search", "external_web_access": ..., "search_content_types": ["text", "image"]}`.
- No `openai-beta` header (WebSockets off); `x-codex-beta-features: remote_compaction_v2`.
- Headers forwarded, by exact name: `x-codex-beta-features`, `-window-id`, `-turn-metadata`, `-installation-id`,
  `-parent-thread-id`, `x-openai-subagent`, `x-openai-internal-codex-responses-lite`, `x-client-request-id`.
- Images go only as `data:` URLs (`view_image`, pasted images), so any other `image_url`, and any `file_url`, is
  refused.
- **Web search can open pages.** `web_search_call` items have the actions `search`, `open_page` (`url`) and
  `find_in_page`; with live access (`external_web_access: true`) the model can have OpenAI fetch a URL it chooses.
  The proxy refuses live search (`external_web_access` must be `false`). Codex 0.169.0 with its own sandbox off
  (`sandbox_mode = "danger-full-access"`) declares `external_web_access: true` whatever `web_search = "cached"`,
  `web_search_mode` or `features.web_search_request` say; only `web_search = "disabled"` stops it, so the adapter
  sets that and Codex sessions have no web search.

### 2.6 Session behaviour

- Codex's own sandbox is off (`sandbox_mode = "danger-full-access"`: its Linux sandboxing needs namespaces the
  container does not allow; the Histarium cage is the boundary) with `approval_policy = "on-request"`. The workspace
  is pre-trusted (`[projects."/workspace"] trust_level = "trusted"`); `notice.hide_full_access_warning` and
  `hide_world_writable_warning` skip those dialogs.
- Esc stops a running turn ("Conversation interrupted") and keeps the session. Ctrl+J is a newline.
- Hooks (`[[hooks.<Event>]]`) get Claude Code's stdin JSON (`hook_event_name`, `prompt` for `UserPromptSubmit`,
  `tool_name` and `tool_input` for `PermissionRequest`). `PermissionRequest` fires when Codex shows an approval
  prompt, so "waiting for approval" is covered. Hooks run only when trusted (a hash stored under `hooks.state`);
  without trust the TUI blocks input, so the runner passes `--dangerously-bypass-hook-trust`. `Interrupt` and
  `SessionEnd` hooks are clamped to 3 s. Hook commands run in a new session, so the runner admits them as
  descendants of the harness. The legacy `notify` program reports only `agent-turn-complete`, also for the hidden
  title turn, so it is not used.
- Conversations are rollouts under `$CODEX_HOME/sessions/YYYY/MM/DD/`. With only that directory kept, a fresh
  `CODEX_HOME` rebuilds its index, and `codex resume --last` and `/resume` find them. A read-only `config.toml`
  (0444) is fine.
- `spawn_agent` threads all send the session's id as `prompt_cache_key` and start from a copy of the parent's
  history; the thread id in `client_metadata` tells them apart (the recorder keys Codex streams by it).

## 3. Antigravity CLI (agy) 1.5.23

First observed in the dev VM with a stand-in control plane, then with a real Google account (the "aicode" and
account-answer findings below).

### 3.1 Install and pinning

- One Go binary (about 268 MB, glibc only) in a tar.gz. Versioned, immutable URLs:
  `storage.googleapis.com/antigravity-public/antigravity-cli/<version>-<execution_id>/linux-{arm,x64}/cli_linux_{arm64,x64}.tar.gz`
  (1.5.23: execution id `4790387785728000`). The URL pattern and our sha512 values are in `sandbox/Dockerfile`.
- **No published signature.** Google's sha512 comes from the same origin as the binary, so the pinned sha512
  protects against later changes, not against a bad first download.
- The auto-updater skips itself when the binary's directory is not writable (the image installs it read-only).

### 3.2 Model endpoint

`CLOUD_CODE_URL=http://host:port` moves every Code Assist call to that address over plain HTTP, with the token
file's access token as the bearer (default host `https://daily-cloudcode-pa.googleapis.com`; `v1internal` is
undocumented).

- Start-up: `v1internal:loadCodeAssist`, `fetchAdminControls`, `fetchUserInfo` (carries
  `userSettings.telemetryEnabled`), `retrieveUserQuotaSummary`, `fetchAvailableModels`, `listExperiments`, `GET
  v1internal/cascadeNuxes?page_size=1000`; `setUserSettings` only during onboarding.
- Per turn: `writeTrajectoryAcls`, several `streamGenerateContent?alt=sse` (`requestType` `agent`, `checkpoint` or
  `agent_monitoring`), and `recordTrajectoryAnalytics` (about 145 KB including prompts; only while telemetry is on).
  Its `search_web` tool uses `generateContent` (`requestType` `web_search`).
- The proxy forwards exactly these methods, answers `recordTrajectoryAnalytics` and `setUserSettings` itself, rewrites
  `fetchUserInfo` to `telemetryEnabled: false`, and removes from the account answers the fields that may carry the
  operator's identity (`docs/security-overview.md`, section 4.1).
- Hosts the override does not move: `www.googleapis.com/oauth2/v2/userinfo` (section 3.3), `play.googleapis.com/log`,
  `aicode.googleapis.com` and `businessaicode.googleapis.com`, `www.gstatic.com` marketplace lists,
  `lh3.googleusercontent.com`, `oauth2.googleapis.com/token` (section 3.5).
- A non-200 `loadCodeAssist` blocks every prompt.

### 3.3 Sign-in and the token check

- PKCE paste-a-code flow. Client `1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com` (an
  installed-app client; its secret is embedded in the binary), redirect `https://antigravity.google/oauth-callback`,
  `access_type=offline`, `prompt=consent`, scopes cloud-platform, userinfo.email, userinfo.profile, cclog,
  experimentsandconfigs, aicode, openid. Token exchange and refresh are ordinary form POSTs to
  `oauth2.googleapis.com/token`, so the control plane runs the flow itself (`control_plane/src/signin/google_oauth.py`).
- Token file (no keyring in the sandbox): `~/.gemini/antigravity-cli/antigravity-oauth-token` (0600),
  `{"token": {access_token, token_type, refresh_token, expiry, expires_in}, "auth_method": "consumer",
  "id_token_email"}`. The runner writes a stand-in: the session token, a placeholder refresh token and
  `"expiry": "2099-01-01T00:00:00Z"`, plus `cache/onboarding.json` (`consumerOnboardingComplete`,
  `onboardingComplete` true), `cache/default_project_id.txt` and `settings.json` (`trustedWorkspaces:
  ["/workspace"]`, `showTips: false`, `showFeedbackSurvey: false`). agy does not validate the token locally.
- **The token check is required.** agy calls `GET www.googleapis.com/oauth2/v2/userinfo` before every prompt; if it
  fails (403, 503 or a dropped connection) every prompt fails with "Eligibility check failed". A synthetic answer
  served through TLS interception, with agy trusting a CA only through `SSL_CERT_FILE`, works: this is the forward
  proxy's one TLS interception (`docs/security-overview.md`, section 4.2.1).
- **Never answer 401.** On 401 agy tries 13 refreshes against `oauth2.googleapis.com` and asks the user to sign in
  again; on 403 it shows the message and the session stays usable. The proxy turns an upstream 401 into a 403.

### 3.4 Language server

agy runs an in-process language server that binds two random ports on 127.0.0.1 at every start (gRPC over
self-signed HTTPS, and Connect/JSON over HTTP with a per-process CSRF token). There is no flag for fixed ports or a
Unix socket. The cage leaves TCP bind unrestricted, so this works; other sessions in the same sandbox share loopback
and the CSRF token is the only gate (same trust domain).

### 3.5 Telemetry and other egress

| Traffic | Handling |
| --- | --- |
| `play.googleapis.com/log`, every few seconds, with the bearer | No switch exists. Refused by the forward proxy; for Antigravity sessions recorded in the security audit log only (`telemetry_refused`) |
| `recordTrajectoryAnalytics` | Stops when `fetchUserInfo` says `telemetryEnabled: false` (the proxy rewrites it) and is answered locally anyway |
| `aicode.googleapis.com`, `businessaicode.googleapis.com` | Google's AI Code API (config `fetchConfig`, shadow comparisons of licences, quota and user settings, a second model route, remote-agent features). Refused quietly (`ai_code_refused`); agy falls back to Code Assist and retries about every 59 s |
| `www.gstatic.com` marketplace lists, avatar host | Refused with ordinary `egress_denied` events, once per start; harmless |
| token refresh | Only after a 401, which the proxy never sends |
| agy's own terminal sandbox | Needs user namespaces; `enableTerminalSandbox` stays off |

### 3.6 Status signals

- Hooks (`~/.gemini/config/hooks.json`, or a workspace `.agents/hooks.json`, enabled by Google's
  `enable-customization-kind-hooks` experiment): `SessionStart` (at the first prompt), `PreInvocation`,
  `PreToolUse`, `PostToolUse`, `PostInvocation`, `Stop`; payloads carry `conversationId`, `rootConversationId`,
  `lastUserInput`, `toolCall`, `terminationReason`. **A `PreToolUse` hook answering `{}` denies the tool**; the
  runner's answers `{"decision": "ask"}`. There is no hook for permission waits, questions or interrupts.
- OSC 7501 with `AGY_CLI_OSC7501=on`: `ESC ] 7501 ; state=<s>[:kind=<k>]:app=antigravity[:msg=<base64>] BEL`; states
  `idle`, `working`, `blocked:kind=permission|question|auth`, `done`, `error`. `AGY_CLI_OSC7501_MESSAGES=brief` keeps
  commands and replies out of the status. A brief `blocked:kind=auth` can flash at start
  (`sandbox/src/runner/osc7501.py`).
- Mapping: hooks give session started, prompt submitted (`PreInvocation` with `invocationNum` 0) and turn finished
  (`Stop`); OSC 7501 gives waiting for approval or input, interrupted (`working` then `idle` with no `Stop`) and
  error. Hook commands need `waitid` and `pidfd_send_signal` in the seccomp profile (Go waits for children through a
  pidfd); without them every tool call is denied.

### 3.7 Subagents

`invoke_subagent` (`TypeName` `self` or `research`, `Role`, `Prompt`, `Model`, `Workspace`) runs the child in the
background. Its requests carry their own `cascade_id`, `trajectory_id` and `sessionId` plus `parent_cascade_id`,
`root_cascade_id` and `subagent_type` in `request.labels`; its hooks carry their own `conversationId` with
`rootConversationId` = the parent. The recorder joins the hooks and the traffic into one agent.

### 3.8 Files

- Workspace: `.agents/`, `.agent/`, `_agents/`, `_agent/` (hooks, rules, skills, plugins with their own hooks and MCP
  config), `GEMINI.md`, `AGENTS.md`. All four `.agents` spellings are protected workspace paths
  (`launcher/src/histarium_launcher/docker_argv.py`).
- Home: `~/.gemini/antigravity-cli/` (settings, token, `conversations/`, `brain/`, `conversation_summaries.db`, cache,
  logs), `~/.gemini/config/`, `~/.config/antigravity/plugin-secrets.json`. `conversations/`, `brain/` and
  `conversation_summaries.db` persist under `/harness-state/antigravity` for `--continue`; its SQLite stores need
  `fdatasync`.

### 3.9 Keys

Esc interrupts (the session stays); Ctrl+J is a newline; the permission dialog takes 1-4 or ↑/↓ plus Enter (`y` does
not approve); Tab amends, Ctrl+G edits the command; Shift+Tab cycles modes; Ctrl+O expands output.

### 3.10 Gemini API-key mode (not used yet)

For roadmap work on API keys: with `settings.json` `modelProvider: "gemini"`, `GEMINI_API_KEY=<token>` and
`GOOGLE_GEMINI_BASE_URL=http://...`, agy sends `POST /v1beta/models/<model>:streamGenerateContent?alt=sse` with
`X-Goog-Api-Key`, makes no userinfo call and never refreshes.

## 4. Checking a harness bump

A new harness version is not trusted until it is checked again:

1. Change the version (and for agy the URL and sha512) in `sandbox/Dockerfile` and run `checks/probe-image.sh` in
   the dev VM (`docs/developer-guide.md`, "Probes"). It drives each harness through the runner under the full cage
   against fake providers and fails on any request outside the allowlists.
2. Check the adapter's config is still accepted (`codex --strict-config` for Codex).
3. Run each harness in the dev VM against the real provider and read the proxy's audit log
   (`/var/lib/histarium-proxy/activity/security-audit.jsonl`): new refused hosts, endpoints, features or headers
   show up there as `egress_denied` and `provider_denied`. Decide each one, then update the allowlists and this
   file.
4. Run `checks/probe-isolation.sh` against a launcher-started sandbox on the new image.
