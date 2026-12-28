# control_plane

The trusted side. It never runs untrusted code. One image runs as **three
containers** with separate uids (the privilege split), so that code execution in the process that
parses sandbox traffic does not reach operator authority:

| Container | Module | uid | Port / socket | Who talks to it | Authentication |
|---|---|---|---|---|---|
| `histarium-proxy` (sandbox-facing) | `src/sandbox_facing/` | 10002 | 8080 on every sandbox network as `control-plane`; the runner relay socket | sandboxes; the operator (relay) | per-session token + network binding; relay: the operator's uid |
| `histarium-operator` | `src/operator_app/` | 10001 | 8090 on its own network, published to host loopback only (Tailscale Serve in front); the RPC socket | the operator's browser; the proxy (RPC) | passkey session cookie; RPC: the proxy's uid |
| `histarium-gitlog` (git worker) | `src/workspace_files/gitlog_service.py` | 10003 | a Unix socket; no network | the operator | the operator's uid |

What each holds:

- **Proxy**: the model proxy, the CONNECT forward proxy, the secret rules and the credential tripwire, the
  injected upstream credentials (read-only; of the ChatGPT login only the access token), and the runner relay
  (which can only deny: the runner channel is sealed end to end). It reads an immutable snapshot of the access
  tables (token checks, sandbox policy snapshots, the revocation epoch, cutoffs) and writes only its own logs
  and its pending stops and events. No writable store, no launcher socket, no runner secret, no definitions, workspaces or
  attachments.
- **Operator**: the `SessionSupervisor`, the state store (`state.db` and the master `access.db`, which only it
  writes, and the snapshot it publishes), the launcher socket and runner secrets, the operator API and UI, the
  recorder, the sign-in files (only it writes them; the ChatGPT login 0600 in its own state directory), and
  the **RPC** the proxy uses for everything it needs done (`src/rpc/`, `shared_data/control_plane_rpc.py`). On
  its own network, never on a sandbox network (the launcher refuses).
- **Git worker**: reads commits from a confined `.git` copy with dulwich; nothing else mounted, no network.

A sandbox can never reach operator authority: the operator container is on no network a sandbox can address,
there is no operator route on 8080, and what the proxy can ask over the RPC is limited to what it could cause
anyway (record an event of a kind it observes, stop a sandbox, acknowledge a cutoff, record parsed traffic,
report a refused credential, ask for a ChatGPT refresh, hold a CONNECT for the operator's decision). Nothing it
can ask resumes, thaws or un-suspends a frozen sandbox: only the operator's Resume does (see "Freeze and
Resume" below).
`python -m src.operator_app` and `python -m src.sandbox_facing` are the two entrypoints (Docker restarts each
container on its own).

Security reviews: two external reviews (of the operator side and of the privilege split) found issues that are all
fixed; the privilege split is pending a VM run. The regression tests are `tests/test_operator_listener.py`,
`test_operator_lockout.py`, `test_resource_bounds.py`,
`test_proxy_hardening.py`, `test_stop_robustness.py`,
`test_runner_redirects.py`, `test_hostile_workspace.py`,
`test_session_exits.py`, and for 4c `test_privilege_split.py` (RPC and relay peer uids, what the proxy may
ask, a stop the operator cannot receive, the RPC bounds and rate limits, freeze first, a stop surviving a proxy
restart, the relay socket path), `test_store.py` (what `access.db` holds, the snapshot and its reader),
`test_binding.py`, `test_clients.py` (a changed reply or an injected frame is refused) and `test_processes.py`
(the two entrypoints as separate OS processes, a security stop across them). Freeze and Resume: `test_freeze_resume.py`
(thaw before the tokens, a thaw not confirmed, a freeze during the resume, hook events never resume, the freeze
cause, the freeze timeout and its restart), `test_model_proxy.py`
`test_a_suspended_token_is_refused_until_the_resume_completes`, `test_operator_routes.py` (the resume step-up, bound
to its freeze; the confirmed Start after a security stop).

Threat model and enforced-vs-target controls: `docs/security-overview.md`.

## Layout

```
src/
  healthcheck.py        each container's HEALTHCHECK: python -m src.healthcheck operator|proxy|gitlog
  netinfo.py            a container's egress address, interface networks, the sandbox-network check
  config.py             ControlPlaneConfig (strict TOML; examples/control-plane.toml), [uids] of the containers
  rpc/                  the proxy -> operator RPC: framing.py (frames, SO_PEERCRED), server.py (operator; the
                        proxy's uid only, 64 KiB frames, record_exchange as a 512 KiB envelope then raw
                        blobs hashed as they are read, larger exchanges as numbered parts assembled before
                        recording, one envelope at a time, invalid frames counted and alarmed, admission
                        classes), client.py (proxy; the operator's uid only),
                        service.py (what each request may do on the operator side: started sandboxes only,
                        per-method and per-sandbox rate limits, store-write slots, a recorder queue charged
                        at real cost that refuses instead of waiting)
  clock.py              UTC clock and the store's timestamp text form
  tokens.py             session tokens (gst_ + 32 random bytes), header parsing
  providers.py          operator-installed API keys (credentials dir) and the endpoint allowlist
  provider_features.py  what a forwarded request may ask the provider to run: tool types and beta headers
                        per provider (client-run tools and web search; no provider-run fetch, MCP or code;
                        Google: functionDeclarations and googleSearch only, no fileData)
  login_files.py        the control plane's own sign-ins: owner checks, atomic writes, flock (written by the
                        operator only; what the proxy injects 0640 in <shared_dir>/credentials/)
  chatgpt_login.py      the ChatGPT login for Codex: the operator's login (0600, refresh, rotation, write-back,
                        locks) and the access file it publishes; ChatGptAccessReader (the proxy's side)
  anthropic_login.py    the Claude sign-in for Claude Code (claude setup-token's token and its expiry)
  google_login.py       the Google sign-in for Antigravity CLI: the operator's sign-in (0600, refresh with agy's
                        public installed-app client, locks, write-back) and the access file it publishes;
                        GoogleAccessReader (the proxy's side)
  credential_notices.py "<provider> sign-in expired" notices (store settings; never a security event)
  netdiag.py            one-line reasons for unreachable upstreams (DNS, connect, TLS, timeout)
  signin/               provider status and sign-in for "New session" (operator process): status.py (checks,
                        30 s cache), service.py (flows), chatgpt_device.py (codex login --device-auth),
                        anthropic_oauth.py (claude setup-token's PKCE flow), google_oauth.py (agy's PKCE
                        paste-code flow), common.py
  events.py             SecurityEventPipeline: one way in for every source
  connections.py        ConnectionRegistry + AccessWatcher (revocation reaches open streams)
  approvals.py          exit-point approval hold, decision recording, expiry
  security_stop.py      SecurityStopper (operator): launcher freeze started first, then the suspension -> StopResult;
                        freeze_cause (what froze it, from the definition's rules the proxy named)
  store/                state.db + access.db (schema.py), the operator's repository (store.py, publishes the
                        access snapshot), the proxy's immutable view of the snapshot (access.py)
  clients/launcher.py   async launcher Unix-socket client (timeouts)
  clients/runner.py     async runner client: HMAC challenge, proof always verified, sealed bodies and frames
  supervisor/           SessionSupervisor (the API the operator routes call), TerminalBridge
  sandbox_facing/       server.py (port 8080, CONNECT sniffing, bounded heads), model_proxy.py,
                        forward_proxy.py, binding.py (learned from Docker DNS), context.py, credentials.py (live
                        sign-ins, read-only), limits.py (connection caps, concurrency and memory budget),
                        operator_link.py (events, stops persisted until delivered, acks, recording, holds over
                        the RPC), recording.py (parse and redact exchanges), relay.py (the operator's runner
                        relay; deny-only)
  operator_app/         the operator API and UI shell (see "Operator process" below):
                        app.py, guard.py, auth.py, auth_routes.py, routes.py, provider_routes.py, live.py,
                        notification_routes.py,
                        terminal_ws.py, api_support.py, services.py, audit.py, enroll.py,
                        listener.py (egress-only bind, self-check, per-connection policy),
                        http.py (uvicorn bounds, request-head timeout),
                        static/ (generated by operator_ui/, committed; do not edit)
  workspace_files/      safe workspace reading for the recorder (see "Reading workspaces" below): walk.py (the only
                        code that reads workspaces), diff.py (bounded diffs and line counts of stored versions),
                        gitlog.py (commits from a confined copy, read by the git worker container);
                        gitlog_service.py (the git worker container's process); diff_worker.py and
                        gitlog_worker.py: limited subprocesses
  runs/                 runs and the recorder (see "Runs and the recorder" below): rundb.py,
                        recorder.py, traffic.py, sessions.py, workspace.py, inotify.py, manager.py
  attachments.py        uploads into <attachments_root>/<sandbox>/
  notifications/        Web Push (operator, with [web_push]): webpush.py (RFC 8291 encryption, VAPID, the push
                        service allowlist), notifier.py (what the store records -> PushNotice, rate limits)
  security/             secret_scanner.py (sandbox rules plus the credential tripwire), redaction.py, addresses.py, rate_limit.py
  observability/        activity log (redacted, bounded), provider body parsers, logfile.py (BoundedLog)
examples/control-plane.toml
tests/                  fakes.py: fake launcher (real socket protocol), fake runner (real HMAC + proof),
                        fake model provider; soft_authenticator.py: a software passkey producing
                        real WebAuthn responses; no Docker needed
```

## Containers

Every container: a numeric non-root uid, `--cap-drop ALL`, no added capabilities, not privileged,
`no-new-privileges`, `--read-only`, `--init`, its own AppArmor profile (`deploy/apparmor/histarium-{operator,proxy,
gitlog}`). Host path = container path everywhere; the launcher checks the proxy's and the operator's mounts
against exactly these lists (`launcher.toml` `proxy_mounts` / `operator_mounts`) before every start.
`python3 -m deploy up` runs all three (`deploy/AGENTS.md`); `docs/admin-guide.md` brings the whole system up.

**Operator** (`histarium-operator`, `10001:10001`, groups `histarium-cp` and `histarium-proxy`; network
`histarium-operator`, `127.0.0.1:8090` published):

| Path | Mode | Content |
|---|---|---|
| `/var/lib/histarium` | rw | `state.db` and `access.db` (the master, 0600; + journals), `credentials/openai-chatgpt.json` (the ChatGPT login with its refresh token, 0600), `credentials/google-oauth.json` (the Google sign-in with its refresh token, 0600), `activity/` (`security-events.jsonl`, `operator-audit.jsonl`), `reserve.bin`, `web-push-key.pem` (the VAPID key, 0600, with `[web_push]`) |
| `/var/lib/histarium-runs` | rw | recorded runs, `<sandbox>/<run-id>/` (`run.db`, `blobs/`); a filesystem of its own (`deploy up` and the operator process at start-up refuse otherwise, `st_dev`), so recordings never fill the state's disk |
| `/var/lib/histarium-shared` | rw | written by the operator, read by the proxy (setgid `histarium-proxy`, 2750): `access.db` (the snapshot, 0640, replaced atomically after every access change), `credentials/` (2750): what the proxy injects, `anthropic-oauth.json` (token and expiry), `openai-chatgpt-access.json` (access token, account id, expiry) and `google-access.json` (access token, expiry), each 0640, and `operator.sock` (the RPC, 0660) |
| `/var/lib/histarium-proxy/relay` | ro | `relay.sock`, the proxy's runner relay (owner 10002, group `histarium-cp`) |
| `/var/lib/histarium-gitlog/jobs` | rw | confined `.git` copies for the git worker (0750, group `histarium-gitlog`); a filesystem of its own, apart from the state's and the runs' (`deploy up` and the operator at start-up refuse otherwise), since a copy is as large as the repository |
| `/var/lib/histarium-gitlog/run` | ro | `gitlog.sock` (owner 10003, group `histarium-cp`) |
| `/run/histarium` | ro | `launcher.sock`, `runner-secrets/<sandbox>` (mount the directory, not the socket) |
| `/srv/histarium/sandboxes` | ro | project definitions |
| `/srv/histarium/workspaces` | ro | workspaces (the definition loader checks them; the recorder's watcher reads them) |
| `/srv/histarium/attachments` | rw | `<sandbox>/` folders made by the launcher (root, group `histarium-cp`, 0775); uploads land here, mode 0644 |
| `/etc/histarium/credentials` | ro | optional operator-installed API keys (`anthropic.env`, `openai.env`; root, group `histarium-proxy`, 0640), for the status check. Google has no key mode: a `google.env` stops the proxy and the status check names it |
| `/etc/histarium/control-plane.toml` | ro | config (root, group `histarium-proxy`, 0640; `HISTARIUM_CP_CONFIG` overrides the path) |

**Proxy** (`histarium-proxy`, `10002:10002`, group `histarium-proxy` only; network `histarium-egress`, plus each
sandbox network the launcher connects it to as `control-plane`; 8080 is not published):

| Path | Mode | Content |
|---|---|---|
| `/var/lib/histarium-shared` | **ro** | `access.db` (opened `mode=ro&immutable=1`, reopened when replaced; AppArmor denies even locks), the sign-ins (accepted only when owned by the operator's uid, never group-writable), `operator.sock` |
| `/var/lib/histarium-proxy` | rw | `activity/` (`activity.jsonl`, `security-audit.jsonl`), `pending-cutoffs.json` (stops not yet delivered, 0600), `pending-events.jsonl` (security events not yet delivered, 0600), `relay/relay.sock` |
| `/etc/histarium/credentials` | ro | the API keys it injects |
| `/etc/histarium/control-plane.toml` | ro | config |

**Git worker** (`histarium-gitlog`, `10003:10003`, group `histarium-gitlog`; `network_mode: none`): the jobs
directory read-only and its socket directory read-write; no config, no credentials, no state.

Egress: the proxy connects only to the configured upstream of the provider bound to a session token, and,
through the forward proxy, to the sandbox's `extra_domains` on 443 after address checks; the operator only to
the providers' sign-in, token and status endpoints. There is no in-container firewall (the launcher requires
unprivileged containers); host-level firewalling of the control plane's egress is part of the server deployment (roadmap).

## State store (`src/store/`)

Two SQLite files, split by who may read them (`store/schema.py` lists every table):

- **`access.db`** (the master in `/var/lib/histarium`, 0600): only what the proxy must read to authorize a
  request: `sandboxes` (launcher-observed state, access enabled/suspended/cut_off, the definition snapshot taken at
  start), `session_tokens` (SHA-256 only; ending a session revokes its tokens), `cutoffs` (acknowledged by
  both sides; the proxy's column is written by the operator on its behalf) and `meta` (schema version,
  revocation epoch). After every write that changes it the operator publishes a complete copy to
  `/var/lib/histarium-shared/access.db` (`Store.publish`: `VACUUM INTO` a temporary file, 0640, fsync, atomic
  rename, fsync the directory). The proxy opens the snapshot read-only and immutable (`AccessReader`,
  `mode=ro&immutable=1`: no locks, no journal) and reopens it when its (device, inode) changes, so it can
  never hold a lock that delays an operator write (review H2); a missing file makes it refuse requests
  (fails closed). The reader holds a descriptor of the snapshot (the inode pin) and takes its identity from
  it; SQLite is pointed at `/proc/self/fd/N` but on Linux reopens the file by its path, so after opening the
  reader checks that the path still names the pinned inode, and a mismatch or a failed open is
  `AccessUnavailable` (503) (review N2, L1). Each publish bumps `meta.snapshot_generation`; a reader that would
  go back a generation is refused, logged once per outage (L2). A failed publish after a commit is retried
  alone, at once and then on every later `AsyncStore.run` of either store connection (`publish_pending` is
  shared by the main store and the stop lane, L3), never by repeating the write; while it is pending the operator
  UI shows a system alarm (`publish_pending_since`); orphan temporaries are swept
  at start; an acknowledgement that changes nothing publishes nothing (review N3, N4). The proxy keeps a
  sandbox it stopped blocked until the snapshot shows the cutoff (`ProxyStopper`, L3).
- **`state.db`** (`/var/lib/histarium`, 0600): everything else: the operator's side of each sandbox (when observed,
  why access changed, started, the live run, while frozen its `Suspension`: what froze it and the freeze timeout's
  deadline), `sessions` (with `last_prompt`), `approvals`, `security_events`
  (append-only by trigger), `hook_events`, `stops`, `settings`, `runs`, `operator_credentials`,
  `operator_sessions` (SHA-256 of the cookie only), `enrollment_codes`, `webauthn_challenges`.

The operator's `Store` opens `state.db` and attaches the master `access.db` as `access`; both use a rollback
journal (`TRUNCATE`, synchronous FULL), so a transaction that changes both (a cutoff, a session end) is atomic.
Every write is one `BEGIN IMMEDIATE` transaction, `busy_timeout` 5 s. The supervisor keeps a second `Store` on
the same files for security stops (the stop lane), so a stop never queues behind other writes on the store
thread. `AsyncStore.run(fn)` executes on one dedicated thread; on "database or disk is full" it deletes the
`reserve.bin` ballast (32 MiB, made at start by `python -m src.operator_app`) once and retries, so a security
stop can still be recorded on a full disk. Hook events are pruned to 10,000 per sandbox, finished approvals to
500 per sandbox, and at most 64 approvals may be pending per sandbox. A graceful stop also records a `cutoffs`
row (access stays enabled) so both sides confirm closing connections. There is no network binding in the store
any more (the proxy learns it, `sandbox_facing/binding.py`). `sandboxes.outcome_request_json` holds a freeze or
shut down the launcher has not confirmed (`OutcomeRequest`; `request_outcome`, `outcome_attempted`,
`pending_outcomes`; a shut down keeps its `ShutdownCause`, which decides how the run is sealed). Schema 10
(a freeze suspends: access `suspended`, `sandboxes.suspension_json`, `cutoffs.sessions_suspended`). **No migrations**: empty files get the
current schema; any other version (or only one of the two files) is refused at start-up with the reset steps
(delete `state.db*` and `access.db*` in `/var/lib/histarium`, the runs in `/var/lib/histarium-runs` and `access.db*` in `/var/lib/histarium-shared`, re-enroll;
`docs/admin-guide.md`, "Resetting the state"). Invariants are listed in `store/store.py`.

## Sandbox-facing process

- **Model proxy** `/proxy/{provider}/{path}`: token from `x-api-key` or
  `Authorization: Bearer` -> `access.db` lookup on every request (no positive
  cache; a suspended sandbox's tokens, and those of one blocked here by a freeze in flight, get 503 with
  `Retry-After: 2` and `x-should-retry: true` from its own network, never 401, so the harness retries instead of
  giving up on its credential: Claude Code 2.1.325 with its OAuth token stops after one retry of a 401 but retries
  503 for minutes, Codex 0.169.0 retries 503 about 30 times `Retry-After` apart, captured against a local fake
  endpoint; the forward proxy answers such a CONNECT 503 with `Retry-After` instead of 407; a revoked token keeps
  its 401/407) -> network binding -> per-session rate limit (refused requests
  count) -> provider bound to the token and allowed by the definition
  snapshot -> endpoint allowlist (`providers.PROVIDER_SPECS`; Anthropic:
  `POST /v1/messages`, `POST /v1/messages/count_tokens`, query `beta`;
  OpenAI: `POST /v1/responses`, no query; Google: the Code Assist methods Antigravity CLI 1.5.23 calls, query
  `alt` and `page_size`, with `recordTrajectoryAnalytics` and `setUserSettings` answered here with `{}` instead) ->
  per-sandbox concurrency (16) and the buffered-body memory budget
  (`limits.py`) -> body limit (8 MiB decompressed, 60 s) -> the body must be
  JSON with no key repeated in any object (400 and `provider_denied`: a scanner and the provider could read
  different values) -> secret scan of the target, raw body, decoded JSON strings and keys
  and forwarded headers -> provider features (`provider_features.py`: tool types and
  `anthropic-beta` / `openai-beta` / `x-codex-beta-features` values on the provider's allowlist; the whole
  payload walked, so tools declared in a system message's `tool_addition`, `additional_tools`,
  `tool_search_output` or a namespace are checked too; client-run tools and web search only; no URL sources,
  image or file URLs, `mcp_servers`, MCP servers or `container`; a `type` that is not a string refused;
  otherwise 403 and `provider_denied`) -> only the request headers the pinned harnesses send, by exact name
  (`FORWARDED_REQUEST_HEADERS`; no prefixes, no `Content-Encoding`), the query re-encoded,
  the real credential injected (OAuth adds `anthropic-beta:
  oauth-2025-04-20`) -> streamed response with allowlisted headers only.
  Details: `sandbox_facing/model_proxy.py`.
- **Antigravity CLI / Google**: agy's `CLOUD_CODE_URL` points at `/proxy/google`; its stand-in token
  file holds the session token, presented as `Authorization: Bearer`. Forwarded to `https://daily-cloudcode-pa.
  googleapis.com` (`[providers.google]`): `loadCodeAssist`, `fetchAdminControls`, `fetchUserInfo`,
  `retrieveUserQuotaSummary`, `fetchAvailableModels`, `listExperiments`, `GET v1internal/cascadeNuxes`,
  `writeTrajectoryAcls`, `streamGenerateContent` and `generateContent` (its `search_web` tool's request,
  `requestType` `web_search`); everything else is 403 and `provider_denied`. With the control plane's Google
  sign-in (`google_login.py`; refreshed through the operator when due and once after a 401, then retried once).
  Telemetry off: `recordTrajectoryAnalytics` (prompts included) and `setUserSettings` are answered `{}` after the
  token, network, rate and provider checks and never forwarded; `fetchUserInfo`'s answer is rewritten to
  `userSettings.telemetryEnabled: false` (any other shape: 502). The account answers (`ACCOUNT_PATHS`: `loadCodeAssist`,
  `fetchUserInfo`, `retrieveUserQuotaSummary`, `fetchAdminControls`) are read whole (at most 1 MiB; anything but a
  JSON object is 502, never passed through) and reach the sandbox without the fields that may carry the operator's
  identity, a removal list from agy's protobuf descriptors (`remove_account_fields`): `upgradeSubscriptionUri`,
  `manageSubscriptionUri`, `referralInviteUri` and `userTags` at any level; `privacyNotice.noticeText`;
  `ineligibleTiers[].reasonMessage`, `validationErrorMessage`, `validationUrl`, `validationLearnMoreUrl`;
  `projectValidationError.message` and `details`. `cloudaicompanionProject` stays (agy sends it back as `project`).
  Whether agy works the same without them is to be confirmed on the VM. Never a 401 to agy (it refreshes, fails and signs
  out): an upstream 401 after the retry, or a refused refresh, is 403 "Google sign-in expired: sign in again" plus
  the credential notice. Errors on this route are in Google's shape (`{"error": {"code", "message", "status"}}`,
  shown by agy as `<status> (code <n>): <message>`); a frozen sandbox's token gets the retryable 503 there too.
  agy's token check (`www.googleapis.com/oauth2/v2/userinfo`) is answered by the forward proxy (below).
- **Antigravity's token check** (`sandbox_facing/userinfo.py`; `docs/security-overview.md` section 4.2.1, a deliberate,
  narrow TLS interception): for an Antigravity session only, `CONNECT www.googleapis.com:443` is answered 200 and
  its TLS terminated with a leaf from the proxy's userinfo CA; one request is read, `GET /oauth2/v2/userinfo` gets
  a synthetic profile (`agent@histarium.invalid`), anything else 403 and `egress_denied`; nothing is forwarded. The
  CA (EC P-256, a critical name constraint to `www.googleapis.com`, path length 0) is generated at the proxy's
  first start in `<proxy_state_dir>/userinfo-ca/` (key 0600, directory 0700, the proxy's uid; persisted across
  restarts; an unusable file stops the proxy); the operator never mounts it. `GET /histarium/userinfo-ca.pem` on 8080
  hands its certificate to an Antigravity session's runner (Bearer session token; other harnesses 403). agy's
  periodic calls are refused with an audit line only (`QUIET_REFUSALS`), no security event and nothing in the run:
  its telemetry to `play.googleapis.com` (`telemetry_refused`), and Google's AI Code API at `aicode.googleapis.com`
  and `businessaicode.googleapis.com` (`ai_code_refused`: config and a second model route; refused, agy keeps to the
  mediated Code Assist route, and retries about every 59 s, which as events would bury the real ones). Listed in
  `extra_domains`, these hosts are allowed like any other.
- **Codex / OpenAI**: Codex in the sandbox always presents
  its session token as an API key (`sandbox/src/runner/adapters/codex.py`). With
  `openai.env` the request goes to `https://api.openai.com/v1/responses` with
  the key. With the ChatGPT login (`chatgpt_login.py`,
  `<state_dir>/credentials/openai-chatgpt.json`, made by the operator's sign-in
  from "New session", a login of its own, never the operator's Mac login) it
  goes to `<chatgpt.upstream>/responses`
  (`https://chatgpt.com/backend-api/codex/responses`) with the login's access
  token and `ChatGPT-Account-Id`; Codex's request headers `originator`,
  `version`, `session-id`, `thread-id`, `x-client-request-id` and the named `x-codex-*` and `x-openai-*` ones are
  forwarded (a sandbox-sent `chatgpt-account-id` never is). The sandbox-facing
  process uses the login and reloads it when its file changes
  (`sandbox_facing/credentials.py`). It never writes it: shortly before expiry,
  after 7 days without a known expiry and once after an upstream 401 (then it
  retries the request once) it asks the operator over the RPC
  (`refresh_chatgpt`, naming the used token by SHA-256) and re-reads the file. The Google sign-in works the same
  way (`google_login.py`, `refresh_google`; its access token lasts an hour).
  The operator refreshes (Codex's OAuth client id at `chatgpt.token_url`) under
  an `asyncio.Lock` and a `flock` on `<file>.lock`, re-reading the file under
  the lock and writing the rotated refresh token back atomically (temp file,
  fsync, rename, fsync dir); a forced refresh at most every 30 s. The login
  (refresh and id tokens) stays 0600 in `<state_dir>/credentials/`; after
  every write the operator publishes `<shared_dir>/credentials/openai-chatgpt-access.json`
  (access token, account id, expiry; 0640), the only part the proxy reads
  (`ChatGptAccessReader`, review M1). A failed
  refresh answers 503 and logs no value. Both `openai.env` and a login at once,
  or an unsafe login file (group-writable or world-readable, not owned by the
  operator's uid, a symlink), stop start-up. A refresh attempt
  from the sandbox (`/proxy/openai/oauth/token`) is an unknown endpoint: 403.
  A zstd body (Codex's default compression, which the adapter turns off) is
  not JSON after aiohttp's decoding: 400, never forwarded.
- **Port 8080 bounds** (`server.py`, `limits.py`): at most 512 connections
  and 128 per peer; an HTTP request head must be complete within 10 s and
  64 KiB; every response closes its connection (one request per
  connection); the process runs under `RLIMIT_AS` (`memory_limit_bytes`,
  1 GiB) so a memory bomb ends it (Docker restarts the proxy container; the
  operator is in another container).
- **Secret actions**: `warn` = event, forwarded; `block` = 403 + event, no
  revocation; `stop_sandbox` = 403 after the sandbox is blocked in the proxy
  (its tokens fail, its streams and tunnels close) and the operator is asked
  over the RPC (`cut_off`, naming the matched rules) to suspend its access in
  the store (tokens kept and refused, approvals canceled, the cause and the
  freeze timeout's deadline stored) and `freeze` it through the launcher; if
  the operator cannot be reached the block stays and the request is retried in
  the background (`operator_link.ProxyStopper`).
  Rules come only from each sandbox's own `secret_rules` in `sandbox.yaml`;
  there are no global rules, so anything the rules do not cover may escape. Separately, a
  request containing one of Histarium's own upstream credentials (the API keys,
  the Claude sign-in, the ChatGPT login's tokens, and up to 16 replaced values;
  a new sign-in counts from the first request after its file is written)
  always triggers
  `stop_sandbox`: those credentials never enter a sandbox, so a match means a
  breach (a fixed internal check, not a rule; not shown in the UI). Matches are redacted from events, the activity log and the audit log.
- **Forward proxy** (`CONNECT` on the same port): network binding +
  `Proxy-Authorization` token of the same sandbox; exact `extra_domains`
  match, port 443, no IP literals; resolve once, refuse any private,
  loopback, link-local/metadata, CGNAT/tailnet, special or own address,
  connect to the checked IP; otherwise deny (`egress_denied`) or, if the
  operator enabled egress holds, ask the operator to hold it (the `hold` RPC:
  the operator creates the `ApprovalRequest`, decides and consumes it; closing
  the CONNECT closes the call, which cancels it). After the 200 the tunnel's
  first TLS record must be one complete ClientHello whose SNI is exactly the
  approved host (`security/tls.py`), and after a HelloRetryRequest from the server so must the second one (at
  most one ChangeCipherSpec before it); no SNI, several names, ECH (also its drafts), non-TLS bytes from either
  side or a malformed or fragmented hello close the tunnel before anything more is relayed,
  with `egress_denied`. HTTP `Host` fronting inside TLS stays possible.
  CONNECTs are rate-limited per session (`connects_per_minute`, refused
  ones count). The container's own addresses (`netinfo.own_addresses`) are
  never a destination.
- **Network binding** (`sandbox_facing/binding.py`): the connection's local
  address identifies the sandbox network, the peer address must be the
  sandbox's. The proxy learns both itself: for each running sandbox in
  `access.db` it resolves the container name (`histarium-sbx-<name>`) through
  Docker's DNS and takes the local address the kernel routes to it, and keeps
  the pair only if it is on a sandbox network (`netinfo.sandbox_peer_problem`:
  not loopback, not the egress address, the peer on the local address's
  subnet; on Linux, unreadable interface addresses refuse every pair). An
  unknown local address, or a token whose sandbox the map disagrees with
  (`confirm`), refreshes the mapping (at most once a second) before a refusal.
  `network_binding = false` only in tests.
- **Revocation**: `AccessWatcher` (one per container, with an `AccessSource`:
  `StoreAccess` in the operator, `operator_link.ProxyAccess` in the proxy)
  polls the revocation epoch every 0.2 s and checks everything every 5 s
  regardless; the epoch is recorded only after a successful check. It reads the
  unacknowledged cutoffs first, then closes registered streams/tunnels whose
  token died or whose sandbox was cut off (a model request still waiting for a ChatGPT refresh or an upstream
  connection is cancelled with it, and every request re-checks its token right before each dispatch, so none goes
  upstream after its access ended), then acknowledges exactly those
  cutoffs for its side (the proxy over the RPC, `ack_cutoff`; never for a
  sandbox whose closer raised; that one is retried). A security stop always
  reaches the launcher, even if the store cannot record the suspension;
  `AccessCutoff.completed` needs the store write and both sides'
  acknowledgements. There is no kill in a security stop:
  destroying the frozen container is the graceful stop (shut down), which
  revokes its tokens for good, leaves access cut off and needs a step-up.
- **A freeze holds in-flight model replies** (`model_proxy._Relay`, `connections.AccessWatcher`): while a sandbox is
  suspended (or blocked by the proxy on its way to a freeze) and a model stream's token is only suspended, the
  watcher holds the stream instead of closing it: the proxy keeps reading the upstream reply into memory and
  sends nothing into the sandbox, not even the status line. Only a stream whose upstream reply has begun is holdable
  (`Registration.holdable`); one still waiting for its refresh or its upstream is closed by a freeze. The held bytes
  are charged to `[sandbox_facing] max_held_bytes_per_sandbox` (required, no default) and the request memory budget
  (`RequestBudget.hold`); past either the stream is closed, recorded with everything read (`discarded`) and a
  `held_reply_discarded` event raised. An answer composed after a hold (refused refresh, unreachable upstream on the
  retry) waits for the Resume and is then the retryable 503. Resume (access enabled, token live) releases it: the
  held bytes go out at most `DRAIN_CHUNK` (64 KiB) per write with `held` checked between writes, and the stream
  continues, so the harness gets a complete reply instead of "Connection lost mid-response". A revocation (Shut
  down, the freeze timeout) or a cut-off closes it and discards the held part; the closer reserves the record
  (`ProxyRecorder.reserve`), so `flush_for` waits for it before the cutoff is acknowledged. Recorded either way
  with what was read, marked `held` (`delivered`/`discarded`): a `response_held` entry in the run. The watcher
  reads its state in one transaction (`AccessSource.access_view`). No new request starts while suspended (the
  retryable 503). Tunnels, terminals and held CONNECTs are still closed by a freeze. Tests:
  `tests/test_freeze_hold.py` (every provider).
- **Account answers, for the real-account run**: the top-level field names Google sent (`metadata.fields`) and the
  paths removed (`metadata.removed`, such as `currentTier.privacyNotice.noticeText`), never a value, of each 200
  answer to `fetchUserInfo`, `loadCodeAssist`, `retrieveUserQuotaSummary` and `fetchAdminControls` go to the proxy's
  `security-audit.jsonl` (`event` `google account answer`, `metadata.level` `debug`), redacted
  (`model_proxy.ACCOUNT_PATHS`), so the run shows what reached the sandbox.
- **Freeze and Resume** (`SessionSupervisor.resume`, `Store.lift_suspension`): a freeze suspends, it does not
  revoke, so the operator can Resume the same harness sessions. Resume is `POST /api/sandboxes/{name}/resume`
  with a passkey step-up bound to the freeze (its confirmation names the trigger, the definition's rule names and
  the time, and says the same processes continue); it is refused while a freeze or shut down is unconfirmed. It
  asks the launcher to `thaw` (which the launcher accepts from the operator container's uid only), and only after
  the launcher answered that the container runs is the suspension lifted, in a transaction that refuses if a
  freeze arrived meanwhile. The step-up is bound to the sandbox's newest cutoff id and `frozen_at`, read before
  it and compared again under the sandbox's lock (`frozen_again` otherwise). A match while frozen (or the proxy's
  `cut_off` retry) is never absorbed: its cause is added to the stored `Suspension` (`causes`, one per trigger,
  every rule name kept) and a new cutoff is recorded, so a Resume confirmed or under way for the earlier freeze
  fails and the next confirmation names every cause. A thaw whose suspension cannot be lifted, for any reason,
  is frozen again at once (kept as the requested outcome; a `refreeze_unconfirmed` system alarm until the
  launcher confirms). A freeze whose suspension cannot be stored is a `suspension_not_recorded` alarm, and Start
  of a container the launcher reports frozen needs the step-up whatever the store says. A frozen sandbox whose
  stored deadline cannot be read is a `freeze_timeout_unreadable` alarm and never holds up the others' timeouts.
  A suspended token's 503 comes after the session's rate limit and is audited once per session and freeze. Nothing else lifts a suspension: the RPC has no method for it and the proxy's
  snapshot is read-only; hook events and runner replies never reach it. A frozen sandbox not resumed within its
  definition's `security.freeze_timeout_minutes` is shut down like a confirmed Shut down (`freeze_timed_out`
  event, run sealed `frozen_then_timed_out`; `enforce_freeze_timeouts`, every 5 s and at start, the deadline is
  stored). A freeze whose sandbox has nothing to resume (never started, its container gone) cuts it off at once,
  and a frozen sandbox whose container is observed gone is cut off. After a freeze ends in a shut down the
  sandbox stays cut off; its next Start needs a step-up (`start_after_security_stop` in the audit log, a
  `started_after_security_stop` event).
- **Events**: the proxy records security events over the RPC (`emit_event`,
  only `secret_rule_match`, `provider_denied`, `egress_denied` and
  `credential_rejected`; the summary redacted with the credential literals
  first); the operator's `SecurityEventPipeline` redacts again, coalesces and
  stores them with source `proxy` (`EventSource.PROXY`): those kinds can come
  only from the proxy, and the proxy can never claim the operator's own kinds.
  Each carries an id and the time the proxy saw it; one the operator cannot
  take (unreachable, rate limited) is appended to
  `<proxy_state_dir>/pending-events.jsonl` and sent again in order until
  confirmed, also after a restart (`operator_link.ProxyEvents`; at most 10,000
  wait). The operator records an id once, keeps the proxy's time (never later
  than its own) and prefixes an event recorded 5 s or more late with how late.
- **Pending stops**: a `stop_sandbox` the operator has not yet taken is kept in
  `<proxy_state_dir>/pending-cutoffs.json` (atomic, 0600) and retried after a
  proxy restart (`ProxyStopper.resume_pending`, review M4); the sandbox stays
  blocked in the proxy meanwhile.
- **Disk and floods**: activity, audit and event JSONL files are
  `BoundedLog`s (rotation, a per-sandbox quota, no writes below 256 MiB free);
  activity parsing runs on worker threads with a time budget and never opens
  a file named in traffic; sandbox-triggerable security events are coalesced
  (10 per sandbox, kind and rule per minute, 30 per sandbox, then one
  summary). Every hook event of a session is recorded in the run (`hook_event` entries, `reported`; nothing is
  dropped); only the live status it drives (the store's hook feed, the session's status and last prompt, the live
  stream) is updated at most 600 times a minute per sandbox, beyond which each session's updates are coalesced to its
  latest and applied every second (`HOOK_STATUS_UPDATES_PER_MINUTE`); a session's exit is applied at once.
- **Last prompt** (`supervisor._take_prompt`): a `prompt_submitted` hook
  event's `payload["prompt"]` is removed from the event before it is stored,
  cleaned to one line again, redacted with the sandbox's secret rules (its
  `sandbox.yaml` rules and session-token shapes; the upstream
  credential literals live only in the sandbox-facing process) and cut to 200
  characters, then stored as `sessions.last_prompt` and shown as `SessionView.last_prompt`. Sandbox-reported,
  display only, never logged.

## Provider status and sign-in (`src/signin/`, operator process)

What Terminals › New session asks before it starts a harness (the UI side: `operator_ui/AGENTS.md`). Each
module's docstring is the detail.

- **Status** (`signin/status.py`, `GET /api/providers/{provider}/status` -> `ProviderStatus`): `ok`,
  `needs_sign_in` (no credential, an expired Claude sign-in, a refused ChatGPT refresh, or the provider
  refusing the credential) or `unreachable` (DNS, connect, TLS, timeout or a 5xx, with the reason). The
  ChatGPT login and the Google sign-in are refreshed when due, under their locks, as the proxy would; then one
  authenticated request that spends no model tokens: Anthropic `POST /v1/messages/count_tokens` (Claude sign-in
  or API key), OpenAI `GET /v1/models` (API key), ChatGPT `GET <chatgpt.status_url>` (`/backend-api/wham/usage`,
  where Codex reads its rate limits; a 401 refreshes once and retries), Google `POST
  <upstream>/v1internal:loadCodeAssist` (`{"metadata":{"ideType":"ANTIGRAVITY"}}`, agy's first call; a 401
  refreshes once and retries). 401/403 mean `needs_sign_in`; for an API key that is "the API key was refused",
  with no sign-in flow (`sign_in: null`). Cached 30 s per provider, concurrent asks share one check. Google has
  one credential mode, the control plane's sign-in: a `google.env` is reported (`unreachable`, naming the file).
- **Sign-in** (`signin/service.py`; `POST /api/providers/{provider}/sign-in` behind a passkey step-up
  bound to the provider -> `SignInStart`; `GET .../sign-in/{flow_id}` and, for Anthropic, `POST
  .../sign-in/{flow_id}/code` -> `SignInProgress`). OpenAI: the device-code flow of Codex 0.169.0's
  `codex login --device-auth` (`chatgpt_device.py`: user code from `<issuer>/api/accounts/deviceauth/
  usercode`, the operator enters it at `<issuer>/codex/device`, a background task polls
  `.../deviceauth/token`, then the form-encoded code exchange at `<token_url>`, the account id from the id
  token). Anthropic: the PKCE flow of Claude Code 2.1.325's `claude setup-token` (`anthropic_oauth.py`:
  `user:inference`, one year, the manual redirect page shows `<code>#<state>`, which the operator pastes
  back; the state is checked before the exchange). Google: the PKCE paste-code flow of Antigravity CLI 1.5.23
  (`google_oauth.py`: agy's installed-app client id and its public secret, `access_type=offline`,
  `prompt=consent`, agy's scopes, redirect `https://antigravity.google/oauth-callback`; the operator pastes the
  code or the page's whole address, whose `state` must match; the form-encoded exchange at
  `oauth2.googleapis.com/token` must return a refresh token). No flow when an API key is installed (409
  `api_key_configured`). Flows live in memory, one per provider, bound to the operator session, 15
  minutes. On success the credential is written atomically (`login_files.py`): what the proxy injects 0640
  to `<shared_dir>/credentials/` (only the operator writes there, the proxy's mount is read-only), the ChatGPT
  login and the Google sign-in themselves 0600 to `<state_dir>/credentials/` under their `flock`s (the proxy gets
  only the access token and expiry); the status cache and the provider's credential
  notice are cleared, and the audit log records `provider_sign_in_started` and `provider_sign_in`
  (outcome; never a value). The sandbox-facing process reloads the file on its next request
  (`sandbox_facing/credentials.LiveCredentials`, signature check on every use) and the credential tripwire
  covers it from that request on. No credential is ever sent to the browser, logged or sent to a sandbox.
  This scripted login replaced the throwaway-container helper (`scripts/chatgpt_login.py`, deleted).
- **Credential notices** (`credential_notices.py`): an upstream 401 to a forwarded request, or a refused
  ChatGPT refresh, makes the proxy report it over the RPC (`credential_notice`, at most once a minute per
  provider), and the operator records `credential_notice:<provider>` in its store's `settings`; the status check records or clears it; a sign-in clears it. The live stream
  sends the list as `credential_notices`; the UI marks the provider's harness sessions. A system state,
  never a security event.
- The operator is the only writer of the sign-in files and the proxy only reads what it injects
  (a compromised proxy can use those credentials, which it must hold to inject them, but can neither replace
  them, for example with a token of an attacker's account that would outlive the compromise, nor delete them,
  nor read the ChatGPT refresh token).

## Supervisor API (`src/supervisor/supervisor.py`)

Created by the operator app's lifespan (`app.state.supervisor`), or
`await SessionSupervisor.create(config)` then `await start()`. Errors are
`SupervisorError` with a stable `code` (`invalid_definition`,
`access_cut_off`, `access_suspended`, `not_frozen`, `frozen_again`, `outcome_unconfirmed`, `not_running`,
`launcher_unavailable`, `launcher_refused`,
`runner_unavailable`, `runner_auth_failed`, `runner_refused`,
`harness_not_allowed`, `unknown_session`, `session_ended`). A
`launcher_refused` carries the launcher's response (`.launcher`); the API
answers it with `{"error", "detail", "launcher": {"reason", "message"}}`, the
launcher's closed reason code and fixed message (`shared_data/launcher.py`),
which the UI shows with a pointer to the launcher's journal.

```
list_projects() -> ProjectCatalog                    list_sandboxes() / get_sandbox(name) -> SandboxSummary
refresh_state(name) -> SandboxState                  start_sandbox(name, confirmed_cut_off=) -> SandboxSummary
stop_sandbox(name, confirmed_cut_off=) -> StopResult  security_stop(name) -> StopResult   (Emergency freeze)
proxy_cut_off(name, rules=, session_id=) -> cutoff id    (the RPC's cut_off: freeze started first, suspension on the stop lane)
redactor(name) -> Redactor                           (the sandbox's rules and token shapes)
resume(name) -> SandboxSummary  (thaw, then the suspension lifted; outcome_unconfirmed, not_frozen, launcher_refused,
                                 frozen_again: 409/502, the sandbox stays frozen)
enforce_freeze_timeouts()                            (every 5 s and at start: shut down frozen sandboxes past their deadline)
                                                     open_session(sandbox, harness, cols=, rows=, env=, resume=) -> SessionView
enforce_outcomes()                                   (every 5 s and at start: ask the launcher again for every freeze or
                                                      shut down it has not confirmed, under the sandbox's lock and
                                                      with the request re-read there; a STOP confirmed ends the run.
                                                      An answer to a launcher call sent before the request never
                                                      settles it; open_session is refused while one is pending)
attach_terminal(sandbox, session_id) -> TerminalBridge   (output(), send_input(), resize(), forward_browser_frame(), close())
interrupt_session / stop_session(sandbox, session_id)    list_sessions(sandbox) -> list[SessionView]
subscribe_hook_events(sandbox=None) -> HookSubscription  security_events(after_seq=, sandbox=) -> async iterator
pending_approvals(sandbox=None)                      decide_approval(ApprovalDecision) -> ApprovalDecisionResult
set_approval_hold("egress", enabled)
```

## Operator process (`src/operator_app/`)

`create_operator_app(config)` returns the FastAPI app wrapped in
`OperatorGuard` (`guard.py`). The lifespan creates the supervisor and the
services (`services.py`: auth, workspace files, attachments, audit log).

**Authentication (`auth.py`; the module docstring is the full design).**
Passkeys only (py_webauthn 2.8.0, pinned). First device and recovery: a
one-time code from `python -m src.operator_app.enroll` (in the container;
`python3 -m deploy enroll`), 120 bits, 10 minutes, single use, stored as
SHA-256, consumed in the same transaction that stores the passkey. Every
ceremony uses a server-stored, single-use, purpose-bound 5-minute challenge;
user verification is required; sign counts must increase when kept.
Sessions: cookie `__Host-histarium-session` (`Secure`, `HttpOnly`,
`SameSite=Strict`, `Path=/`), value `gos_` + 32 random bytes, SHA-256 in the
store, idle (`session_idle_minutes`, 120) and absolute
(`session_absolute_hours`, 12) expiry. **Step-up, per action**: shutting down
a frozen or cut-off sandbox (it destroys the frozen container, the evidence), resuming a frozen sandbox (bound to
its freeze), starting a sandbox after a security stop, approval-hold changes, approving an approval
request, deleting a past run, starting a provider sign-in and adding or
removing a device each answer 403 `step_up_required`
with `{"step_up": {"action": <description>, "options": <WebAuthn request
options>}}`; the challenge is bound to the session, the action and its
parameters. The browser asserts and repeats the request with the assertion in
`X-Histarium-Step-Up` (base64url JSON); it is verified and consumed in that
request (403 `step_up_failed` if it was made for anything else). No time
window, and signing in never counts. **Rate limits**: anonymous failures gate
only enrollment (30 per minute); login is never rate-limited (failure audit
lines are capped); step-up and add-device have per-session challenge (20/min)
and failure (10/min) budgets; challenge pools are per purpose and owner.
`OperatorStatus.newest_device` lets the UI point out a recently added passkey.
Logout and device removal close that session's live and terminal streams at
once.
Nothing else authenticates: not a sandbox token, not `Authorization`, not
`Tailscale-User-*` or `X-Forwarded-*` (uvicorn runs with `proxy_headers=False`).

**Listener (`listener.py`).** `[operator] host = "egress"` (default) binds
only the address on the operator container's own network found at startup; a
wildcard is a config error; the bound socket is self-checked (exit 2 if it is a
wildcard or neither loopback nor that address, or if the container has more
than one network interface: it is never attached to a sandbox network). Docker
forwards the `127.0.0.1:8090` publish to that address.

**Runner connections (`clients/runner.py`, `sandbox_facing/relay.py`).** The
operator reaches every runner (port 7000) through the proxy's runner relay: a
Unix socket whose other end must be the proxy's uid (`RelayConnector`). The
relay admits only the operator's uid, takes the sandbox from the request's
`Host` (exactly `histarium-sbx-<name>:7000`), connects over that sandbox's
network only (never the egress network) and then moves bytes. The HMAC
challenge and the runner proof stay end to end, and so does the channel
(`shared_data/runner_auth.py`, review M3): every request carries a fresh client
nonce, both ends derive one key per direction (HKDF-SHA256 from the runner
secret, salted with a connection id from the two nonces), and every request
and response body and every WebSocket frame in both directions is sealed with
ChaCha20-Poly1305 (the `cryptography` package, pinned and hash-locked), the
nonce being the direction's sequence number and the associated data the
direction, the connection id, the message type and a reply's status
(`RunnerChannel`; `SealedWebSocket` here). The relay holds no runner secret: it
cannot read session tokens or terminal bytes, forge or replay a command, or
change a reply (a changed reply raises `RunnerAuthError`, a changed frame
closes the socket and records a critical security event); it can only deny.
Its refusals (an unproven 5xx) are `RunnerUnavailable`, never an
authentication failure that would revoke tokens, and replies are read to their
end up to the cap (review N7, N8). The MAC covers the cnonce too (N6). uvicorn runs with a 10 s request-head timeout, `limit_concurrency`
128 and 64 KiB heads (`http.py`).

**Guard (`guard.py`).** Requests on another local address than the bound
one get 403. `Host`
must be the origin's host (DNS rebinding; `check_host`). `/api/*` reads with
a `Sec-Fetch-Site` other than `same-origin`/`none` get 403. Every non-GET/HEAD/OPTIONS request needs `Origin` equal to the
configured origin, `X-Histarium-CSRF: 1` and, if sent, `Sec-Fetch-Site:
same-origin`; JSON bodies must be `application/json`. WebSocket handshakes
need the exact `Origin`. Every response gets the CSP (`default-src 'self'`,
no inline script, `connect-src 'self'`, `frame-ancestors 'none'`), nosniff,
`no-referrer`, `X-Frame-Options: DENY`, COOP/CORP, a permissions policy,
`Cache-Control: no-store` and, on an https origin, HSTS.

**WebAuthn origins.** `[operator] origin` / `rp_id` (`config.py` refuses
http for anything but `localhost`): `http://localhost:8090` / `localhost` in
the VM (a secure context, so WebAuthn and `Secure` cookies work over HTTP;
Safari may drop `Secure` cookies on `http://localhost`, use Chrome or
Firefox); `https://<host>.<tailnet>.ts.net` / that host behind Tailscale
Serve. Passkeys are bound to the RP ID: changing it means enrolling again.

**Routes** (all JSON, `shared_data.operator_api` views; every route needs a
session; SupervisorError codes map to statuses in `api_support.SUPERVISOR_STATUS`:
`invalid_definition` 422, `access_cut_off`/`access_suspended`/`not_frozen`/`frozen_again`/`not_running` 409,
`launcher_unavailable`/`runner_unavailable` 503, `launcher_refused`/
`runner_auth_failed`/`runner_refused` 502, `harness_not_allowed` 403,
`unknown_session` 404, `session_ended` 410):

```
GET  /api/auth/status                      POST /api/auth/{enroll,login}/{options,verify}
POST /api/auth/logout                      GET  /api/auth/devices
POST /api/auth/devices/{options,verify}*   DELETE /api/auth/devices/{id}*
GET  /api/projects                         GET  /api/sandboxes, /api/sandboxes/{name}
POST /api/sandboxes/{name}/start (* after a security stop) -> SandboxSummary
POST /api/sandboxes/{name}/stop (* when frozen or cut off)  POST /api/sandboxes/{name}/security-stop  (no body)
POST /api/sandboxes/{name}/resume* -> SandboxSummary  GET/POST /api/sandboxes/{name}/sessions  {harness, cols, rows, resume}
POST /api/sandboxes/{name}/sessions/{id}/{interrupt,stop}
WS   /api/sandboxes/{name}/sessions/{id}/terminal
GET  /api/approvals[?sandbox=]             POST /api/approvals/{id}/decision  (* for approve)
GET  /api/events?after=|before=&limit=&sandbox=          (paged by seq)
GET  /api/live                             (SSE; Last-Event-ID resume)
GET  /api/settings/approval-holds          PUT /api/settings/approval-holds/{egress|oracle}*
GET/POST /api/sandboxes/{name}/attachments (POST: raw application/octet-stream, ?filename=)
GET  /api/sandboxes/{name}/runs[/{run_id}[/agents|/entries|/blobs/{sha256}|/diff|/live]]   (runs_routes.py)
GET  /api/sandboxes/{name}/runs/{run_id}/{files,commits,graph}?at=   GET .../files/history?path=&at=   (state at a time)
DELETE /api/sandboxes/{name}/runs/{run_id}*  (409 run_live for the live run)
GET  /api/providers/{provider}/status      POST /api/providers/{provider}/sign-in*   (provider_routes.py)
GET  /api/providers/{provider}/sign-in/{flow_id}   POST .../sign-in/{flow_id}/code  {code}
POST /api/sandboxes/{name}/budget/continue*   (409 not_over_budget)
GET  /api/notifications                    PUT/DELETE /api/notifications/subscription   POST /api/notifications/test
GET  /sw.js                                (the service worker, at the root for its scope; no-cache)
GET  /  and /static/*                      (the built operator UI from operator_ui/; fixed file names, no-store)
(* = needs a per-action step-up)
```

**Terminal WebSocket (`terminal_ws.py`).** Cookie and Origin checked before
the handshake completes (HTTP 403 otherwise), then `attach_terminal()`;
binary frames both ways, browser text frames must be `resize`
(`forward_browser_frame`), oversize closes 1009, invalid 1008, supervisor
refusals close with `4000 + status` and the error code as reason. Only the
runner's `exited` frame (then 1000) means the session ended; a relay that ends
any other way is a disconnection (`TerminalBridge.end`): 4409 `access_revoked`
after a freeze or cut-off (the UI reattaches on Resume), 4503
`runner_disconnected` when the runner's connection closed or dropped without an
exit (its close code is logged) or `slow_consumer`, 4502 `runner_protocol`. Logout or
device removal closes it at once; the session is re-checked every 15 s.

**Live updates (`live.py`).** One SSE stream: `security_event`, `hook_event`
(with the derived `SessionView`), `sandbox` (on launcher/access/session
change, including a new `last_prompt`), `approvals` (the full pending list),
`credential_notices` (the full list, `credential_notices.py`), `system_alarms` (the full list of active faults of the
control plane itself, `SessionSupervisor.system_alarms()`: an access snapshot whose publish is pending, so the proxy
may accept tokens revoked since, which clears when a publish succeeds; failed recording writes, kept until the
operator restarts since those entries are lost; and, per sandbox (`src/system_alarms.py`), a freeze that could not
be stored as requested (cleared by the next stored request), a shut-down sandbox whose run could not be ended
and sealed (until a restart) and a commit log that cannot be read (until it is); never security events; the list has
no cap, at most one per kind and sandbox). An alarm's text is Histarium's own fixed words (the sandbox's name, an
exception type): never a path, a worker's message or other sandbox-chosen text, which go to the operator's log. `id:` is
`<security seq>-<hook seq>`; on reconnect `Last-Event-ID` replays both feeds
from the store; state frames are re-sent on connect. At most 16 streams.

**Notifications (`src/notifications/`, `notification_routes.py`).** Only with `[web_push] contact` in the config;
otherwise the routes answer 409 `web_push_not_configured` and the UI offers nothing. The VAPID key is
`<state_dir>/web-push-key.pem` (0600, P-256, made on first start). A browser subscribes from Settings
(`PUT /api/notifications/subscription`, `PushSubscription`): only endpoints on the known push services are accepted
(422 `unknown_push_service`; `webpush.is_push_service`), at most 8 per passkey (409 `too_many_subscriptions`), each
bound to the passkey of the session that made it (`push_subscriptions` table; `remove_credential` removes them;
DELETE removes only the signed-in passkey's). The `Notifier` (started in the lifespan) polls the store once a second
from the newest events at start: hook `waiting_for_permission` and a new pending approval -> `approval_needed`, hook
`turn_finished`/`turn_failed` of a main agent (no `parent_agent_id`) -> the same, security event `access_cut_off` ->
`security_stop`, `budget_reached` -> the same. A notice (`PushNotice`: kind, sandbox, session, time; nothing else) is encrypted per browser
(`aes128gcm`, one record, fresh key and salt) and posted with VAPID, `TTL` and `Urgency` (high for approvals and
stops). At most one per kind and session every 30 s, 30 a minute in all; a push service's 404/410 forgets the
subscription; any other failure is logged and the notice dropped. `POST /api/notifications/test` sends a `test`
notice to the signed-in passkey's browsers (502 `push_not_delivered` if none took it). Nothing waits on a notice and
none approves anything.

**Excluded paths.** `recording.exclude` (`RecordingSettings.paths`) is passed from the definition at Start to the
`WorkspaceWatcher`, whose `Walk(skip_paths=...)` neither yields nor descends them: no versions, no inotify watches, not
counted as unlisted. Excluded files that the agents commit still show up in commits.

**Run budgets.** `budget` in `sandbox.yaml` (`RunBudget`: tokens and/or tool calls). The proxy parses each reply's
provider-reported usage (`observability/proxy_activity.py`: `anthropic_usage`, `openai_usage`, `google_usage`) and
sends it on the last `RecordExchange` part (`TokenUsage`); `OperatorRpc.deliver` counts every complete exchange
against the live run (`SessionSupervisor.count_usage` -> `Store.add_usage`: tokens = input - cached + output, tool
calls = the reply's `tool_call` items; a reply for an earlier run is not counted). The `RunUsage` is in
`sandboxes.usage_json`, reset on each Start (`record_sandbox_started`). The first time a run is over, the store sets
`access.sandboxes.budget_reached` and publishes; the event is `budget_reached`. The proxy sees the flag in
`TokenCheck` and holds an inference request (`model_proxy._wait_for_budget`: polls `access.db` each second up to
`BUDGET_WAIT_SECONDS`, then 429 with `Retry-After`; a suspension or a revoked token while waiting answers as usual).
Continue (`POST /api/sandboxes/{name}/budget/continue`, step-up naming the use) sets the allowances to used plus one
budget, clears the flag and emits `budget_continued`.

**Reading workspaces (`src/workspace_files/`).** Every read is through `walk.py`:
component-wise `O_NOFOLLOW` opens relative to directory fds, `O_NONBLOCK` +
`fstat` regular-file check; a walk (`Walk`, a generator) yields every file and symlink however many and however
deep, in the path order SQLite sorts them (iterative, no symlink ever followed, so no loop; at most
`MAX_OPEN_DIRS` directory descriptors open: a closed one is opened again from its nearest open ancestor and must
be the same directory). A non-UTF-8 name is recorded under an escaped path (`\xNN`; `Entry.raw` keeps the real
bytes), paths the API cannot name (over 4096 characters) are skipped, and its `Listing` counts what it skipped
and says which missing paths are really gone (not those under an unlistable directory or unreadable now). Diffs of stored versions (`diff.py`) use difflib with bounded inputs,
hunks and line length; after trimming the common prefix and suffix, anything over
250,000 line pairs runs in `diff_worker.py` (memory and CPU limits, 5 s
timeout, then `truncated`); line counts come from the same code. Commits are
never read by running `git`: a confined copy of `HEAD`, `packed-refs`, `refs/`
and `objects/` (no `objects/info`, no `commondir`, no config, no symlinks,
copied whole however large, each file streamed in chunks; HEAD, loose and packed refs strictly validated, so no symref can
leave the copy; written under `/var/lib/histarium-gitlog/jobs/<job>/`) is read by
dulwich 1.2.6 (pinned) in the **git worker container** (own uid, no network, no
state, credentials or secrets, the jobs read-only; `gitlog_service.py`), in a
subprocess with memory, CPU and time limits (`gitlog_worker.py`; it fails rather
than run without them). The operator writes the commit ids the run already knows
beside the copy (`known`) and where to walk from (`start`, empty for HEAD); the
worker streams every commit reachable from there and from none of the known
ones, however many, newest first, each as a `commit` line, then its parents,
author and message in bounded pieces (every line under 1 MiB, nothing cut), then
`done` or `error`. The operator checks the worker's uid on its socket, parses
each line strictly (`shared_data/git_worker.py`) and checks their order, holding
one at a time and searching each received byte once; a worker that runs out of
memory, CPU or time ends the stream with an `error` that says which. There is no general
file-content view outside a run's recorded versions.

**Attachments (`src/attachments.py`).** Raw-body upload, at most 50 MiB
(`ATTACHMENT_MAX_BYTES`), 1000 files / 2 GiB per sandbox; the name is reduced to
`[A-Za-z0-9._-]`, no path components, de-duplicated; written to a hidden temp
file opened `O_CREAT|O_EXCL|O_NOFOLLOW` relative to the per-sandbox directory
fd (itself opened `O_NOFOLLOW`), mode 0644, then `link()`ed to its name
(never replaces). The result's `sandbox_path` is `/attachments/<name>`. Only
names and sizes can be listed; content is never read back.

**Audit (`audit.py`).** `activity/operator-audit.jsonl`: auth events and every
state-changing action, identifiers only (provider sign-ins: provider, flow id,
kind, outcome, the reason a flow failed; never a credential).

## Runs and the recorder (`src/runs/`)

A **run** is everything from a sandbox's Start to its Shut down; the contracts are `shared_data/runs.py`, the
design and build order `docs/roadmap.md`, "Replay". Each module's docstring is the detail.

- **Lifecycle** (`manager.py`, called by the supervisor under its per-sandbox lock). `start_sandbox` ends a run left
  live (`sandbox_gone`), creates the new run's directory and database, then records it live in the same store
  transaction as the definition snapshot (`record_sandbox_started(run_id=)`), then starts the `WorkspaceWatcher`.
  `stop_sandbox` ends the run once the launcher confirms the stop (`frozen_then_shut_down` after a freeze,
  `frozen_then_timed_out` when the freeze timeout shut it down, else `shut_down`); until then the run stays open and recording and Start is refused (`shut_down_unconfirmed`,
  409). Ending: the store first (the proxy stops queueing for it), a final workspace scan, the open sessions
  closed, a wait for the sandbox-facing process's acknowledgement of the stop's cutoff when the stop did not get it
  (it flushes its recorder before acknowledging; `AccessWatcher(before_ack=)`; at most `ack_wait`, 10 s), this
  process's flush, then `RunDb.seal` and the digest into `runs.seal_digest`. `reconcile` ends the live run of a
  sandbox found stopped or absent and resumes watching a running one. An Emergency freeze alone does not end a run.
- **Storage** (`rundb.py`): SQLite per run (WAL, `BEGIN IMMEDIATE`, `busy_timeout`), written by the operator
  only, so a burst of recording stays off `state.db`; zlib blobs named by the SHA-256 of their content, written
  before the entry that names them. Sealed = `seal_digest` then `sealed_at` in `meta`; triggers then refuse every
  write on every table; entries are append-only always.
- **Writing** (`recorder.py`): one queue thread in the operator; `submit` never waits (exchanges are admitted within
  the RPC's byte budget, Histarium's own entries are small), while the workspace watcher's file contents go in batches
  of at most 16 MiB through `submit_waiting`, which blocks the scanning thread while more than 64 MiB of content is
  queued (backpressure; nothing dropped). A failed write (a full recordings volume) is a `recording_failed` system
  alarm until the operator restarts (`SessionSupervisor.system_alarms`); `flush()`
  waits.
  A write that reaches a sealed run is lost and counted (`late`) and raises the `recording_failed` alarm; an
  exchange's write that does (or fails) is also a `recording_gap`. The budget is per sandbox, and a batch's bytes
  are released however its job ends.
- **Model traffic** (`traffic.py`, operator, on typed data): `model_proxy._forward` queues every forwarded
  `/v1/messages`, `/v1/responses` or Code Assist `streamGenerateContent`/`generateContent` request with its full
  response once streamed (only the request when cut);
  the proxy parses it (`observability/proxy_activity.py`) and redacts every string on a worker thread
  (`sandbox_facing/recording.py`) and sends it as a strict `RecordExchange` envelope plus raw blobs over the RPC
  (in order, never awaited by the request); what a tool call says (edited files, shell commands, spawn prompts,
  handback reports) is derived there too (`runs/tools.py`). The operator decodes the blobs as UTF-8 text (never
  JSON), redacts every text again and files it into the sandbox's live run, only for a session of that sandbox;
  a tool call's input is stored as its JSON text (`ToolCallPayload.input`, its first 16 KiB, the whole text as a
  blob when longer). An exchange over 2,000 items (or one envelope's size) arrives in parts and is recorded whole
  (`rpc/service.py`, `assemble`); every part declares the whole exchange's size, which is charged and reserved at
  part 0 (192 MiB in all, 96 MiB per sandbox). The proxy always sends the whole request, since only the
  recorder's bookkeeping in the run knows what is new; it keeps one bounded queue per sandbox
  (`operator_link.ProxyRecorder`). An exchange that cannot be recorded becomes a `recording_gap` event
  (`record_gap`, coalesced per sandbox and reason), in the sandbox's feed and its run timeline: also a request the
  recorder cannot parse, no live run (also noted in the run that just ended while it is not sealed), a write that
  reached a sealed run, work left at the proxy's stop, and possibly lost work at its start (every running or frozen
  sandbox; an unreadable access snapshot is retried). Suppressed events' summaries are written on a timer and when
  the operator stops (`SecurityEventPipeline.summarise_forever`, `flush_suppressed`). The
  access watcher waits for a cut-off sandbox's recording at most 2 s (`flush_for`). Requests whose conversation
  lives upstream are refused (`recording.unrecordable`); instructions are recorded as `system` messages, one per
  system block (Claude Code's first block, its billing header, changes per request and is kept: it is part of the
  system prompt the model is sent), and items without a known shape as opaque items (kind `opaque`,
  `MessagePayload.opaque`): `[type] {json}` with sorted keys. A replayed Responses item is labelled by who produced
  it (the model's reasoning, calls, searches and compactions are the assistant's; only `*_output`, `input_*` and
  `item_reference` are the user's), so it matches the response that first recorded it and is kept once. Opaque
  items are never a prompt, a spawn's task or a side-request marker. `sandbox_facing.max_body_bytes` may not exceed
  one recorder blob (12 MiB). Parsing untrusted traffic stays in the proxy: a parser compromise is a proxy compromise, and the
  operator never sees unredacted traffic. Matches and fingerprints below work on redacted text. Agent inference, the dedup scheme ("new since the agent's previous
  request", robust to compaction and edits) and its one limit are in the module docstring. Each request is judged on
  its own first: a tool-less one, or one whose last user message is a known side prompt (Claude Code's away recap,
  Codex's title prompt), goes to the session's utility agent and never claims a stream. A request's tools are its
  `tools` plus those of `additional_tools` input items (Codex 0.169 declares them only there). A background Claude Code subagent ends with its `SubagentHandback` tool call
  (`agent_ended` with `handback_tool_use_id`); the parent's "Another Claude session sent a message:" user message is
  linked to it (`MessagePayload.from_agent_id`) when it carries the report. A spawning call's result ends a
  subagent only when it contains the subagent's last answer (foreground subagents). **Codex 0.169 `spawn_agent`
  threads** (multi-agent v2) share the session token and the `prompt_cache_key` with their parent and start from a
  copy of its history, so the stream key is the thread id from the request's `client_metadata`
  (`proxy_activity.CodexThread`): a request naming a parent thread (`x-codex-parent-thread-id`) is a `subagent`
  (`inferred`) of that thread's agent, linked to its unlinked `spawn_agent` call whose `task_name` ends the thread's
  agent path (`agent_name` in `x-codex-turn-metadata`, `/root/<task_name>`), labelled with the task name; only its own
  part of the input is recorded (from the `agent_message` that carries its task; an encrypted task payload is never
  decrypted, so such a subagent has no recorded prompt). It ends when its parent's request carries its
  `FINAL_ANSWER` `agent_message` (at the subagent's last entry, `reason` `final_answer`), and that answer is recorded
  on the parent as a user message linked to it (`from_agent_id`). **Antigravity cascades** (agy 1.5.23): the stream
  key is `request.labels.cascade_id`; a request naming a `parent_cascade_id` is a `subagent` (`inferred`) of that
  cascade's agent, linked to its unlinked `invoke_subagent` call whose `Prompt` the subagent's first message
  carries (else its oldest unlinked one), labelled with `subagent_type`. agy's subagent hooks (`SessionStart`/`Stop` of
  the subagent's cascade) go to the same agent (its id derived from the session and the cascade id,
  `traffic.cascade_agent_id`), whichever is recorded first; only the hook's Stop ends it. agy's agent messages (a
  `<SYSTEM_MESSAGE>` user turn, `[Message] ... sender=<sender> ... content=...`): one from a subagent of the receiving
  agent (its `send_message`), or agy's `sender=system` "Subagent <id> has gone idle" report, is linked to that subagent
  (`from_agent_id`) and ends nothing; any other `sender=system` message (agy's "[Notice] ... stopped due to server
  restart") is recorded as a `system` message. `requestType` `checkpoint`, `agent_monitoring`
  and `web_search` are side requests (the utility agent). A Code Assist model call may hold only the envelope and
  `request` fields agy sends, camelCase (`provider_features.py`): `cachedContent`, `system_instruction` and every
  other field the recorder would not read are refused with a `provider_denied` event, never translated; and
  `streamGenerateContent` needs exactly `alt=sse`. A 200 reply that parses to no items is recorded as an error entry
  with its whole body (`[unparsed response]`), never as an empty reply. Shell calls' command text is kept
  (`shell_calls`) for attribution; Codex's code-mode `exec` call (JavaScript calling `tools.exec_command(...)`,
  `tools.apply_patch(...)`) is recorded with its script as input, and the commands and patched paths in it count. Redaction: the proxy's
  `SecretPolicy.redactor` (project rules, the credential tripwire, token shapes) on every string, JSON walked,
  before it leaves the proxy.
- **Histarium's own entries**: sessions (`sessions.py`, also from the `SecurityStopper`), approvals
  (`approvals.py`, created and final state), security events (`SecurityEventPipeline.recorder`), every hook event
  (`hook_event`, `reported`, its prompt removed and values redacted; not counted as the agent's activity), Claude
  Code's SubagentStart/SubagentStop hooks (`reported`; `manager._agents` folds one into the inferred subagent of the same
  type started within 60 s), Antigravity CLI's subagent hooks (`reported`, on the agent of the subagent's cascade:
  `traffic.report_cascade_agent`).
- **Files and commits** (`workspace.py`, operator): inotify trigger (`inotify.py`, `IN_DONT_FOLLOW|IN_ONLYDIR`;
  watches added by the scan thread through `/proc/self/fd/<fd>` while the walk holds each directory open, never by
  path, up to the sandbox's even share of the uid's `max_user_watches` (`WatchBudget`); one over the share or
  refused by the kernel raises `workspace_watch_incomplete` and adds 1 s polling for that sandbox only) or
  1 s polling, 0.3 s debounce, a 30 s safety rescan; each watcher has its own scan and commit threads; the walk is
  compared with the stored `files` list in path order, one row at a time (no listing held whole); a listing with
  anything skipped raises `workspace_listing_incomplete` with the counts, and only what is really gone is deleted;
  all reads through `walk.py` within the `[files]` limits; text
  redacted before hashing; the start state stored without entries (a file's first version carries it as
  `previous_hash`); attribution to an edit tool call within 30 s (`tool_paths`), else to the closest shell call in the
  window whose command names the path as a whole path (`shell_calls`, `names_path`: `a.txt` is not in `data.txt`);
  commits via `gitlog.read_commits` (the confined dulwich worker, in a task and on a thread of the watcher's own,
  outside the file-scan lock) when the refs fingerprint changes: the first observation notes HEAD (none without a
  repository), then every new commit, however many, newest first, each author and message redacted as it streams
  and stored as a blob beyond `COMMIT_TEXT_PREVIEW_CHARS`, staged in `commit_staging` in batches with
  backpressure; a walk cut short goes on next time from the staged commits' unseen parents; once complete, the
  staged commits become entries oldest first. A log that cannot be read (also an `OSError`, such as a full jobs
  filesystem) raises the per-sandbox `commit_log_unavailable` system alarm and is read again after
  `COMMIT_RETRY_MIN` seconds, doubling to `COMMIT_RETRY_MAX`; on stop whatever is staged is recorded. Each is attributed to the
  closest shell call that runs `git commit` (`runs_git_commit`, also `['git', 'commit', ...]` in a script). Every version is stored with its content,
  however large: the scanning thread streams it into the blob store (`rundb.write_blob_stream`), holding a file
  whole only up to 8 MiB (larger: read twice in chunks, text redacted in blocks ending at a newline); content that
  cannot be stored raises `recording_failed` and is read again next scan. Views never hold more than they show:
  line counts and diffs read at most `[files] diff_input_max_bytes` of a version (`read_blob_bounded`; beyond,
  no counts and a truncated diff), the content view at most 32 MiB (`blob_too_large`, 413).
- **API** (`operator_app/runs_routes.py`): read-only except DELETE, which needs a step-up bound to the sandbox and
  run id and is audited (`run_deleted`). The live SSE stream polls the run's database and ends after the seal; it
  resumes after `RunSummary.last_seq`. **State at a time** (the player's views): `files?at=` lists
  every file changed up to *t* against the run's start (added, modified, deleted, line counts, versions, last agent)
  with `last_change_at` / `next_change_at` so the UI refetches only when *t* crosses a change; `files/history`
  gives one file's versions up to *t*; `commits?at=` the commits observed by then with `next_at`; `graph?at=`
  every session and subagent started by then (ended ones only with their end by
  then; utility agents are not nodes but named on their session as `side_agent_id`) with its last user prompt
  (not a delivered subagent report), its last entry time and its credited file versions, commits and security
  events, and the next entry time of any kind; the same answer feeds the UI's tree (the agents alive then) and its
  Agents list (every agent started by then, ended ones with their duration). These select by
  the entries' `at` (the control-plane time it happened), `seq` only breaking ties: traffic arrives through its own
  queue (from the proxy, after the response streamed), so write order is not time order (`manager.py` docstring). Diffs (cumulative or per version) use
  `diff?old=&new=`.
  `RunManager` errors map in `api_support.RUN_STATUS`.

## Tests and checks

```
cd control_plane
uv sync --extra test
uv run python -m pytest                    # no Docker; fakes for launcher, runner and provider;
                                           # operator tests use a software passkey and a real uvicorn;
                                           # proxy tests run the operator's RPC side next to the proxy
                                           # (conftest.ProxyUnderTest) and the git worker in a thread
uv run python -m pytest ../shared_data/tests
uv run ruff check .
uv run mypy src
```

Deeper docs: `src/security/AGENTS.md`, `src/observability/AGENTS.md`.
