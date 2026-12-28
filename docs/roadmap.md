# Histarium roadmap

What Histarium is built to be, what exists today and what comes next. The threat model and the controls in detail
are in [security-overview.md](security-overview.md).

## Architecture

```
Server (Ubuntu, reached only over Tailscale)
├─ systemd: sandbox launcher    ← the only holder of Docker access; local Unix socket; six fixed actions
├─ Tailscale Serve              ← private HTTPS to the operator port
├─ control plane: three containers from one image, one set per server
│    histarium-operator: operator UI and API (passkeys, approvals, stop, resume, runs, attachments), supervisor,
│                        state, launcher socket, runner secrets; its own network only (never a sandbox's)
│    histarium-proxy:    sandbox-facing proxy (model proxy, forward proxy, runner relay); egress plus one internal
│                        network per sandbox; reads access.db, asks the operator over an RPC
│    histarium-gitlog:   the commit reader (dulwich); no network
└─ sandbox containers           ← one per project; internal network only; no route to the host
```

- **Sandbox = project, and the trust boundary.** Defined on the server, outside any container, in
  `/srv/histarium/sandboxes/<project>/` (`sandbox.yaml`, the project `Dockerfile`, lockfiles; a root-owned git
  repository), with the workspace in `/srv/histarium/workspaces/<project>/`. Definitions are never mounted into a
  sandbox and never in an image's build context. The UI shows them read-only. The harness set is fixed per sandbox
  because it decides which model providers the network allows.
- **One control plane per server**, enforcing each sandbox's policy by its internal network and its session tokens.
  The operator side and the sandbox-facing proxy run under separate uids, on separate networks, with separate
  authentication; the proxy reads only what it needs to authorize a request and asks the operator for everything
  else over a narrow, uid-checked RPC. A compromised proxy has no operator authority.
- **The launcher** is a plain systemd service with no AI model in it. It accepts start, stop, freeze, thaw (from the
  operator container's uid only), kill and status, only for defined sandboxes, and always applies the hardened
  container settings. The control plane never holds `docker.sock`.
- **Harnesses run as live terminals.** The session runner starts each harness in a PTY through the Landlock cage,
  with its own HOME and TMPDIR, and streams it to xterm.js. Histarium does not re-render harness output, so every
  harness feature works unchanged. Status comes only from the harness's own signals (hooks, agy's OSC 7501); there is
  no guessing.
- **Network, in three layers:** Docker internal networks with isolated gateway mode (a sandbox reaches only the
  proxy); the proxy's own policy (model providers per harness, each sandbox's `extra_domains`); the host firewall
  (inbound over Tailscale only).
- **Secret rules at the proxy:** each sandbox's own rules (warn, block, stop the sandbox), plus a fixed tripwire on
  the exact credentials the control plane holds.
- **Runs and replay:** a run is everything from Start to Shut down. The recorder keeps an append-only, redacted,
  sealed timeline per run, and the UI replays it with a player: the agent graph, file changes and commits at any
  moment.
- **Tools are MCP servers.** Tools that only touch the workspace run inside the sandbox, under the cage (built).
  Tools that need credentials or outside access run in the control plane as trusted actions (next, below).
- **Operator access:** Tailscale plus a passkey per device, with a fresh passkey confirmation for every
  security-relevant action.

## Built

All of the following is implemented and covered by tests; most of it has been exercised in the development VM.
What still needs a run is listed after the list.

1. **Contracts** (`shared_data/`): the `sandbox.yaml` schema and every wire protocol between components, strict and
   bounded.
2. **Launcher** (`launcher/`): the six actions, the hardened `docker run`, protected workspace paths (git hooks and
   config, `.envrc`, `.vscode`, agy's `.agents` spellings), per-sandbox networks with isolated gateway mode, per-start
   runner secrets, persistent harness state, the control-plane container contracts, `check`, the tmpfiles entry.
3. **Sandbox image and session runner** (`sandbox/`): pinned Claude Code 2.1.325, Codex 0.169.0 and Antigravity CLI
   1.5.23; the cage (Landlock ABI 6, fails closed); the runner's authenticated, sealed channel; adapters that switch
   off each harness's background traffic ([harness-notes.md](harness-notes.md)).
4. **Control plane** (`control_plane/`): per-session proxy tokens; provider, endpoint and feature allowlists;
   secret rules and the credential tripwire; the forward proxy with address checks and SNI pinning; the one narrow
   TLS interception (agy's token check); provider sign-in run by the control plane (Claude, ChatGPT, Google);
   passkeys with per-action step-up; the operator API, terminal relay and live updates; attachments; the security
   stop.
5. **Privilege split**: proxy, operator and git worker as three containers with their own uids, groups, mounts,
   networks and AppArmor profiles; two databases and the RPC.
6. **Freeze and resume**: Emergency freeze suspends access and pauses the container; only the operator's Resume
   (passkey, after the launcher confirms the thaw) continues it; a required freeze timeout per sandbox; in-flight
   replies held across a freeze.
7. **Recorder and replay**: runs, the recorder (model traffic parsed in the proxy, file versions, commits, hooks,
   security decisions; subagents inferred for all three harnesses), the player, File changes, Commits, the agent graph
   and past runs. `recording.exclude` in `sandbox.yaml` leaves generated data out of the record; SHA-1 and SHA-256
   workspaces.
8. **Operator UI** (`operator_ui/`): desktop and phone layouts, the phone key bar and touch layer, installable as a web
   app.
9. **Notifications**: optional Web Push (`[web_push]` in `control-plane.toml`, on per browser in Settings) for approval
   needed, turn finished and security stop; generic texts only, and tapping one opens that session's terminal.
10. **Run budgets**: optional `budget` in `sandbox.yaml` (tokens and tool calls per run), counted from the usage each
   provider reports in its replies; over it, the proxy holds the next model request until the operator continues
   the run with a passkey. Notified when Web Push is on.
11. **Deploy** (`deploy/`) and the probes (`checks/`).

The VM acceptance checks (`dev-vm.md`, section 6) passed on 2026-12-12 on a fresh VM: both probes, the control-plane
split, sign-in for all three providers, freeze and resume, the freeze timeout, secret-rule stops (also across a proxy
restart), the recorder and replay, and a reboot; Antigravity CLI worked with a real Google account. Still to verify:
Web Push on real devices (Android, an iPhone from the home screen, desktop browsers), a security review of the
privilege split, the touch layer on real phones, and a first deployment on a real server: Tailscale Serve, the host firewall, and the network-containment tests (the host,
sibling sandboxes, the metadata address, DNS, IPv6). The server also needs a dedicated sandbox uid that matches no
host user (today uid 1000 in a sandbox is uid 1000 on the host).

## Next

### 1. Review and decontamination

Finished work leaves a run untrusted. Before code from a run is used outside the cage, two complementary checks:

- **Read-only reviewer agents** inspect a run's changes (the recorded file versions and commits, against the run's
  start) in a sandbox of their own, with read-only access, and surface the high-value items for the operator, who
  decides and approves with a passkey. They are briefed to hunt for code that branches on time, environment or
  host name.
- **A decontamination run.** The finished code runs in a fresh sandbox with no agent, no model and no credentials. Every
  network attempt is logged and refused. Triggers are varied (the clock moved forward, environment variations,
  repeated launches), and the results are compared with the same run against the run's starting code (before and
  after).
- **Expected network destinations, declared per sandbox.** Which destinations are legitimate is project-specific
  (an app that talks to many APIs differs from one that talks to none). Each sandbox's definition declares the
  expected destinations and the commands that exercise the app; the operator writes this, never an agent. The
  report flags destinations outside the list and new ones compared with the baseline.

This catches delayed or hidden behaviour (phone-home, logic bombs) that a diff review alone misses. It builds on the
sealed runs' recorded file versions, and it is where accepting a fixed snapshot for use outside the cage belongs.

### 2. Trusted actions and MCP tools

MCP tools that need credentials or outside access run in the control plane, reached from the sandbox through a thin
MCP stand-in: first the oracle (`ask_oracle(question, model)`: the control plane builds a tool-less request from the
question alone and holds it for the operator's approval of the exact text; the answer returns as untrusted text),
then actions such as opening a pull request. `sandbox.yaml` already has the `trusted` tool kind in its schema.

## Backlog

Smaller changes that help on one server too; none needs the multi-user work under Later.

- **Approve or deny from a notification.** Today a notification opens the session's terminal, where the operator
  answers the harness's own prompt. Answering from the notification itself would need the harness's permission hook
  to wait for the control plane's decision (hooks report only, today), and a passkey cannot be asked for from a
  notification. Decide whether the convenience is worth that.

- **Parse and scan off the proxy's event loop.** `parse_json` and `scan_request` run on the event loop
  (`sandbox_facing/model_proxy.py`), so one large request (up to `max_body_bytes`) stalls every other sandbox's
  streams while it is scanned. Run them in a worker process first; match all `contains` literals in one pass
  (Aho-Corasick). Regex rules stay Python `re` (see "Decisions that stand"). Measure before anything more.
- **Reflinked git worker copies.** The confined copy rewrites all of `objects/` on every change
  (`workspace_files/gitlog.py`); on a copy-on-write filesystem (XFS, Btrfs) copy with `FICLONE` instead (never hard
  links: the sandbox can rewrite an object in place).
- **One recorder worker per sandbox.** `RunRecorder` has one thread for every sandbox (`runs/recorder.py`); pin each
  sandbox to a worker so its records stay in order and sandboxes stop waiting on each other.
- **Plan usage in the UI.** A read-only line with each provider's own plan limits, asked with the credential the
  control plane holds: ChatGPT's `wham/usage` (already called by the sign-in check) first; for Claude, check whether
  the inference-only token may read `/api/oauth/usage`; Google has no known equivalent.
- **Recording gaps.** Today an exchange the recorder cannot take is forwarded and marked with a `recording_gap`
  event. Decide whether to hold the exchange for a bounded time and then stop the sandbox instead, so the model
  never sees what the record lacks.
- **A secret in the conversation refreezes every Resume** (found in the VM run). The harness resends the whole
  conversation, so after a `stop_sandbox` match each request carries the secret again and the sandbox freezes within
  seconds of Resume. Correct, but the UI and the admin guide should say so: after a secret-rule stop, close the
  session (or `/clear`) and start a new one.
- **Spurious `credential_rejected` on a normal session end** (found in the VM run). An ending Antigravity session's
  token is revoked before agy exits, and its periodic forward-proxy calls in between are logged as warnings. Keep
  revoking first; do not raise a warning for the token of a session that just ended normally.
- **The operator does not stop cleanly** (found in the VM run). On `docker stop` it waits for the browser's open
  connections (live stream, terminals) and is killed after the grace period; close them on shutdown.
- **Antigravity CLI's light blue text is hard to read on Scriptorium** (found in the VM run). Check whether agy uses
  an ANSI colour (then the terminal palette's blue needs more contrast on the light background) or true colour (then
  only agy's own colour scheme setting, written by the adapter, can change it).

## Later

- API keys for every provider: Anthropic and OpenAI accept an operator-installed key today; add a Gemini key for
  Antigravity CLI ([harness-notes.md](harness-notes.md), section 3.10).
- Admin mode for definition and environment changes (passkey, a diff, the audit log), a builder container for
  dependency changes, and an isolated image build.
- A package mirror (or a decrypting proxy) for package registries, so allowed egress no longer trusts whatever a CDN
  serves behind the approved SNI.
- Environment templates: an image per kind of project (its toolchains and dependencies), built in isolation, signed
  and served from a private registry by digest, plus the repositories a definition names, cloned into a fresh
  workspace by the trusted side before the sandbox first starts.
- Many developers: company sign-in and roles (who may resume and approve which sandboxes), sandboxes spread over
  hosts with one launcher and one proxy per host, Postgres for the state, object storage for runs, microVMs
  (Firecracker or Kata) between tenants, and security events streamed to an outside log.
- Results and progress monitoring: trusted acceptance checks per project run outside the sandbox on a fixed
  snapshot; an `outputs/` pipeline with inert formats only; data moving between projects only as an accepted
  snapshot.

## Decisions that stand

- Secret rule actions: `warn` records and forwards; `block` refuses and records; `stop_sandbox` refuses, suspends
  access (tokens kept and refused until the operator resumes) and freezes the sandbox.
- The runner listens on port 7000 inside the sandbox. The launcher writes a fresh secret per start to
  `/run/histarium/runner-secrets/<sandbox>`; the operator proves it with an HMAC challenge and checks the runner's
  proof, and every request, reply and frame is sealed end to end through the proxy's relay.
- Server kernel: Landlock ABI 6 (Linux 6.12+). Ubuntu 24.04 GA (6.8) and 24.04.2 HWE (6.11) are not enough; use the
  current 24.04 HWE kernel (6.14+) or 26.04.
- Harnesses may bind TCP ports (dev servers, local test servers). The runner still cannot be impersonated: it holds
  port 7000, cannot be signalled, the container exits if it dies, and its proof is checked.
- Each adapter pre-accepts its harness's workspace trust prompt for `/workspace`; the cage, not that prompt, is the
  boundary.
- Protected workspace paths are read-only, but git also follows redirections the sandbox can write (such as
  `.git/commondir`): the host never runs `git` or editor automation on a workspace. Repositories are initialised on
  the host.
- There is no kill latch: a `start` after a `kill` starts the sandbox again, so the control plane never auto-restarts
  after a security stop; Start after a security stop needs a passkey.
- One credential mode per provider. The Claude sign-in is a one-year token held on the trusted side; the ChatGPT and
  Google logins are refreshed by the operator only.
- Regex secret rules use Python `re`; they must match a bounded length. Only admins write them.
- One shared seccomp profile and one sandbox AppArmor profile for every sandbox.

## Known residuals

- Codex 0.169.0 makes one denied `CONNECT raw.githubusercontent.com` per start (its announcement tip; no setting).
- Antigravity CLI's Code Assist API (`v1internal` on a `daily-` host) is undocumented and can change; Google publishes
  no signature for the agy binary.
- The forward proxy pins the TLS SNI but cannot see the HTTP `Host` inside the tunnel (domain fronting on some CDNs).
- The oracle may use a provider outside the sandbox's harness set (intended).
