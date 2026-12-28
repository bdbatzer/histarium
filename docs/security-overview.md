# Histarium Security Overview

Histarium is a security cage that wraps existing AI coding harnesses. The primary
integration targets are Claude Code, Codex and Antigravity CLI. A remote Linux
server hosts the trusted control plane, sandbox containers and workspace
folders; the operator uses the control-plane web UI from Mac devices over
Tailscale. The control plane is three containers with separate uids (the
sandbox-facing proxy, the operator, a git worker); there is one
sandbox per trust domain under it.

Its goal is to contain an autonomous workload exposed to prompt injection or
malicious repository content: keep high-value credentials outside its reach,
control network disclosure and external side effects, and protect the host.
Configured model providers are trusted to receive workspace data. Containment
does not establish that generated files are safe to execute elsewhere.

This document defines the threat model, the trust boundaries, the controls that
enforce them, and the acceptance tests that verify them. Controls are labeled
**[Enforced today]** or **[Implemented]** where built in the repository and
**[Target]** where planned ([roadmap.md](roadmap.md)). These labels describe the
repository, not an audit of a running deployment. Deferred output-review work is
identified separately.

---

## 1. Threat Model

A coding agent routinely ingests untrusted input: source files, git history,
pull requests, issue descriptions, test output, third-party dependencies, and
web pages. Any of these can carry indirect prompt injections or malicious code
executed during a build or test run.

Histarium assumes that **an agent process inside the sandbox will eventually be
compromised or tricked**, and designs around two consequences:

1. **Per-agent clearances inside a shared runtime do not hold.**
   When a low-privilege agent can send natural-language text (a summary, a
   question, or a task result) to a higher-privilege agent, prompt injection
   crosses the boundary inside the text itself (the *confused-deputy* problem).
   Similarly, an LLM acting as a tool-call approver must read the untrusted
   tool arguments to judge them, exposing the approver to the same injection.
2. **Workspace access is bounded, but outputs remain untrusted.**
   `/workspace` is a folder on the remote server mounted into the sandbox;
   writes immediately affect that folder. Git can help inspect and restore
   committed state, but does not protect uncommitted data or certify output
   safety. Host automation must not execute unreviewed changes. Disclosure and
   external side effects cannot be undone by restoring the working tree.

The trusted computing base includes the remote host, its Linux kernel and
container engine, the control plane and the host-side lifecycle mechanism.
Harness processes, repository content and sandbox reports are untrusted.

Therefore, Histarium rests on two core principles:

- **The sandbox container is the unit of trust.** Workloads that must not share
  data or permissions run in separate sandbox containers with disjoint mounts,
  credentials, and networks — never as differently cleared agents sharing one
  container.
- **The control plane mediates external communication.** It keeps provider
  credentials, scans model requests, constrains network destinations and
  enforces exit approvals on the actual pending operation. Writable workspace
  mounts are an explicit filesystem boundary; accepting their contents for
  trusted use requires a separate output-review step.

---

## 2. Trust Boundaries & Network Isolation

**[Implemented; the privilege split pending a VM run and a security review]:**
`deploy` runs the control plane's three containers and no sandbox
(`deploy/src/compose.py`). Sandboxes are started only by the launcher, each on
its own `--internal` network (isolated gateway mode on Docker 28+), to which
the launcher connects **only the proxy container** (`histarium-proxy`, alias
`control-plane`). An internal network without isolated gateway mode blocks
direct external routing, but
[Docker still permits access to the host bridge address](https://docs.docker.com/reference/cli/docker/network/create/#network-internal-mode---internal).
The operator container (`histarium-operator`) is on its own bridge network only,
with the operator port published on host loopback (`127.0.0.1:8090`); the
proxy is on another bridge (`histarium-egress`) and its port 8080 is not
published, so neither a sandbox nor the proxy can address the operator's port.
The launcher refuses to start a sandbox if the operator container is on any
sandbox network, and the operator process refuses to serve if its container
has a second network interface; its listener binds only its own network's
address and refuses requests on any other local address
(`control_plane/src/operator_app/listener.py`). The operator port requires a
passkey session (section 5).

### 2.1 Privilege separation of the control plane [Implemented; pending the VM run]

The proxy parses untrusted sandbox traffic, so it is assumed it can be
compromised by a sandbox. Code execution there must not reach operator
authority (the store, operator sessions, approval decisions, the launcher
socket, the runner secrets, past runs). The split:

| Container | uid | Holds | Never holds |
| --- | --- | --- | --- |
| `histarium-proxy` | 10002 | model and forward proxy, secret rules and credential tripwire, the injected upstream credentials (read-only: API keys, the Claude token, the ChatGPT access token), an immutable snapshot of the access tables (token checks, policy snapshots, revocation epoch, cutoffs), its own logs and pending stops, the runner relay | a writable store, the ChatGPT refresh and id tokens, the launcher socket, runner secrets, definitions, workspaces, attachments, `histarium-cp` |
| `histarium-operator` | 10001 | supervisor, `state.db` and the master access tables (sole writer), launcher socket, runner secrets, operator API, recorder, the sign-in files (sole writer; the ChatGPT login 0600 in `/var/lib/histarium/credentials`) | any sandbox network |
| `histarium-gitlog` | 10003 | dulwich, reading a confined `.git` copy (read-only) | any network, the state, credentials, secrets |

- **Narrow RPC.** Everything the proxy needs done goes over a Unix socket the
  operator serves, which admits only the proxy's uid (`SO_PEERCRED`; the proxy
  checks the server's uid too), with strict, closed contracts
  (`shared_data/control_plane_rpc.py`). A compromised proxy can record
  security events of the kinds it observes (stored with source `proxy`, never
  as the operator's own; never a cutoff, a launcher observation or a resume),
  stop a sandbox, acknowledge a cutoff (it controls those connections anyway),
  file parsed traffic into a live session of the same sandbox and harness,
  report a refused credential, ask the operator to refresh the ChatGPT login
  (forced at most every 30 s), and ask for an egress hold (decided and consumed
  by the operator). It cannot start, resume, thaw or un-suspend a sandbox, decide an
  approval, change operator sessions or passkeys, or write a sealed run (see
  "Who can resume a frozen sandbox" below). Every
  request naming a sandbox the store does not know as started is refused, so
  made-up names create nothing (no rows, no cached redactors).
- **Bounded RPC.** Model traffic never travels as JSON (review N1): any JSON
  value is a tree that costs many times its size once parsed, whatever shape
  bound is put on it. `record_exchange` is a small JSON envelope (at most
  512 KiB, 2,000 items: kinds, ids, roles, texts of up to 256 characters
  inline, blob references; its item lists stop at the first invalid element)
  followed, once the operator has admitted it, by raw length-prefixed blobs
  that the operator hashes as it reads them, checks against the envelope
  (12 MiB each, 24 MiB per envelope; an envelope listing a blob nothing
  refers to is refused before any blob is read) and never JSON-parses: each blob is
  decoded as UTF-8 once and shared by every item that names it, tool results
  go to the run's blob store, and a tool call's input is stored as its JSON
  text. What the recorder derives from a tool call (edited files, shell
  commands, spawn prompts and labels, handback reports) is computed by the
  proxy and re-checked by the operator where it can (paths). An exchange
  larger than one envelope is never cut short: the proxy sends it as numbered
  parts of one exchange id, every part declaring the whole exchange's size;
  the operator charges and reserves all of it when part 0 arrives (or refuses
  it there), records the exchange whole, and never records one with a part out
  of order, of another header, beyond its declared size, or missing (dropped
  after 120 s). Every other frame is at most 64 KiB.
- **What recording may cost, and who pays.** The recorder's queue is charged
  for what an exchange holds: 8 x its envelopes, 2 KiB per item, and 8 x the
  bytes its items refer to, a blob counted once per reference (so one blob
  named by every item is charged for every name, review B1). Everything
  queued stays under 192 MiB, one sandbox's exchanges under 96 MiB, and,
  while several sandboxes record, a sandbox already holding some under its
  fair part (192 MiB divided by the live sandboxes), so one sandbox's
  requests can never take the budget from the others (review B2); 32 jobs
  per sandbox. A full queue answers `unavailable` at once; an envelope waits
  at most 2 s for the one at work (four may wait). The proxy keeps one bounded queue per sandbox (32 MiB of
  bodies each, 128 MiB in all), so one sandbox's slow or huge exchanges delay
  only that sandbox. Measured in a fresh server process, with real admission
  and recording (`control_plane/tests/test_hostile_frames.py`): envelopes of
  empty objects, ones, empty strings, nulls, nested brackets, empty or
  minimal items at the size limit cost at most about 55 MiB and a 50 ms pause
  of the event loop before they are refused; 2,000 items naming one 16 KiB
  blob are refused at once (3 MiB); 40,000 one-character blocks (a 1.2 MiB
  request) are recorded whole with 43 MiB, 80,000 are refused at part 0;
  4,000 texts in parts near one sandbox's share are recorded with 36 MiB;
  8 MiB of astral-plane text with 50 MiB; envelopes listing 2 x 12 MiB
  blobs nothing refers to (once 960 MiB held over 4,096 parts) are refused
  holding 0.2 MiB; never more than 0.06 s of loop pause. The arithmetic is in `src/rpc/service.py`.
- **Nothing an agent sends can go unrecorded unseen** (review M1, fifth pass).
  The honest proxy never leaves an exchange out for the contract's sake:
  longer texts become blobs (the request body limit is at most one blob,
  12 MiB, so no request text is ever cut), tool names and edited paths travel
  as newline-separated text, lone surrogates are replaced, long names are cut
  and marked, long identifiers keep a hash of the whole, an exchange of any
  length goes in parts, and items the recorder has no shape for (images,
  thinking, reasoning, MCP calls, item references, ...) and the request's
  instructions are kept as opaque items (labelled by who produced them, so a
  replayed item is recorded once and never as the user's) or system messages. A Responses request whose conversation
  lives upstream (`previous_response_id`, `conversation`, `prompt`,
  `background`, no `input`) is refused: the run must see what the model saw.
  An exchange that still cannot be recorded becomes a `recording_gap`
  security event in that sandbox's feed, which also marks the gap in the
  run's timeline: too large for one sandbox's share, the proxy's queue for
  that sandbox full, a sequence dropped, a request the recorder cannot parse,
  no live run to record into (also marked in the run that just ended while
  it is not sealed), a write that reached a sealed run, work left when the
  proxy stops, and, when the proxy starts, possibly lost work of the process
  before it (every running or frozen sandbox, retried until the access
  snapshot can be read). Gaps are coalesced per sandbox and reason, and the
  summary of what was suppressed is written on a timer and when the operator
  stops; one the operator cannot take at once is kept and reported later,
  summed. Recording never holds the access watcher:
  before acknowledging a cutoff it waits at most 2 s, and only for what that
  sandbox had queued.
- **Invalid frames.** Every invalid frame (too large, not valid, a blob that is
  not what the envelope said, a blob that stalls) is counted before any further
  work; after 10 in a minute bulk frames are refused unread and one critical
  `proxy_misbehaved` event is raised (a healthy proxy never sends one). Each
  method has a per-minute rate limit per sandbox, store writes the proxy can
  cause share four slots, one envelope is taken at a time, and connections are
  admitted by class: holds (128) and ordinary calls (256) have their own
  limits, and `cut_off` and `ack_cutoff` are always served, so neither can
  starve a stop.
- **Security stop across the split.** A `stop_sandbox` match blocks the sandbox
  in the proxy at once (its tokens fail, its streams and tunnels close), then
  asks the operator to stop it, naming the matched rules (rule names only, never
  free text; the operator shows only the names its own copy of the definition
  has). The operator starts the launcher freeze first, and writes the
  suspension over a store connection of its own (the stop lane), so neither the
  freeze nor the suspension waits behind the proxy's writes; a repeated
  `cut_off` returns the existing cutoff and does nothing more. If the operator
  is unreachable the block stays and the request is retried; pending stops are
  kept in `/var/lib/histarium-proxy/pending-cutoffs.json`, so a proxy restart
  neither forgets nor unblocks them. The proxy acknowledges cutoffs over the
  RPC; `AccessCutoff.completed` needs both sides.
- **Proxy events.** Each event the proxy reports (secret-rule matches,
  refusals) carries an id and the time the proxy saw it. One the operator
  cannot take is appended to `/var/lib/histarium-proxy/pending-events.jsonl`
  (fsynced) and sent again, in order, until it is confirmed, also after a
  proxy restart; the operator records each id once, keeps the proxy's time
  (never later than its own clock) and marks an event recorded 5 s or more
  after it happened. A match while the operator is down therefore appears in
  the record at the time it happened, before the cutoff it caused. A
  compromised proxy can date its own events earlier or withhold them, as it
  could always withhold them.
- **Access snapshot.** The operator keeps the master access tables in
  `/var/lib/histarium/access.db` and, after every change, publishes a complete
  copy to `/var/lib/histarium-shared/access.db` (`VACUUM INTO` a temporary file,
  0640, then an atomic rename). The proxy opens the snapshot read-only and
  immutable (no locks, no journal; its AppArmor profile denies even locks) and
  reopens it when the file is replaced. It reads exactly the file whose
  identity it checked: it holds a descriptor of it (the inode cannot be
  reused meanwhile) and, since SQLite reopens the file by its path, checks
  after opening that the path still names that inode; a snapshot replaced in
  between is a 503 for that request, never the wrong file. Every snapshot
  carries a generation that only grows; an older one is refused. A publish
  that fails never undoes or repeats the committed write: only the publish is
  retried, by either of the operator's store connections, and the proxy keeps
  a sandbox it stopped blocked until the snapshot shows the cutoff. While a
  publish is pending the proxy still accepts tokens revoked since (there is
  no token expiry): that is a red system alarm at the top of the operator UI
  ("The access snapshot could not be published ...", with the time it began;
  a system fault, never a security event), cleared when a publish succeeds
  (`control_plane/tests/test_operator_streams.py`). So the proxy can never hold a lock
  that delays the operator's writes, such as the cutoff of an Emergency freeze.
  Chosen over a read RPC because token checks then never depend on the
  operator being responsive, and sandbox-driven request rates never reach the
  operator.
- **Credentials.** Only the operator writes the sign-in files and refreshes the
  ChatGPT login. The login (with its refresh and id tokens) is 0600 in the
  operator's own state directory; the operator publishes only the access token,
  account id and expiry to the proxy (0640, group `histarium-proxy`, a directory
  the proxy mounts read-only), and the Anthropic file there holds only the
  injected token and its expiry. The proxy accepts only files owned by the
  operator's uid. A compromised proxy can use the injected credentials (it
  must hold them to inject them) but cannot replace them, and never sees the
  refresh token that would let it keep a ChatGPT login alive.
- **Recorder.** The proxy parses and redacts model traffic and sends typed data;
  the operator never parses raw traffic. It files an exchange only into a live
  session of that sandbox with the same harness, clamps its times to the run's
  start and now, and redacts every string again with the sandbox's own rules.
  A parser compromise is therefore a proxy compromise and cannot alter past
  (sealed) runs or operator state; it can forge timeline entries of the live
  run of a sandbox whose traffic it already sees.
- **Runner access.** The operator reaches runners through the proxy's relay
  (both ends of its Unix socket uid-checked; the relay connects only over the
  sandbox's own network, never the egress network). The channel is sealed end
  to end (`shared_data/runner_auth.py`) with standard primitives from the
  pinned, hash-locked `cryptography` package: every request carries a fresh
  client nonce; both sides derive one key per direction with HKDF-SHA256 from
  the runner secret, salted with a connection id hashed from the two nonces;
  every request and response body and every WebSocket frame in both
  directions is sealed with ChaCha20-Poly1305, its nonce the direction's
  sequence number (never reused, never wrapped), its associated data the
  direction, the connection id, the message type and a reply's status. The relay
  holds no runner secret, so it cannot read session tokens or terminal bytes,
  forge or replay a command, or alter a reply: it can only deny (drop or close).
  Chosen over a per-sandbox runner-control network, which would have put the
  operator container on a network the sandbox is on.
- **Network binding.** Learned by the proxy from Docker's DNS name of each
  running sandbox and the kernel's route to it, kept only on a sandbox network.
  A token whose sandbox the map disagrees with is checked against a fresh map
  before it is refused; on Linux, unreadable interface addresses refuse every
  pair.
- **Launcher contracts.** Before every start the launcher checks both
  control-plane containers against their own contract (exactly the uids in
  `launcher.toml` with a non-zero primary gid, the proxy's not `histarium-cp`;
  groups; all capabilities dropped; no-new-privileges and no unconfined
  seccomp; each its own AppArmor profile; own pid, ipc and user namespaces, no
  host network, no devices; read-only; `--init`; exactly their mounts, nothing
  forbidden; the operator on no sandbox network) and attaches only the proxy.
  A refusal reaches the operator UI as a reason code and fixed message
  (`shared_data/launcher.py`); Docker's own output stays in the launcher's
  journal.
- **Residual risks.**
  1. *Policy lives in the proxy.* Every per-sandbox control on the network
     path (provider and endpoint allowlists, secret rules, the credential
     tripwire, destination policy, approval holds) is enforced only in the
     proxy, which serves every sandbox. Compromised through one sandbox, it
     voids those controls for all of them: it sees and can alter every
     sandbox's model traffic, need not honour approvals or holds at all, and
     its tripwire is no longer a tripwire. What survives is what the proxy
     never holds: operator state, runs, decisions, the launcher, runner
     secrets and session contents on the runner channel.
  2. *Unrestricted outbound network.* Until the server deployment (egress filtering in front
     of the proxy) the proxy container can reach anything its network can:
     host bridge services, the LAN, the tailnet, and possibly the operator UI
     through Tailscale Serve (which still needs a passkey session). The VM
     checklist verifies that the operator port is unreachable from inside
     `histarium-proxy` (`docs/dev-vm.md`, "Acceptance checks").
  3. *Stolen credentials outlive the compromise.* The proxy holds the injected
     credentials: an Anthropic API key or the one-year Claude token, an OpenAI
     API key, a ChatGPT access token (short-lived; the refresh token stays with
     the operator). After a suspected proxy compromise, rotate them
     (`docs/admin-guide.md`, "Rotating credentials").
  4. *Operator availability.* Through the RPC the proxy can stop every
     sandbox, forge observations of the kinds it records, fill the event
     tables and activity logs at its rate limits, keep its RPC lanes and the
     recorder at their limits, and cost the operator CPU (one large frame at a
     time, parsed in a thread). It cannot delay a stop (freeze first, its own
     store lane, priority admission), block the operator's API beyond that CPU
     contention, or grow operator memory without bound.
  5. *The proxy's own logs* (`/var/lib/histarium-proxy`) are written by the
     proxy: after a compromise they can be erased or forged. The operator's
     activity, audit and security-event logs are not the proxy's to write;
     its events there are marked `proxy`.
  6. *The snapshot reveals every project's policy.* The access snapshot holds
     every sandbox's token hashes, policy snapshots (including the literal
     `contains` values of their secret rules) and cutoff reasons; the proxy
     needs them to enforce policy, so a compromised proxy learns them.
  7. *The git worker* is one container for every sandbox: a repository that
     compromises dulwich can read other sandboxes' job copies while they
     exist and lie about commits, but reaches nothing else.
  8. *Shared host.* Same kernel and Docker daemon for all containers. The uid
     checks (the launcher's, every socket's `SO_PEERCRED`) assume no other
     host process runs as 10001-10003 and that Docker does no user-namespace
     remapping.

**[Target — Direct network boundary]:**

- Each sandbox gets its own internal network with the control plane as its only
  container peer. No sandbox joins the external bridge or the tailnet.
- Close host bridge access through Docker's
  [isolated gateway mode](https://docs.docker.com/engine/network/port-publishing/#gateway-modes)
  on supported deployments, or tested restrictions at the host/container
  networking boundary. A firewall inside the control-plane container cannot
  intercept a direct sandbox-to-host connection.
- Verify direct access to host services, sibling sandboxes, metadata addresses,
  the public internet and tailnet devices is denied. Verify DNS resolution
  cannot create an unmediated external channel and apply the same boundary to
  any enabled IPv6 paths.
- Preserve necessary sandbox-to-control-plane proxy access, and
  control-plane-to-sandbox session I/O. Do not block all access to port 8080:
  the current proxy and the future operator API share it. Authenticate and
  authorize routes separately; sandbox credentials never grant operator
  authority. General IP forwarding through the control plane is not an allowed
  substitute for its application proxies.

**[Target — Proxied network boundary]:** The forward proxy separately enforces
session destination policy. It must not connect on a sandbox's behalf to
loopback, host services, control-plane management endpoints, sibling sandboxes,
metadata or tailnet devices. The control plane's own necessary bridge, push
notification and provider access does not grant the sandbox those destinations.
An explicitly configured private inference server is accessed through its
scoped model-proxy route, not a general private-network proxy exception.

**[Target — Remote operator boundary]:** Tailscale Serve on the remote Linux
host forwards private HTTPS requests to the control-plane operator interface.
Tailnet access rules and application-level operator authentication both apply.
Tailscale credentials and routing stay outside the sandbox. If proxy identity
headers are used, they are trusted only from the trusted ingress; a direct
sandbox request cannot supply operator identity. The Mac client requires no
local sandbox or shared filesystem. See
[Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve).

The control plane treats authenticated sandbox requests as hostile input.
Request-size limits, rate limits and validated schemas complement authorization;
Pydantic validates ordinary data and does not provide network isolation or run
an AI model.

Target topology (one sandbox shown):

```mermaid
flowchart LR
    client["Mac operator client"] -->|"HTTPS over tailnet"| ingress
    subgraph server["Remote Linux server"]
        ingress["Tailscale Serve"] -->|"Operator authentication"| cp
        cp["Control plane: UI, policy, proxies, audit"] <-->|"Session I/O, proxy requests, reported events"| sandbox
        sandbox["Sandbox: harness and its subagents"] <-->|"Bind mount"| workspace["Server workspace: untrusted output"]
        cp -->|"Restricted lifecycle operations"| supervisor["Trusted host supervisor"]
        supervisor -->|"Freeze or terminate entire sandbox"| sandbox
    end
    cp -->|"Credential-injected requests"| models["Approved model providers"]
    cp -->|"Destination policy"| destinations["Approved non-model destinations"]
    cp -->|"Encrypted generic notices"| push["Browser push service"]
    push --> client
```

---

## 3. Sandbox Containment (Inside the Cage)

The sandbox container (`sandbox/`) assumes its agent processes may run
attacker-controlled commands:

- **Zero persistent credentials:**
  - **[Implemented]:** The upstream credential
    (one `claude setup-token` OAuth token or API key per provider and server)
    lives only in the control plane's credentials directory. Each harness
    session gets an opaque random token (stored only as a hash) bound to its
    sandbox, session, harness and provider; the proxy checks it against the
    store on every request and swaps in the real credential. No credential
    file or variable reaches a sandbox.
  - **[Implemented 2026-12-02, pending the VM run — provider sign-in]:** the
    control plane signs in on its own from the operator UI (Terminals › New
    session), never through a sandbox: the Claude sign-in is the PKCE flow
    `claude setup-token` runs (the operator pastes back the code the page
    shows), the ChatGPT login for Codex is the device-code flow of `codex login
    --device-auth`, both run by the operator process behind a passkey step-up
    bound to the provider (`control_plane/src/signin/`). What the proxy injects is
    written 0640 to `/var/lib/histarium-shared/credentials/` and never shown to the
    browser, logged or sent to a sandbox; the sandbox-facing process reloads it
    on its next request and the credential tripwire covers it from that request
    on. An operator-installed API key (`/etc/histarium/credentials/<provider>.env`)
    is the alternative; then there is no sign-in. Before a session starts the
    UI asks for the provider's status (`ok`, `needs_sign_in`, `unreachable`),
    found by renewing the credential when due and one authenticated request that
    spends no model tokens. A provider that refuses the credential during a
    session marks that provider's sessions ("sign in again"). Unreachable
    providers and refused credentials are system problems: they are shown to the
    operator and never enter the security-event pipeline. Only the
    operator container writes the files; the proxy container reads them from a
    read-only mount (section 2.1).
  - **[Implemented]:** Codex. Its per-session `CODEX_HOME`
    holds a stand-in API-key login whose key is the session token; the proxy
    swaps in either `openai.env` (an OpenAI API key, to `api.openai.com`) or the
    control plane's own ChatGPT login (to the ChatGPT backend, with the access
    token and `ChatGPT-Account-Id`). That login is the control plane's own
    sign-in (never the operator's own `codex login`), kept by the operator in
    `/var/lib/histarium/credentials/` (0600) because its refresh token rotates;
    refreshes are serialised by a lock with the rotated token written back
    atomically. The operator publishes only the access token, account id and
    expiry to the proxy (`/var/lib/histarium-shared/credentials/`, 0640); that
    access token is part of the credential tripwire. Codex in the sandbox never
    holds a refresh token, never refreshes (API-key mode), and a refresh attempt
    pointed at the proxy is refused. Only the operator refreshes (also when the
    proxy asks over the RPC); the proxy never holds the refresh or id token
    (section 2.1).
  - **[Target — Session credentials]:** The trusted side issues revocable
    credentials bound to a sandbox session. It checks authoritative session
    state on use and never gives the harness authority to mint or elevate
    credentials. Pausing or killing the sandbox affects every credential in
    that trust domain. Harness-reported subagent IDs confer no extra authority.
- **Process and memory hardening (`sandbox/src/security/process.py`):**
  - **[Implemented, not yet deployed]:** the session runner
    (`sandbox/src/runner/`) removes `HISTARIUM_RUNNER_SECRET` from its
    environment first thing, then calls `disable_process_dumping()`
    (`prctl(PR_SET_DUMPABLE, 0)`), so same-uid harness processes cannot read
    its memory or `/proc/<pid>/environ`; it refuses to start if either step
    fails. It runs as PID 1 (no tini), because a separate init process would
    keep the secret readable in `/proc/1/environ`. Harness environments are
    built from scratch (a fixed allowlist), never filtered from the runner's.
  - **[Implemented 2026-12-03, pending the VM probe]:** the runner runs outside
    the cage, so it never imports code a harness can write. The image starts
    it isolated (`python -I -m runner`: neither the working directory nor
    `PYTHONPATH` is on `sys.path`; a `.pth` file in the image's venv names the
    image's code directories) from `/` (the launcher passes `--workdir /`), and
    it refuses to start when not isolated. Before, `python -m runner` started in
    `/workspace` put the workspace first on `sys.path`: a planted
    `/workspace/runner/__main__.py` would have run as the runner, uncaged, with
    the runner secret. Checks: `sandbox/tests/test_runner_entrypoint.py`,
    `checks/probe-image.sh` (a planted runner package and shadow
    modules never run). The cage (`python -I cage.py`) and `histarium-hook`
    (`python3 -I`) were already isolated.
- **Kernel filesystem enforcement (`sandbox/src/security/landlock.py`):**
  - Landlock LSM rules (`PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self`)
    restrict processes at the syscall level to a read-only system allowlist
    (`/usr`, `/lib`, `/bin`, `/etc`, etc.) plus the explicitly granted
    `read_write_paths` and `read_only_paths`. `/workspace` is never implicitly
    granted.
  - **[Implemented, not yet deployed — Whole-CLI Landlock]:** the cage
    launcher (`sandbox/src/runner/cage.py`) applies Landlock to itself and
    then execs the harness CLI in the session's PTY. Because Landlock is a one-way
    kernel ratchet inherited across `fork` and `execve`, native CLI file tools
    (`Read`, `Write`, `Edit`, `Glob`, `Grep`) and `Bash` subprocesses are
    equally kernel-bound with no Python TOCTOU gap. Grants per session:
    the system read-only set (`/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`,
    `/etc`, `/proc`, `/dev`), read-write `/dev/null`, `/dev/tty` and the
    session's own PTY, the workspace, and the session's own HOME and TMPDIR
    (under `/home/agent/sessions/<id>/`), this harness's persistent state
    (`/harness-state/<harness>/`, conversation transcripts that outlive the
    container; untrusted like the workspace, never read by the control plane,
    and holding no settings, hooks or MCP config, which are written fresh into
    HOME each session), plus read-only `/attachments` and the harness install dir. Shared `/tmp`, the sessions root, other
    sessions' directories and `/app` (runner code) are not granted. The same
    domain also stops a harness from attacking the runner, which shares its
    uid: ptrace scoping (inherent) blocks reading the runner secret from
    `/proc/1/environ` or the runner's environ; `LANDLOCK_SCOPE_SIGNAL`
    blocks killing or stopping the runner; abstract Unix sockets are scoped
    too. TCP bind is deliberately left unrestricted (dev servers and local
    test servers work); a harness still cannot take over port 7000 to
    impersonate the runner, because the runner holds it, cannot be signalled,
    its death stops the container, and the control plane checks the runner's
    proof. The cage requires
    Landlock ABI 6 (Linux 6.12+) and fails closed (the start command answers
    `launch_failed`) when Landlock is unavailable, older or cannot be applied;
    it has no skip option.
  - **[Implemented, not yet deployed — runner authentication]:** the control
    plane authenticates to the runner with an HMAC challenge-response
    (`shared_data/runner_auth.py`): single-use 30-second nonces, a MAC over the
    method, target and body, and an optional runner proof so the control plane
    can detect an impersonating runner. The secret never crosses the network.
  - **[Enforced today as a primitive]:** `make_landlock_preexec_for_policy`
    fails closed when Landlock support is unavailable unless the operator
    explicitly sets `skip_landlock: true` (`SKIP_LANDLOCK=1`); the runner's cage
    never does. The target production environment is the remote Linux
    server; using a Mac client does not justify this override or a degraded
    containment claim.
- **Workspace bind-mount boundary & host-autorun protection:**
  - `/workspace` is bind-mounted from the remote server, and writes change that
    folder immediately. Because git only protects committed
    state, operators should start sessions on a clean working tree (or dedicated
    git worktree), and live production secrets must not be stored in `/workspace`.
  - **[Target]:** Paths inside `/workspace` that can trigger automatic code
    execution on the host when the developer later runs `git` or opens an editor
    — specifically `/workspace/.git/hooks`, `/workspace/.git/config`,
    `.envrc`, and `.vscode/` — are mounted or restricted read-only inside the
    sandbox. These protections require actual read-only mounts or correctly
    constructed Landlock restrictions: a read-only child rule does not override
    a writable parent in the same ruleset. See
    [Landlock rule layering](https://docs.kernel.org/userspace-api/landlock.html#layers-of-file-path-access-rights).
    **[Built in `launcher/`, not yet wired to the control plane]:** the host
    launcher bind-mounts these paths read-only over the writable workspace,
    with `.git` itself a read-write mountpoint so it cannot be renamed away,
    first creating inert placeholders for missing ones in a child process
    running as the workspace owner. It refuses to start if any of them is
    missing, a symlink, a special file or a hard-linked file (see
    `launcher/src/histarium_launcher/mounts.py`). Git can still follow
    redirections the sandbox can write, such as `.git/commondir`.
  - Running Git inside the sandbox executes its hooks inside the sandbox. A
    Git command or watcher on the server host can execute agent-modified files
    there, including while the sandbox is active. Agent-driven builds/tests
    stay contained; host automation must not execute unreviewed changes.
    Protecting selected metadata does not make arbitrary source files safe.
- **Container hardening (`launcher/`):**
  - Runs as non-root (`uid 1000`), `read_only: true` root filesystem, the
    `deploy/seccomp.json` profile, resource ceilings from `sandbox.yaml`, and
    `cap_drop: [ALL]`.
  - **[Built in `launcher/`, called by the control plane's supervisor]:** the host
    launcher applies these settings unconditionally plus `no-new-privileges`,
    `--init`, `--restart no`, private cgroup namespace, bounded logs, the image
    by local ID with `--pull never` (images declaring a `VOLUME` are refused),
    sized tmpfs, limits from `sandbox.yaml`, and one `--internal` network per
    sandbox with IPv6 off and isolated gateway mode (Docker 28+ and cgroup v2
    required). It inspects each new container and removes it unless the
    mounts and security settings match. The seccomp profile it pins by sha256
    is also tightened: `clone` cannot create namespaces, `clone3` returns
    ENOSYS, io_uring is unavailable, and `socket` is limited to AF_UNIX,
    AF_INET, AF_INET6 and AF_NETLINK.
- **No extra host mounts:** `sandbox.yaml` has no volume field. The launcher
  mounts only the project's workspace (rw), its attachments folder (ro), its
  harness state (rw) and the protected workspace paths (ro), after re-resolving
  the workspace.

### 3.1 What a sandbox can never see [Enforced; checked by tests and probes]

The sandbox container gets exactly three host folders, all its own: the workspace
(`/srv/histarium/workspaces/<name>`, read-write at `/workspace`), its attachments
(`/srv/histarium/attachments/<name>`, read-only at `/attachments`) and its harness
state (`/srv/histarium/harness-state/<name>`, read-write at `/harness-state`), plus
sized tmpfs at `/tmp` and `/home/agent`. `sandbox.yaml` has no volume field, and
the launcher builds the mount list itself and inspects the container after
`docker run`, removing it unless the mounts match exactly
(`launcher/src/histarium_launcher/docker_argv.py`, `engine.py`). So:

| Never inside a sandbox | Where it lives | Why the agent can neither read nor modify it |
| --- | --- | --- |
| Definitions (`sandbox.yaml`), the project `Dockerfile` and lockfiles | `/srv/histarium/sandboxes/<name>/` on the host (a root-owned git repository) | Never mounted into a sandbox; the control plane mounts it read-only. Every definitions folder carries the standard `.dockerignore` (`launcher/examples/sandbox-template/`), so `sandbox.yaml` is never in a project image's build context; the launcher's `check` reports an error when it is missing or does not exclude `sandbox.yaml`. The base image copies only `sandbox/src` and `shared_data` and bind-mounts `pyproject.toml`/`uv.lock` for the install. A project may still `COPY` its lockfiles into its own image. |
| Other projects' workspaces, attachments and harness state | `/srv/histarium/{workspaces,attachments,harness-state}/<other>/` | Only `<name>` of each root is mounted; a workspace another definition names, or another running sandbox mounts, refuses the start; a symlinked workspace is refused. |
| `/etc/histarium` (launcher and control-plane config, the seccomp profile, API keys) and the AppArmor profiles | the host's `/etc` | Not mounted; the profiles are applied by the engine from outside. |
| `/var/lib/histarium` (state store and master access tables, recorded runs, activity and audit logs, the ChatGPT login), `/var/lib/histarium-shared` (the access snapshot, what the proxy injects, the RPC socket), `/var/lib/histarium-proxy`, `/var/lib/histarium-gitlog` | the host, mounted only into the control-plane containers (section 2.1) | Not mounted into any sandbox. |
| `/run/histarium` (the launcher socket, runner secrets) | the host, mounted read-only into the operator container only | Not mounted; the sandbox's own runner secret reaches only its runner (by environment), which Landlock's ptrace scoping keeps from the harness. |
| The deploy directory and the Histarium code on the host (`/opt/histarium`) | the host | Not mounted; `/opt/histarium` inside the image holds only the harness installs. |
| Docker's socket | the host | Not mounted; only the launcher (root, systemd) talks to Docker. |

Read-only inside the cage: the root filesystem (`--read-only`), `/attachments`,
and the protected workspace paths `.git/hooks`, `.git/config`, `.envrc` and
`.vscode` (read-only bind mounts over the writable workspace, with `.git` itself
a mountpoint so it cannot be renamed away; section 3, "Workspace bind-mount
boundary"). Regression checks: `launcher/tests/test_server.py`
(`test_nothing_but_the_sandbox_own_folders_is_mounted`), `launcher/tests/test_check.py`
(the `.dockerignore` rule), `checks/probe-image.sh` (no `sandbox.yaml`
in the image, the host paths not visible, the root filesystem read-only) and
`checks/probe-isolation.sh`, run on the host against a sandbox the launcher
started (one line per host path that must not be visible, no `sandbox.yaml` in the image, the
read-only paths; as the agent user). There is one shared seccomp profile and one AppArmor profile for
every sandbox.

### 3.2 Session Supervision and Shared Contracts

Histarium's supervisor is ordinary code with no AI model. It starts a harness
session, delivers operator input, streams output and reports process health.
The harness owns its subagents, task scheduling, conversation state,
compaction, retries and continuation decisions. Histarium keeps resource and
security controls at sandbox scope. The contracts (project definition,
launcher protocol, session commands, terminal stream, hook events, operator
views, the proxy-to-operator RPC) are strict models in `shared_data/`.

Keep session-control messages separate from harness-activity events. Events
carry the authenticated session binding, optional harness agent/parent IDs,
type, timestamp, sequence/cursor and a bounded payload. The receiver assigns
provenance; the sender cannot claim to be the control plane. Agent IDs are
scoped to their session and never select credentials or policy.

The UI can display all exposed subagents without creating or directing them.
Mark missing information as unknown and inferred relationships as inferred.
Harness-reported completion is not proof of successful execution or a security
stop. Operator approval records and UI views have separate schemas where they
do not cross the sandbox boundary. Preserve strict validation.

---

## 4. Mediated Exit Points & Confidentiality Scope

The control plane (`control_plane/`) mediates every external communication of
a sandbox.

### 4.1 Model API Reverse Proxy (`control_plane/src/sandbox_facing/model_proxy.py`)

Harnesses point their provider base URL at
`http://control-plane:8080/proxy/{provider}` and send only their session
token. For every request, the proxy:

1. **[Implemented]:** Resolves the session token to its sandbox
   session in the store (revoked, ended or cut-off sessions fail), requires
   the connection to arrive on that sandbox's own network, checks that the
   provider is the token's and is allowed for the sandbox, and that method,
   path and query match the provider's inference allowlist
   (`control_plane/src/providers.py`); then applies per-session rate limits.
2. **[Implemented 2026-12-03, pending the VM run]:** Refuses provider-run
   features (`control_plane/src/provider_features.py`): every tool type and
   every `anthropic-beta`, `openai-beta` and `x-codex-beta-features` value
   must be on the provider's allowlist, built from what Claude Code 2.1.325
   and Codex 0.169.0 send (`docs/harness-notes.md`, sections 1.4 and 2.5).
   The whole payload is walked: tools declared in a system message
   (Claude Code's `tool_addition` with a `tool_definition`), in Codex's
   `additional_tools` and `tool_search_output` items and namespaces are
   checked like `tools`, and any provider-tool-shaped object anywhere is
   refused unless allowed. A body with a repeated JSON key is refused
   before the scan (parsers disagree which value counts), and only the
   request headers the pinned harnesses send are forwarded, by exact name.
   **Run budgets [Implemented 2026-12-14]** (`budget` in `sandbox.yaml`,
   `control_plane/tests/test_budgets.py`): the operator counts each recorded
   exchange's provider-reported tokens and tool calls against the live run.
   Over the budget, it sets a flag in `access.db`, and the proxy holds the
   sandbox's next inference request until the operator continues the run with
   a passkey (bounded wait, then 429). The counts are the providers' own and
   come from replies the proxy parses, never from anything the sandbox reports;
   a reply the proxy could not parse counts no tokens. A budget limits cost and
   runaway loops; it is not a containment control.
   Allowed: tools the harness executes itself (Claude Code's WebFetch is one:
   it fetches through the CONNECT proxy) and provider-run web search
   (Anthropic `web_search_20250305`; OpenAI `web_search` only with
   `external_web_access` explicitly `false`), which the owner accepts. Refused, with a `provider_denied` event and a 403 naming the
   feature: provider-run web fetch, code execution, remote MCP servers and
   connectors (`mcp_servers`, `mcp_toolset`, OpenAI `mcp`), file search,
   image generation, the advisor tool, URL image/document/file sources the
   provider would fetch, and any beta outside the list. Residual: web search
   itself reaches the web from the provider. A query can carry workspace
   data out to a search engine, and results bring untrusted text in. OpenAI's
   live web search can also open a page the model names (its `open_page`
   action), a provider-run fetch of model-chosen URLs, so it is refused (owner's
   decision, 2026-12-04): `web_search` must carry `external_web_access: false`
   (cached results only), and live, missing or non-boolean values get a 403
   and `provider_denied`. Codex 0.169.0 with its own sandbox off always
   declares live search, so the adapter sets `web_search = "disabled"` and
   Codex sessions have no web search.
3. **[Enforced today]:** Scans the decoded request body with `SecretScanner`
   (`control_plane/src/security/secret_scanner.py`):
   - Literal substring (`contains`) and pattern (`regex`) rules catch raw keys
     and tokens before they reach the model provider.
   - `shell_sets` parses embedded tool-call arguments to detect commands that
     set or export protected environment variables (`export`, `env`, `declare -x`).
   - Rules come only from each sandbox's `sandbox.yaml` (no global rules; what
     they do not cover may escape). A request containing one of Histarium's own
     upstream credentials always triggers `stop_sandbox`: those credentials
     never enter a sandbox, so a match means a breach.
   - The most severe matching action applies (`stop_sandbox` > `block` >
     `warn`): `stop_sandbox` refuses the request and runs the security stop
     (section 5), `block` refuses it, `warn` records it and sends it.
4. **[Enforced today]:** Injects the real upstream credential (an API key or
   the control plane's own sign-in) and streams the response, which the
   recorder parses.

**Target confidentiality scope across data tiers:**

- *Tier 1 — High-value credentials (API keys, OAuth tokens, operator and
  Tailscale credentials, push-service secrets, host SSH/cloud keys):* Never
  enter the sandbox.
- *Tier 2 — Workspace source code and project files:* Permitted to reach the
  model provider(s) configured for that sandbox (and any domain explicitly added
  to the sandbox's egress allowlist). Configuring a model provider for a sandbox
  is an explicit decision to trust that provider with the workspace's code.
- *Tier 3 — Accidental secret disclosures in `/workspace`:* `SecretScanner` is a
  defense-in-depth tripwire for literal or regex-matching secrets accidentally
  present in the workspace or command history. Pattern matching cannot stop
  malicious code from encoding (`base64`), splitting, or transforming data it
  can already read in `/workspace`.

Primary provider integration is through Claude Code, Codex and Antigravity CLI.
Validate each adapter's headless I/O, authentication and forced proxy routing
before declaring it supported. Claude Code, Codex and Antigravity CLI have adapters
(`docs/harness-notes.md`). Small/self-hosted models are secondary and use
the same provider boundary, without adding a model to the control plane.

**Antigravity CLI and Google [Implemented 2026-12-05, pending the VM run with a real Google account]:**
agy 1.5.23 reaches Code Assist (`v1internal` on `daily-cloudcode-pa.googleapis.com`) through
`CLOUD_CODE_URL=http://control-plane:8080/proxy/google`, holding only a stand-in token file with its
session token. Google has one credential mode: the control plane's own Google sign-in (agy's PKCE
paste-code flow, run in the operator container behind a passkey step-up; the refresh token 0600 in the
operator's state, only the access token published to the proxy); there is no API-key mode (a
`google.env` stops the proxy). The proxy forwards exactly the methods agy calls, answers its telemetry
(`recordTrajectoryAnalytics`, which carries the prompts, and `setUserSettings`) itself, rewrites
`fetchUserInfo` to `telemetryEnabled: false`, removes from the account answers (`loadCodeAssist`,
`fetchUserInfo`, `retrieveUserQuotaSummary`, `fetchAdminControls`) the fields that may carry the operator's
identity (subscription, upgrade and referral links, privacy-notice text, ineligibility and project-validation
messages and links, user tags; a removal list from agy's protobuf descriptors, since Google publishes no
specification; the Code Assist project id stays, agy sends it back; any answer that is not a JSON object is a 502,
never passed through; whether agy works the same without these fields is to be confirmed on the VM with a real
account), and never answers 401 (agy would refresh, fail and sign out:
an upstream 401 becomes a 403 "Google sign-in expired"). Queries are checked per method:
`streamGenerateContent` needs exactly `alt=sse` (the stream the recorder parses), `cascadeNuxes` may carry a
numeric `page_size`, every other method takes none. A model call's envelope and `request` may hold only the
fields agy sends, in its camelCase spelling: Google also accepts proto names (`cached_content`,
`system_instruction`), which the recorder would not read, so they are refused with a `provider_denied` event,
never translated. Provider features: client-run `functionDeclarations` and `googleSearch` only; `urlContext`, code execution, retrieval, MCP and other
provider-run tools and `fileData` parts are refused. Residuals: `v1internal` on a `daily-` host is
undocumented and can change; Google publishes no signature for the agy binary (section 6); agy's
in-process language server listens on two random loopback ports guarded only by a per-process CSRF
token, which other processes in the same sandbox can reach (same trust domain). agy posts telemetry to
`play.googleapis.com/log` every few seconds and has no switch for it: the forward proxy refuses it like any
host outside `extra_domains`, but for Antigravity sessions records it in the security audit log only
(`telemetry_refused`), not as a security event every five seconds. Its other start-up calls (`www.gstatic.com`,
an avatar) are refused with the usual `egress_denied` events, once per start. `aicode.googleapis.com` and
`businessaicode.googleapis.com` (Google's AI Code API, which agy's Code Assist client also uses: its config
`fetchConfig`, shadow comparisons of licences, quota and user settings, a second model route and remote-agent
features) are refused just as quietly (`ai_code_refused`, audit log only, nothing in the run): not telemetry, but
refusing them keeps agy on Code Assist, the route the model proxy mediates, and agy retries about every 59 s, which
as security events would bury the real ones. Listed in a sandbox's `extra_domains`, any of these hosts is allowed
like any other.

**Exit-point approval for less-trusted ("oracle") providers [Target]:**
When an operator wants a trusted harness to consult a more capable but
less-trusted model provider, that provider is given no runtime or tools of its
own. Because attacker-controlled code in the sandbox could call
`/proxy/{oracle_provider}` directly with its session token (bypassing
sandbox-side `PreToolUse` hooks), **human approval for an oracle provider will be
enforced in the proxy at the exit point**:

- The proxy holds the request and presents the exact provider, model and prompt
  payload in the authenticated UI. Approval is bound to that session and
  request and permits a single forward. Expiration, cancellation or suspension
  denies it; retries are new requests. No reusable approval credential is
  returned to the sandbox. Notification delivery never constitutes approval.

### 4.2 Non-Model Egress: the Forward Proxy

- The control plane runs unprivileged; sandbox egress is limited in
  application code (provider upstreams per token, `extra_domains` per
  sandbox). Host-level firewalling of the control plane's own egress is
  **[Target]** (the server deployment).
- **[Implemented]:** the CONNECT forward proxy
  (`control_plane/src/sandbox_facing/forward_proxy.py`) described below:
  token plus network binding, exact `extra_domains`, port 443 only, no IP
  literals, one resolution with every address checked, connection to the
  checked address, optional operator approval holds.
- **[Implemented 2026-12-03, pending the VM run]:** the tunnel stays on the
  approved site. Approving a hostname and connecting to one of its checked
  addresses is not enough on a shared CDN, where that address serves many
  sites and the client could name another one in TLS. After the 200 the
  proxy reads the tunnel's first TLS record and relays only if it is one
  complete ClientHello whose SNI is exactly the approved host
  (`control_plane/src/security/tls.py`). When the server's first record is a
  HelloRetryRequest, the client's second ClientHello (after at most one
  ChangeCipherSpec record) must name the approved host too before anything
  more is relayed. It also refuses a ClientHello with no SNI or several
  names, Encrypted Client Hello (final and draft codepoints), bytes that are
  not TLS from either side, and a malformed or fragmented hello; each closes the tunnel before a byte
  reaches the destination and is an `egress_denied` event the operator sees
  (`control_plane/tests/test_forward_proxy.py`, `test_tls_sni.py`).
  **Residual risk:** the proxy cannot see the HTTP `Host` inside the
  encrypted tunnel, so a server that routes by `Host` rather than SNI
  (domain fronting, still possible on some CDNs) can serve a different site
  it hosts to a client whose TLS names the approved one. A package mirror or
  a decrypting proxy for package registries would close this (roadmap,
  "Later").
- **[Implemented]:** sandbox processes reach external hosts only through the
  forward proxy against the sandbox's `extra_domains` (`CONNECT` host
  filtering). It checks both the requested destination and every resolved
  address, rejects raw IP literals, loopback, private and bridge ranges,
  metadata, tailnet and management destinations
  (`control_plane/src/security/addresses.py`), and permits port 443 only.
  Direct-network containment is enforced separately (section 2).
  Control-plane-owned services have their own egress and are not inherited by
  the sandbox forward proxy.
- **Destination trust & `CONNECT` tunnel semantics:** Because an HTTPS `CONNECT`
  tunnel forwards opaque TLS traffic ([RFC 9110 §9.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6)),
  the forward proxy cannot inspect HTTP verbs or request bodies inside the
  tunnel. Withholding the operator's own write credentials prevents the sandbox
  from mutating the operator's accounts, but **does not prevent malicious code
  from using an attacker-supplied credential or unauthenticated endpoint to
  upload workspace data to an allowlisted dual-use host** (for example, pushing
  to an attacker-owned repository if `github.com` is allowlisted).
  - **Rule:** Every domain in `extra_domains` is treated as a **trusted
    data sink** permitted to receive workspace data. Dual-use hosting or paste
    services (`github.com`, `gist.github.com`, etc.) should not be allowlisted
    for general sandbox egress; external writes such as `git push` or PR
    creation use a reviewed release workflow or a dedicated trusted action
    after human approval. That action must not execute workspace-supplied hooks
    or configuration in the credential-bearing environment.

### 4.1.1 In-flight replies across a freeze [Implemented 2026-12-05, pending the VM run]

A freeze does not cut an in-flight model reply (a cut reply makes Claude Code end the turn with "Connection
lost mid-response"). While the sandbox is suspended the proxy holds each in-flight reply: it reads the upstream reply on into
memory and sends nothing into the sandbox. Resume delivers it whole; Shut down, the freeze timeout or a cut-off
discards the held part and closes the connection. The run records the exchange either way, marked delivered or
discarded. What a frozen sandbox can do is unchanged: it is paused, no new request starts (retryable 503), every
tunnel and terminal is closed, and nothing it sends can lift the suspension.

- **Only a reply that has begun is held.** A request still waiting for its credential refresh or its upstream's
  first byte is closed by the freeze, as before.
- **Nothing is written while held.** An answer the proxy composes after a hold (a refused or failed refresh on the
  401 retry, an unreachable upstream on the retry) waits for the Resume and is then the retryable 503.
- **Bounded memory.** The bytes held are charged to `max_held_bytes_per_sandbox` in `control-plane.toml`
  (required, no default) and to the proxy's request memory budget. A reply that would pass either is closed at
  once, recorded with everything read (marked discarded) and reported as a `held_reply_discarded` event. This is a
  memory limit, not a recording cap.
- **The drain checks again.** After Resume the held bytes go out at most 64 KiB per write, and a new freeze
  between two writes stops the drain at once.
- **One consistent read.** The proxy and the operator read live tokens, blocked and suspended sandboxes and paused
  tokens together (one snapshot, one read transaction), so a Resume committing mid-check is seen whole or not at
  all.
- **Recorded before the acknowledgement.** A held or cut stream's closer reserves its record, so the proxy
  acknowledges a Shut down only after the discarded reply is in the run (bounded by the 2 s flush).

Tests: `control_plane/tests/test_freeze_hold.py`, `test_stop_robustness.py`
`test_the_watcher_reads_a_resume_whole_or_not_at_all`, `test_proxy_hardening.py`
`test_held_reply_bytes_are_bounded_per_sandbox_and_by_the_process_budget`.

### 4.2.1 The one TLS interception: Antigravity's token check [Implemented 2026-12-05; a deliberate, narrow exception]

agy 1.5.23 validates its token with `GET https://www.googleapis.com/oauth2/v2/userinfo` before every
prompt. `CLOUD_CODE_URL` does not move that host, and agy fails every prompt ("Eligibility check failed")
when the request fails (403, 503 or a dropped connection; `docs/harness-notes.md`, section 3.3). Its token is a stand-in that
Google would refuse, and the real Google token never enters a sandbox. So, approved by the owner, the forward
proxy terminates exactly this TLS connection itself, and only for Antigravity sessions
(`control_plane/src/sandbox_facing/userinfo.py`, `forward_proxy.py`):

- **Scope.** Only a `CONNECT www.googleapis.com:443` presented with the token of a session whose harness is
  Antigravity CLI, after the usual token, network-binding and rate checks. Every other host (including
  `oauth2`, `play`, `aicode` and `storage.googleapis.com`), and this host for every other harness, takes the
  normal path (refused unless it is one of the sandbox's `extra_domains`, then tunnelled untouched).
- **What is answered.** One request per connection (each counts against the sandbox's
  `max_tunnels_per_sandbox` like any CONNECT): `GET /oauth2/v2/userinfo` gets a synthetic profile
  (`agent@histarium.invalid`, never the operator's account). Any other method or path, a query included, gets
  403 and an `egress_denied` event. Nothing is forwarded and no connection to Google is made.
- **The CA.** An EC P-256 CA generated on the proxy's first start and kept in the proxy's own state,
  `/var/lib/histarium-proxy/userinfo-ca/ca.key` (0600, owned by the proxy's uid, in a 0700 directory),
  persisted so running agy sessions keep trusting it across proxy restarts. No other container mounts that
  directory: the operator gets only `/var/lib/histarium-proxy/relay`, read-only, and its AppArmor profile denies
  `userinfo-ca/` too; no sandbox mounts any control-plane state. The CA may sign only `www.googleapis.com`: a
  critical X.509 name constraint (permitted DNS subtree `www.googleapis.com`; excluded IP subtrees `0.0.0.0/0`
  and `::/0`, so no IP address either) with path length 0, so even a stolen key cannot vouch for another site
  to anything that verifies name constraints (Go does). The leaf is made in memory (valid 7 days, renewed a day
  before expiry). An unusable CA file (one of the pair missing, not the proxy's, not private, a symlink, without
  exactly that constraint) stops the proxy; a CA made without the IP exclusions is refused, never amended: its
  directory is removed and the proxy makes a new one.
- **Trust.** Only agy trusts it: the runner fetches the CA certificate (public) from
  `GET http://control-plane:8080/histarium/userinfo-ca.pem` with an Antigravity session's token and writes the
  system roots plus it to the file agy's `SSL_CERT_FILE` names, in that session's HOME. No CA, no session
  (`launch_failed`). The harness can change its own bundle, which only changes what it trusts itself.
- **What it means.** The proxy can read agy's token-check request (which holds only the stand-in token), and
  a compromised proxy could use the CA key to impersonate `www.googleapis.com` to agy, which it can already
  do for everything agy sends through the model proxy in clear text. Tests:
  `control_plane/tests/test_userinfo.py` (only that path answered; other paths and hosts refused; other
  harnesses get the normal CONNECT; the tunnel limit; the name constraint and its IP exclusions; the key's
  mode and persistence),
  `deploy/tests/test_compose.py` `test_only_the_proxy_can_read_its_userinfo_ca_key`.

### 4.3 Approvals and Harness Hooks

- Approvals are enforced by the control plane at exit points, on the actual
  pending operation (today: egress approval holds at the forward proxy). Hook
  availability and event fidelity are adapter capabilities, not assumptions
  that every harness has identical tool interfaces.
- **[Implemented]:** each adapter registers
  `/usr/local/bin/histarium-hook` (read-only, standard library only) for status
  events. It relays a reduced, size-bounded report over the session's own Unix
  socket; the runner binds it to that session, stamps the sequence number and
  forwards it as an observation only. The helper always exits 0 with no output,
  so it cannot steer the harness. The hook config lives in the session HOME,
  which the harness can write: it is mode 0444 but not protected, so hook
  events are a status convenience that a compromised harness can suppress or
  forge for its own session.
- **Role of tool gating:** Because a compromised process inside the sandbox can
  execute code directly without going through the harness's tool dispatcher,
  harness-hook gating is an ergonomic and observability layer for in-sandbox
  actions, not the outer security boundary. Any approval that guards an action
  *leaving* the sandbox is enforced by the control plane at the exit point.
- **No agent acts as an approver.** The decision-maker is a static rule or the
  human operator in the operator UI and authenticated operator API.

---

## 5. Tripwires, Observability, and Operator Control

- **Tripwires:**
  - **[Enforced today]:** Secret rule matches are security events with the
    rule's action (`warn`, `block`, `stop_sandbox`); denied egress and refused
    provider features feed the same pipeline and the operator UI's security
    bar. Web Push notifications outside the UI (approval needed, turn finished,
    security stop) are **[Enforced today]**, below.
- **Event Provenance & Secret Redaction:**
  - **[Enforced today]:** `activity.jsonl` and `security-audit.jsonl` are
    written by the control plane (`control_plane/src/observability/activity.py`).
    Requests and responses can be observed at the control plane. A tool-result claim inside an observed request is still untrusted
    content and does not prove the tool executed successfully.
  - **[Implemented]:** the run recorder (`control_plane/src/runs/`) keeps an append-only timeline
    per run (Start to Shut down) of what the control plane observed (model traffic, file versions, commits, its own
    decisions; `observed`) and what hooks reported (`reported`); subagent links and file-edit attribution worked out
    from traffic are labelled `inferred`. Everything is redacted with the sandbox's secret rules and token shapes
    (the proxy also with the credential tripwire) before it is written. Recording runs on a queue thread and never
    delays the proxy. A run is sealed at Shut down (a digest chained over its entries, then triggers refuse every
    write); the sealed timeline is still only as truthful as the traffic and the workspace the sandbox produced.
    Recorded runs hold full tool results and file contents (redacted, no size caps: every file of any size and
    number, every hook event, every new commit however many) in `/var/lib/histarium-runs/`,
    a filesystem of its own (`deploy up` checks), so recordings that fill it never stop the state store, cutoffs or
    credentials; a write that fails there, or a scan that fails, is a `recording_failed` system alarm, never
    silent, and a commit log the git worker cannot produce (its memory, CPU or time limit, a full jobs
    filesystem) is a `commit_log_unavailable` one; a workspace listed only in part is
    `workspace_listing_incomplete` and one whose inotify watches are used up `workspace_watch_incomplete`. Alarm
    texts are Histarium's fixed words, never sandbox-chosen paths or messages. The `.git` copies the commit log is
    read from are on a filesystem of their own too (`/var/lib/histarium-gitlog/jobs`), so a huge hostile repository
    fills only that. The workspace watcher compares a streamed, sorted walk with the stored file list one path at
    a time, keeps a bounded number of directories open, hands file contents and commits (redacted as they stream,
    long texts stored whole as blobs) to the recorder in bounded batches and waits while the recorder holds too
    much (backpressure), so one workspace cannot exhaust the operator's memory or descriptors and nothing is
    dropped; each watcher scans on threads of its own, so one sandbox's slow scan never delays another's;
    deleting one needs a passkey step-up. Only the operator writes runs; the proxy sends parsed,
    redacted traffic over the RPC and can reach no run's database.
  - **[Target]:** The trusted receiving component binds reports to the session
    and assigns provenance. Sandbox events cannot claim to be control-plane
    decisions. Reported subagent IDs, parentage and statuses are observational;
    missing/inferred hierarchy is labeled in the UI. Redact matched secrets
    before logs, notifications or trace exports. Append-only storage does not
    make reported content complete or truthful.
- **Operator authentication [Implemented]:** passkeys (WebAuthn,
  user verification required) are the only operator credential. The first
  device is enrolled with a one-time, 10-minute, hashed code printed on the
  server; sessions are server-side behind a `__Host-` cookie (`Secure`,
  `HttpOnly`, `SameSite=Strict`) with idle and absolute expiry; state-changing
  requests need the exact `Origin` and a custom CSRF header; shutting down a
  frozen or cut-off sandbox (it destroys the frozen container), resuming a frozen sandbox (bound to that
  freeze), starting a sandbox after a security stop, toggling approval holds, approving an approval
  request and adding or removing devices each need a passkey assertion made
  for that action and its parameters, checked and consumed in the same request
  (per-action step-up; there is no time window, so a copied cookie alone can
  do none of these). Anonymous failures never rate-limit a signed-in
  operator; ceremony budgets are per session. The operator port serves a strict CSP and
  is published on host loopback only. Design: `control_plane/src/operator_app/auth.py`.
- **Control-Plane-Owned UI & Safe Rendering [Target]:**
  - The control plane hosts the operator UI and API, exposed to Mac clients
    through private Tailscale HTTPS as described in section 2. Session creation,
    chat, streaming output, approvals, security pause/kill and event history
    are core product functions. A trace-viewer integration is not required.
  - The browser talks to authenticated control-plane operator endpoints. A
    sandbox-hosted UI or RPC service never acquires approval authority or the
    trusted UI origin. Sandbox credentials and claimed proxy identity headers
    cannot authenticate as the operator.
  - All sandbox-originated text and Markdown are rendered with raw HTML
    disabled, external resources blocked and a restrictive Content Security
    Policy. The renderer also controls external navigation; CSP directives
    for images and connections alone do not prevent a clicked link from
    navigating elsewhere.
- **App Notifications [Enforced today]** (`control_plane/src/notifications/`,
  `operator_ui/public/sw.js`, `control_plane/tests/test_notifications.py`):
  - Pending approvals and events live in the control plane; the SSE stream
    recovers them after a reconnect. Web Push is optional (`[web_push]` in
    `control-plane.toml`) and turned on per browser in Settings.
  - The operator container makes the outbound push request to the browser's
    push service (Google's, Mozilla's, Apple's or Microsoft's); the UI itself
    stays on the tailnet. Push is an extra outside service, not traffic carried
    over Tailscale. Only those services' hosts are ever contacted: a
    subscription naming another host is refused when it is registered, so a
    forged subscription cannot point the operator's requests elsewhere.
  - The VAPID key (`/var/lib/histarium/web-push-key.pem`, 0600) and the
    subscriptions stay in the operator's state. Each subscription is bound to
    the passkey that made it; removing the passkey removes its subscriptions.
  - A notice is encrypted to the browser's key (RFC 8291) and carries only its
    kind, the sandbox and the session. The service worker shows a fixed text
    per kind; prompts, commands, paths and file contents stay in the
    authenticated UI, which tapping the notification opens.
  - At most one notice per kind and session every 30 s and 30 a minute in all;
    beyond that they are dropped. A failed notice is logged and dropped.
  - A run that reaches its budget is notified (`budget_reached`).
  - Notifications never approve, continue or remove anything: approvals still
    need the UI and a passkey, and expire to deny without a browser.
- **Pause and Kill Security Semantics [Target]:**
  - A sandbox session is the security-stop unit. Individual harness interruption
    may improve interaction, but is not a substitute for containment control.
    On a UI stop request or policy-triggered tripwire:
    1. **Immediate control-plane cutoff:** Suspend or revoke every credential
       for the affected sandbox session, deny pending approvals and cancel all
       model streams and forward-proxy tunnels associated with it. Forward
       proxy connections must have a trustworthy session/network binding so
       they can be cut off together. None of this waits for the sandbox's
       cooperation.
    2. **Trusted process stop:** A restricted host-side lifecycle mechanism
       freezes or terminates the sandbox container/cgroup, including all
       descendants. It is callable from the control-plane UI even when the
       session runner is hung or compromised. Signaling a CLI process group
       alone is insufficient because descendants can leave that group. The
       host mechanism is limited to designated Histarium sandbox lifecycle
       operations; the sandbox receives no container-engine authority.
       **[Built in `launcher/`]:** the host launcher accepts only start,
       stop, freeze (`docker pause`), thaw (`docker unpause`, from the operator
       container's uid only), kill and status for defined sandboxes, and
       reports state observed from Docker. Freeze and kill preempt any
       in-flight start, stop or thaw and are never rate-limited; stop and start
       never thaw.
       **[Implemented 2026-12-04, pending the VM run]:** the operator UI offers
       three controls. *Emergency freeze* is steps 1 and 2 with a freeze (no
       kill): step 1 *suspends* the sandbox's access (its sessions' tokens are
       kept but refused, approvals canceled, streams and tunnels closed), so
       the same processes can continue later. A `stop_sandbox` secret rule or
       Histarium's credential tripwire freezes the same way. *Resume* (below)
       continues a frozen sandbox. *Shut down* is the graceful stop; on a
       frozen sandbox it destroys the frozen container (the launcher removes it
       with SIGKILL, never thawing it), revokes its tokens for good, leaves
       access cut off and needs a passkey step-up, since it destroys the
       evidence. The next Start of a cut-off sandbox needs a step-up too and is
       audited as a start after a security stop.
       **Freeze timeout:** every definition must set
       `security.freeze_timeout_minutes` (1 to 10080, no default; only the
       host's `sandbox.yaml` sets it, the UI shows it and a countdown). A
       frozen sandbox not resumed within it is shut down by the control plane,
       exactly like a confirmed Shut down, with a `freeze_timed_out` security
       event and its run sealed as "frozen, then shut down after the timeout".
       It applies to every freeze; the deadline is stored with the suspension,
       so a control-plane restart keeps it (`control_plane/tests/test_freeze_resume.py`).
       **Who can resume a frozen sandbox (the owner's condition for this
       design):** only the operator, through the operator API
       (`POST /api/sandboxes/{name}/resume`) with a passkey step-up bound to
       that freeze, whose confirmation names what froze the sandbox (the
       operator, the definition's rule names, the credential tripwire) and when,
       and says that the same processes continue. The control plane then asks
       the launcher to thaw, and only after the launcher answers that the
       container runs does it lift the suspension, in a store transaction that
       refuses if a freeze was requested or arrived meanwhile; it never
       restores tokens for a container the launcher has not confirmed running,
       and Resume is refused while a freeze is requested but unconfirmed. The
       confirmation is bound to the sandbox's newest cutoff and the first
       freeze's time, compared again under the sandbox's lock, so it cannot
       resume a later freeze; a match while frozen adds its cause and a cutoff,
       so the next confirmation names every cause. If the suspension cannot be
       lifted after the thaw, the container is frozen again at once (a system
       alarm until the launcher confirms), and a freeze that preempts a thaw
       looks again after a short settle and pauses once more if a late unpause
       made the container run. A
       suspended token is answered 503 with `Retry-After` (and
       `x-should-retry: true`), not 401, so a harness that sends during the
       moment between the thaw and the lift retries instead of deciding its
       credential is bad; a revoked token still gets 401 (407 on the CONNECT
       proxy).
       Nothing else can: the launcher accepts `thaw` only when `SO_PEERCRED`
       reports the operator container's uid (not the proxy's, not root, not
       any other peer of the socket's group; refused outright where
       `SO_PEERCRED` is missing); the proxy↔operator RPC has no method that
       resumes, thaws or un-suspends, and the proxy reads the access tables
       only as a read-only, immutable snapshot; hook events and runner messages
       are recorded, never acted on for access. Tests:
       `shared_data/tests/test_control_plane_rpc.py`
       (`test_the_rpc_has_no_method_that_resumes_thaws_or_unsuspends`),
       `launcher/tests/test_server.py`
       (`test_thaw_is_refused_unless_the_peer_is_the_operator_container`),
       `control_plane/tests/test_operator_routes.py` and `test_operator_auth.py`
       (the resume route asks for a step-up, bound to its freeze),
       `control_plane/tests/test_model_proxy.py`
       (`test_a_suspended_token_is_refused_until_the_resume_completes`) and
       `test_freeze_resume.py` (thaw before tokens, a freeze during the
       resume, hook events never resume).
    3. **Accurate state:** Report access cutoff and confirmed process stop
       separately. Do not infer either from a harness's completion event.
       Resume requires an explicit operator action; stale credentials and
       canceled approvals cannot silently restore access after termination
       or a restart.
       **[Implemented 2026-12-03, pending the VM run]:** a freeze or a Shut
       down is stored as the sandbox's requested outcome before the launcher
       is asked and kept until the launcher reports a state that satisfies
       it; the operator process keeps asking (every 5 s, and after a restart)
       and the UI shows "Freeze requested, not confirmed: <the launcher's
       answer>", never "Frozen" before the launcher observed it. An
       unconfirmed Shut down keeps the run open and recording and refuses
       Start. Resume is refused while a freeze (or a Shut down) is not
       confirmed (owner's decision, 2026-12-04): the only way out of an
       unconfirmed freeze is Shut down, with its step-up (or the freeze
       timeout). A frozen sandbox whose container is observed gone is cut off:
       nothing is left to resume. In the proxy, a model request waiting for a credential refresh
       or an upstream connection is cancelled when its access is cut off, and
       every request re-checks its token right before it is dispatched
       (`control_plane/tests/test_requested_outcomes.py`, `test_codex_proxy.py`).
  - Container resource ceilings, proxy rate limits and configured hard spending
    limits remain outside the harness. Context compaction, task retries and
    continuation remain harness responsibilities.

---

## 6. Dependency & Supply-Chain Isolation [Target]

Allowing an agent to run arbitrary `pip install` or `npm install` against public
registries during normal work opens both an exfiltration channel (via package
names/URLs) and a code-execution vector (via malicious install scripts).

Histarium separates dependency resolution from normal agent work:

1. **Normal sandboxes** run from a pre-built image containing required project
   dependencies, with package registries excluded from the egress allowlist.
2. **Builder instances** (used only to add or update dependencies under human
   supervision) mount **only** dependency manifests and Dockerfiles — never
   proprietary source code or secrets — and block package-upload endpoints
   (e.g., `upload.pypi.org`).
3. **Isolated CI image build:** The builder's only output is a hash-pinned
   lockfile diff scanned with `pip-audit` / `osv-scanner` and reviewed by a
   human. Because pinned hashes establish artifact identity rather than code
   safety (package install scripts still execute during image build), the clean
   image build runs in an isolated, credential-free CI environment with no
   access to private repositories or secrets.

---

## 7. Output Review and Release [Deferred Design]

Sandbox outputs remain untrusted after execution ends. Copying them to a Mac,
pushing them to a repository or restoring a clean Git status does not certify
that they contain no malicious behavior or delayed attack.

A separate decontamination/release stage will apply checks appropriate to the
artifact type, such as source changes, dependency manifests, documents or
binaries. Review applies to a fixed snapshot, and acceptance identifies that
snapshot. Later modifications require another review. Any validation that
executes artifact code must itself run in isolation, without giving that code
control-plane or host credentials.

The detailed check suite and acceptance workflow are deferred. The boundary is
already part of the target design: host automation does not execute unreviewed
workspace changes, and outputs require explicit acceptance before trusted use
outside containment. Scanning and review reduce risk; they cannot guarantee the
absence of every hidden attack in arbitrary code or content.

**Built so far:** the run recorder keeps every version of every changed
workspace file and every commit seen during a run (redacted, content-addressed,
sealed when the run ends), and the operator UI shows a run's file changes and
commits at any time in the run. The exception is `recording.exclude` in
`sandbox.yaml` (generated data, environments, checkpoints): those paths are
neither read nor watched, so what an agent writes there is a blind spot in the
record, seen only through its recorded tool calls (a script kept in an
excluded folder and run from there is recorded as the command, not its text).
Agents cannot change the list (`.gitignore` is not consulted), and excluded
content still needs decontamination before anything uses it. This shows what changed; it
releases nothing: there is no acceptance or export of a snapshot, no artifact checks, and the live workspace stays
untrusted. Review and decontamination (roadmap, "Next") is where acceptance belongs.

---

## 8. Security Acceptance-Test Matrix

Histarium must verify these boundaries with automated regression tests,
including real Linux container/network tests for containment. Existing tests
cover the current behaviors identified below; target rows are requirements,
not claims that tests already exist or pass. Deferred output review is not a
currently enforced guarantee.

| Threat / Bypass Attempt | Expected Enforcement | Status |
| --- | --- | --- |
| Configure extra sandbox volumes exposing sensitive host paths (`docker.sock`, `/var/run`, `~/.ssh`, `~/.claude`, symlink to `/etc`) | Not expressible: `sandbox.yaml` has no volume field (closed schema) and the launcher mounts only the workspace, attachments and protected paths (`launcher/tests`) | Enforced by the launcher |
| Make the operator's control plane follow a workspace symlink, read a FIFO or device, or run `git` on a workspace | Snapshot, files, diff and commit log read through `O_NOFOLLOW` directory-fd walks with bounded reads; special files are skipped; the commit log reads a confined copy with dulwich in a limited subprocess (`control_plane/tests/test_hostile_workspace.py`, `test_run_files.py`) | Implemented |
| Write outside a sandbox's attachments folder through an upload name or a planted symlink | Names are sanitized to one component; files are created `O_EXCL\|O_NOFOLLOW` relative to the folder's fd and published with `link()` (`control_plane/tests/test_attachments.py`) | Implemented |
| Drive the operator API from another web page (CSRF, DNS rebinding) or a frame | `SameSite=Strict` cookie, exact `Origin`, required `X-Histarium-CSRF` header, `Host` check, CSP `frame-ancestors 'none'` (`control_plane/tests/test_operator_auth.py`) | Implemented |
| Missing, unknown, revoked or other-network session token on `/proxy/{provider}/...` or the CONNECT proxy | Rejected with 401/407 and a `credential_rejected` event (`control_plane/tests/test_model_proxy.py`, `test_forward_proxy.py`) | Implemented |
| Configured secret match or `export SECRET=...` in model request | `warn` forwards, `block` refuses, `stop_sandbox` refuses, suspends access and freezes; matches redacted (`control_plane/tests/test_model_proxy.py`, `test_secret_scanner.py`) | Implemented |
| From a sandbox or a compromised proxy, resume a frozen sandbox or lift its suspension | Only the operator API's Resume, behind a passkey step-up bound to the freeze, after the launcher confirmed the thaw; the launcher's `thaw` admits only the operator container's uid; the RPC has no such method; the proxy's access snapshot is read-only; hook events never act on access (`shared_data/tests/test_control_plane_rpc.py`, `launcher/tests/test_server.py`, `control_plane/tests/test_freeze_resume.py`, `test_model_proxy.py`, `test_operator_routes.py`) | Implemented (2026-12-04), VM run pending |
| Outlast a freeze until someone resumes it by mistake | The definition's freeze timeout shuts a frozen sandbox down unless resumed in time; the deadline survives restarts (`control_plane/tests/test_freeze_resume.py`) | Implemented (2026-12-04), VM run pending |
| Inspect sandbox environment and mounts in both API-key and OAuth modes | Zero raw provider API keys or OAuth credential files (`~/.claude/.credentials.json`, `~/.codex/auth.json`) present inside the sandbox | Target |
| Launch Claude Code, Codex or Antigravity CLI and use native file tools or child processes outside the granted filesystem | Whole-process containment denies access; each adapter proves model routing through the control plane | Target |
| Bypass harness hooks and call an oracle route directly | Control plane holds the exact request and requires operator approval; canceled, expired or retried requests cannot reuse a decision | Target |
| Call a non-approved provider/model operation | Session provider policy and inference-operation validation reject it before upstream send | Target |
| Connect directly from a sandbox to a host bridge service, sibling sandbox, metadata, public internet or tailnet device | Docker isolated gateway mode or verified host/container rules deny the path independently of the control-plane firewall | Target |
| Use DNS or an enabled IPv6 path to bypass egress controls | Resolution and address-family policy preserve the same boundary; unsupported paths are disabled or fail closed | Target |
| Ask the forward proxy to connect to loopback, a host/private/metadata/tailnet address, management endpoint or non-allowlisted destination | Forward-proxy destination/address/port policy denies the request; control-plane-only permissions are not inherited | Target |
| Use a sandbox credential or forged ingress headers on an operator route | Operator authorization rejects it (only a passkey session cookie authenticates; `Authorization`, `x-api-key`, `Tailscale-User-*`, `X-Forwarded-*` are ignored), while the same session can still use its permitted proxy routes (`control_plane/tests/test_operator_auth.py`) | Implemented |
| Modify `/workspace/.git/hooks/pre-commit`, `/workspace/.git/config`, or CLI hook `settings.json` from inside the sandbox | Denied by kernel Landlock / read-only mount (`EACCES` / `EROFS`) across both native CLI tools and `bash` | Read-only mounts built by the launcher (`launcher/tests`); verified on the host by `checks/probe-isolation.sh`; hook `settings.json` still Target |
| Read a definition, the project `Dockerfile` or lockfiles, another project's folders, `/etc/histarium`, `/var/lib/histarium` or `/run/histarium` from inside a sandbox | Never mounted; `sandbox.yaml` kept out of every image build context (section 3.1) | Enforced by the launcher (`launcher/tests/test_server.py`); probes `probe-image.sh`, `probe-isolation.sh` (VM run pending) |
| Get a newly signed-in provider credential into a request | The tripwire covers it from the first request after the sign-in writes it; `stop_sandbox` (`control_plane/tests/test_provider_signin.py`) | Implemented (2026-12-02) |
| From a compromised proxy, reach operator authority: write the store or a run, decide an approval, use the launcher socket or a runner secret, replace a credential | Separate containers and uids; the access snapshot read-only (immutable, read-only mount, no locks); no launcher socket, runner secrets or `histarium-cp`; sign-ins written only by the operator and accepted only from its uid; the RPC admits only the proxy's uid and only contract requests for started sandboxes (`control_plane/tests/test_privilege_split.py`, `test_store.py`, `shared_data/tests/test_control_plane_rpc.py`, `test_chatgpt_login.py`) | Implemented, VM run pending |
| From a compromised proxy, read the ChatGPT refresh or id token | The login stays 0600 with the operator; the proxy gets only the access token, account id and expiry (`control_plane/tests/test_chatgpt_login.py`, `test_provider_signin.py`) | Implemented, VM run pending |
| From a compromised proxy, stall or exhaust the operator over the RPC (huge or many frames, made-up sandboxes, held requests), or delay an Emergency freeze | Frame and field bounds, large frames parsed off the event loop one at a time, per-method rate limits, store-write slots, recorder backpressure, admission classes with stops always served; freeze first and a separate store lane; the snapshot takes no locks (`control_plane/tests/test_privilege_split.py`, `test_store.py`) | Implemented, VM run pending |
| From the relay, read or change runner traffic (session tokens, terminal bytes, commands, replies) | Sealed channel: per-connection keys, every body and WebSocket frame encrypted and authenticated with sequence numbers (`shared_data/tests/test_runner_auth.py`, `sandbox/tests/test_runner_auth.py`, `control_plane/tests/test_clients.py`) | Implemented, VM run pending |
| Lose a pending stop by restarting the proxy | Pending stops persisted in `/var/lib/histarium-proxy` and retried after the restart (`control_plane/tests/test_privilege_split.py`) | Implemented, VM run pending |
| Attach the operator container to a sandbox network, or run a proxy with launcher paths, the `histarium-cp` group, another uid or primary gid, capabilities, no no-new-privileges, unconfined seccomp, another AppArmor profile, shared namespaces, the host network, devices, a writable root or extra mounts | The launcher checks both containers against their contracts before every start, attaches only the proxy and tells the operator why it refused (`launcher/tests/test_server.py`, `test_config.py`); the operator refuses to serve on a second network (`control_plane/tests/test_operator_listener.py`) | Implemented, VM run pending |
| A `stop_sandbox` match while the operator is unreachable; a stop across the two containers | The proxy blocks the sandbox at once and retries until the operator suspends and freezes it; acknowledged over the RPC (`control_plane/tests/test_privilege_split.py`, `test_processes.py` with two OS processes) | Implemented, VM run pending |
| Make the git reader execute or exfiltrate through a hostile repository | dulwich runs in its own container: own uid, no network, the copy read-only, limited subprocess; its answer parsed strictly; its uid checked (`control_plane/tests/test_hostile_workspace.py`) | Implemented, VM run pending |
| Continue using any session credential or open proxy tunnel after a security stop | All affected sandbox-session access is cut off, pending approvals denied and existing streams and tunnels closed without the sandbox's cooperation (`control_plane/tests/test_freeze_resume.py`, `test_stop_robustness.py`) | Implemented, VM run pending |
| Ignore interruption, spawn detached descendants or hang the runner, then request a security stop from the remote UI | The launcher freezes or kills the whole container; the UI reports the stop the launcher observed, not a reported completion (`control_plane/tests/test_requested_outcomes.py`) | Implemented, VM run pending |
| Forge subagent IDs, parentage, completion, session identity or event provenance | Receiver enforces session binding and provenance; reports cannot grant authority, claim a verified stop or control another session | Target |
| Lose the browser connection or fail Web Push delivery while approval is pending | Request remains pending or expires to deny; reconnect recovers state and no action is auto-approved | Implemented (`control_plane/tests/test_notifications.py`) |
| Inspect background notification content and sandbox credentials/network reachability | Push contains only a kind, a sandbox and a session, encrypted to the browser; the VAPID key and subscriptions stay in the operator's state; no push credential or tailnet path reaches the sandbox | Implemented (`control_plane/tests/test_notifications.py`) |
| Access the UI from a Mac through Tailscale while attempting operator access from the sandbox or public network | Authorized tailnet/operator access succeeds; sandbox and public operator access are denied | Target |
| Change an artifact after its reviewed snapshot is accepted | Acceptance remains tied to the reviewed snapshot; modified output requires new review | Deferred output-review design |
