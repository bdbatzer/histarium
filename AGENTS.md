# Histarium — Repository Guide

Histarium is a security cage around existing CLI agent harnesses (Claude Code, Codex, Antigravity CLI): the
harness runs inside a hardened **sandbox** container (Landlock filesystem restriction, no direct internet egress, no
persistent credentials) and a trusted **control plane** mediates what leaves it and records everything that happens
(the run recorder and replay). The control plane is three containers with separate uids: the sandbox-facing
**proxy**, the **operator** (supervisor, state, operator API) and a **git worker**. The host **launcher** starts
sandboxes; the **deploy** module runs the control-plane containers. Python 3.12 throughout; each module has its own
locked uv environment.

`docs/security-overview.md` has the threat model and which controls exist today, `docs/roadmap.md` the architecture,
what is built and what comes next, `docs/developer-guide.md` how to build and test everything, and
`docs/admin-guide.md` how to install and run it.

## Repo map

| Path | What it is | Deeper docs |
|---|---|---|
| `control_plane/` | The trusted side, one image run as three containers with separate uids: the sandbox-facing **proxy** (port 8080: model proxy with per-session tokens, provider/endpoint allowlists, layered secret rules and credential injection; CONNECT forward proxy with address checks; a byte relay to the runners), which reads only `access.db` and asks the **operator** for everything else over a uid-checked Unix-socket RPC (events, stops, cutoff acks, parsed traffic, credential notices, ChatGPT refreshes, egress holds); the operator (port 8090 on its own network: session supervisor, the state store, the launcher socket and runner secrets, passkey login with step-up, operator JSON API, terminal WebSocket, SSE live stream, attachments, the built operator UI, provider sign-in, security stop, security-event pipeline, runs and the recorder in `src/runs/`); and the **git worker** (dulwich commit reader, no network) | `control_plane/AGENTS.md` |
| `control_plane/src/security/` | Layered secret rules, redaction, forward-proxy address policy, rate limits | `control_plane/src/security/AGENTS.md` |
| `control_plane/src/observability/` | Activity log and per-provider request/response parsing | `control_plane/src/observability/AGENTS.md` |
| `operator_ui/` | Operator web UI source (TypeScript, Preact, xterm.js, Vite). The build output is committed under `control_plane/src/operator_app/static/` so the control-plane image needs no Node | `operator_ui/AGENTS.md` |
| `sandbox/` | Untrusted-execution image `histarium-sandbox-base` (pinned Claude Code, Codex and Antigravity CLI); its entrypoint is the session runner | `sandbox/AGENTS.md` |
| `sandbox/src/runner/` | Session runner: authenticated HTTP/WebSocket API, PTY per harness session, cage launcher (Landlock, then exec), per-harness adapters, hook relay | `sandbox/src/runner/AGENTS.md` |
| `sandbox/src/security/` | Landlock syscall integration and process hardening primitives (used by the runner and cage) | `sandbox/src/security/AGENTS.md` |
| `launcher/` | Host sandbox launcher: systemd service, the only holder of Docker access; Unix-socket protocol with six actions (start/stop/freeze/thaw/kill/status) on defined sandboxes, thaw only from the operator container's uid; builds the hardened `docker run` from `sandbox.yaml`, protected workspace mounts, per-sandbox persistent harness state (`/harness-state`), per-sandbox internal network, per-start runner secret; freeze/kill are preemptive. Installs with its own copy of `shared_data`. | `launcher/AGENTS.md`, `docs/admin-guide.md` section 3 |
| `deploy/` | `python3 -m deploy build/up/down/logs/enroll/compose`: builds the images and runs the control plane's three containers (`histarium-operator` uid 10001, `histarium-proxy` 10002, `histarium-gitlog` 10003; each with its own groups, fixed mounts, network and AppArmor profile, `cap_drop: ALL`, read-only, `--init`; the operator port on host loopback); also holds the sandbox seccomp profile and all four AppArmor profiles | `deploy/AGENTS.md` |
| `shared_data/` | Cross-component contracts (strict Pydantic v2, closed, frozen, bounded): `sandbox.yaml` schema and loader (`definitions.py`, `definition_loader.py`), launcher socket protocol (`launcher.py`), control plane to session runner commands, terminal stream and hook events (`sessions.py`), operator API views (`operator_api.py`), runs and their timelines (`runs.py`), the proxy-to-operator RPC (`control_plane_rpc.py`), the git worker protocol (`git_worker.py`), shared primitives (`common.py`), runner HMAC challenge (`runner_auth.py`). Used by the control plane, the session runner and the launcher | `shared_data/__init__.py` and module docstrings |
| `checks/` | Probes for a real Linux host: `probe-image.sh` (the sandbox image, the cage and each harness under it against fake providers) and `probe-isolation.sh` (a launcher-started sandbox sees none of the host's Histarium paths), with their helper clients | `docs/developer-guide.md` section 6 |
| `docs/` | `developer-guide.md`: layout, environments, build and test, rules; `admin-guide.md`: install, operation, and "When something fails" (every log); `dev-vm.md`: the Lima VM and acceptance checks; `security-overview.md`: threat model and controls; `roadmap.md`: architecture, built, next; `harness-notes.md`: what each pinned harness sends and does (cited by the allowlists) | `docs/developer-guide.md` |

Built: everything in `docs/roadmap.md`, "Built" (launcher, sandbox image and runner with the three adapters,
control plane with the privilege split, provider sign-in, freeze and resume, the recorder and replay, the operator
UI, notifications, run budgets, deploy, the probes). Next: review and decontamination, then trusted actions and MCP tools.

Treat generated state, virtual environments, caches, `tmp/`, and `worktrees/`
as non-source artifacts.

## How the pieces connect

1. The operator container's supervisor asks the host launcher (Unix socket) to
   start a sandbox; the launcher checks both control-plane containers against
   their contracts, creates the sandbox on its own internal network, attaches
   only the proxy container as `control-plane`, and writes a per-start runner
   secret (readable by the operator only).
2. The supervisor authenticates to the sandbox's runner through the proxy's
   byte relay (HMAC challenge and runner proof end to end), issues an opaque
   per-session token (stored hashed in `access.db`) and starts the harness
   session with it.
3. The harness calls `http://control-plane:8080/proxy/anthropic/...` (Codex:
   `/proxy/openai/v1/responses`; Antigravity CLI: `/proxy/google/v1internal:...`) with only that token; the proxy checks it
   against `access.db` (read-only), the network it arrived on (learned from
   Docker's DNS), the provider and endpoint allowlists and the secret rules,
   swaps in the real upstream credential and streams the reply. Other egress
   goes through the CONNECT proxy on the same port.
4. Security events go to the operator's store (append-only; the proxy's over the
   RPC) and `/var/lib/histarium/activity/`; a security stop (from the operator, or
   a `stop_sandbox` match the proxy reports over the RPC after blocking the
   sandbox itself) suspends its tokens, closes streams and tunnels in both
   containers, and freezes the sandbox through the launcher. Only the
   operator's Resume (passkey step-up; the launcher's `thaw`, accepted from the
   operator's uid only, confirmed before the tokens are restored) continues it;
   not resumed within the definition's `security.freeze_timeout_minutes`, it is
   shut down, and a sandbox whose freeze ended in a shut down needs a step-up
   to start again.
5. The operator's browser signs in with a passkey on port 8090 (host loopback,
   Tailscale Serve on the server) and drives all of this through the operator
   API; the operator container is on its own network only, never a sandbox's.
   `deploy` runs the three control-plane containers (`docs/admin-guide.md`, section 4).

## Navigating the docs (progressive disclosure)

Start here for orientation; descend to a module `AGENTS.md` for its layout,
entry points, and test commands; descend again to a subpackage `AGENTS.md`
for class-level detail, invariants, and gotchas. `docs/security-overview.md`
explains the threat model the whole design answers to.

## Build, test, and development commands

- `uv sync --extra test`: install root/deploy test and quality dependencies.
- `(cd deploy && uv run --project .. python -m pytest tests)`: run deployment
  configuration and Compose tests (deploy has no own `pyproject.toml`; a bare
  `uv run pytest` inside `deploy/` fails).
- `(cd control_plane && uv sync --extra test && uv run python -m pytest)`: test
  the control plane in its own locked environment (fake launcher, runner and
  provider; no Docker).
- `(cd sandbox && uv sync --extra test && uv run python -m pytest)`: test the
  session runner, the cage launcher and the Landlock and process-hardening
  primitives (real PTYs; real-Landlock tests run only on Linux).
- `(cd launcher && uv sync --extra test && uv run python -m pytest)`: test the
  host sandbox launcher (fake Docker; the real-Docker test is opt-in).
  `deploy/seccomp.json` is shared with the launcher, whose config pins its
  sha256: update `launcher/examples/launcher.toml` when the profile changes.
- `(cd control_plane && uv run python -m pytest ../shared_data/tests)`: test the
  shared contracts (also runs from `sandbox/`, where the YAML-loader tests skip).
- `(cd operator_ui && npm ci && npm test && npm run build && npm run check:dist)`: unit-test and rebuild the
  operator UI and check the committed build is current (`operator_ui/AGENTS.md`).
- `uv run ruff check .`: lint and check import ordering; run from the package
  directory.
- `uv run mypy src`: type-check a component's source tree.
- `sudo python3 -m deploy build` / `up` / `enroll`: build the images, start
  the control-plane containers, print a passkey enrollment code (needs the host
  layout of `docs/admin-guide.md`). See `deploy/AGENTS.md`. When something
  fails, start from "When something fails" in `docs/admin-guide.md`.
- `bash checks/probe-image.sh`, `sudo bash checks/probe-isolation.sh <name>`: the probes, on a Linux host
  (the dev VM: `docs/dev-vm.md`).

## Coding style & naming conventions

Use four-space indentation, Python 3.12 syntax, type annotations, and
`from __future__ import annotations` where established. Ruff enforces `E`,
`F`, `W`, and `I` rules with a 120-character line limit. Use `snake_case`
for modules, functions, and variables; `PascalCase` for classes; and leading
underscores for private helpers. Keep wire contracts strict and centralized
in `shared_data/` (one module per boundary; see its `__init__.py`).

## Testing guidelines

Tests use pytest and pytest-asyncio. Name files `test_<area>.py` and tests
`test_<behavior>`. Add regression tests for bug fixes, especially around
authorization, filesystem policy, secret handling, proxy routing, and
lifecycle callbacks. Sandbox coverage tracks branches and source files; use
`uv run python -m pytest --cov=src` when changing shared behavior.

## Working rules

No fallbacks (fail closed, report to a human; one credential mode per provider), no legacy compatibility (no
migrations; delete old paths), policy only in host config files (the UI never edits definitions). See
`docs/developer-guide.md`, section 7.

## Commit & pull request guidelines

Recent history favors concise, imperative summaries such as `Add shared
sandbox contracts and filesystem policies`. Keep commits focused; avoid long
narrative subjects. Pull requests should explain behavior and security
impact, link relevant issues or design notes, list commands run, and include
screenshots for UI changes. Never commit API keys, OAuth
tokens, generated Compose files, or local runtime state.
