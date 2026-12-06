# Histarium developer guide

How the repository is laid out, how to build and test every part, and the rules the code follows. For installing
and running Histarium, see [admin-guide.md](admin-guide.md); for the threat model, [security-overview.md](security-overview.md);
for what is built and what comes next, [roadmap.md](roadmap.md).

## 1. Repository layout

| Path | What it is | Deeper docs |
| --- | --- | --- |
| `control_plane/` | The trusted side: one image run as three containers with separate uids. The **proxy** (port 8080: model proxy with per-session tokens, provider and endpoint allowlists, secret rules, credential injection; CONNECT forward proxy; a byte relay to the runners) reads only `access.db` and asks the **operator** for everything else over a uid-checked Unix-socket RPC. The **operator** (port 8090 on its own network: supervisor, state store, launcher socket, runner secrets, passkey login, operator API, terminal WebSocket, live updates, attachments, provider sign-in, security stop, the run recorder) serves the built UI. The **git worker** reads commits with dulwich and has no network | `control_plane/AGENTS.md` |
| `operator_ui/` | Operator web UI source (TypeScript, Preact, xterm.js, Vite). Its build output is committed under `control_plane/src/operator_app/static/` | `operator_ui/AGENTS.md` |
| `sandbox/` | The `histarium-sandbox-base` image (pinned Claude Code, Codex, Antigravity CLI) and its entrypoint, the session runner: authenticated HTTP/WebSocket API, a PTY per harness session, the cage (Landlock, then exec), per-harness adapters, hook relay | `sandbox/AGENTS.md`, `sandbox/src/runner/AGENTS.md`, `sandbox/src/security/AGENTS.md` |
| `launcher/` | The host launcher: a root systemd service and the only Docker user; six actions over a Unix socket; builds the hardened `docker run` from `sandbox.yaml`; the `check` command | `launcher/AGENTS.md` |
| `deploy/` | `python3 -m deploy build/up/down/logs/enroll/compose`: builds the images and runs the three control-plane containers; holds the sandbox seccomp profile and the four AppArmor profiles | `deploy/AGENTS.md` |
| `shared_data/` | Cross-component contracts (section 4) | `shared_data/__init__.py` |
| `checks/` | Probes run on a real Linux host (section 6) | this guide |
| `docs/` | This guide, the admin guide, the dev VM, the security overview, the roadmap, harness notes, UI screenshots | |

Each directory with an `AGENTS.md` describes its own layout, entry points, invariants and gotchas in more detail;
start at the root `AGENTS.md`.

## 2. Environments

Python 3.12 throughout. Each Python module has its own locked [uv](https://docs.astral.sh/uv/) environment, because
each ships separately: the control plane and the sandbox as images, the launcher as a host venv.

| Module | Project | Lockfile | Notes |
| --- | --- | --- | --- |
| `control_plane/` | `control-plane` | `control_plane/uv.lock` | also runs the `shared_data` tests |
| `sandbox/` | `sandbox` | `sandbox/uv.lock` | runs the `shared_data` tests too (the YAML-loader tests skip) |
| `launcher/` | `histarium-launcher` | `launcher/uv.lock` | installed with `--no-editable`, which copies `shared_data` into its venv |
| repository root | `histarium` | `uv.lock` | test and quality tools for `deploy/` (which is standard library only and has no project of its own) |
| `operator_ui/` | npm | `package-lock.json` | exact pins |

Every `pyproject.toml` sets `exclude-newer` under `[tool.uv]`, so `uv lock` resolves reproducibly. Change
dependencies with `uv add` or `uv lock --upgrade-package <name>` in the module, and commit the lockfile. Use
`uv run python -m pytest` rather than `uv run pytest`.

## 3. Building and testing

Every module's tests run without Docker on Linux or macOS (fakes for the launcher, runner, Docker and providers);
the real-Landlock tests run only on Linux.

```bash
uv sync --extra test                                                     # root: deploy's tools
(cd deploy && uv run --project .. python -m pytest tests)               # deploy config, Compose, CLI, host checks
(cd control_plane && uv sync --extra test && uv run python -m pytest)   # control plane
(cd control_plane && uv run python -m pytest ../shared_data/tests)      # shared contracts
(cd sandbox && uv sync --extra test && uv run python -m pytest)         # runner, cage, Landlock, hardening
(cd launcher && uv sync --extra test && uv run python -m pytest)        # launcher (real Docker test opt-in)
(cd operator_ui && npm ci && npm test && npm run build && npm run check:dist)
```

Lint and types, in each Python module (`control_plane`, `sandbox`, `launcher`; for deploy, from `deploy/` with
`--project ..`):

```bash
uv run ruff check .        # E, F, W and I (import order); 120-character lines
uv run mypy src
```

Notes:

- **The UI build is committed.** `npm run build` writes `control_plane/src/operator_app/static/`; commit it with the
  source change. `npm run check:dist` rebuilds and fails if git shows the static output changed. `npm run
  test:e2e` runs the Playwright smoke tests against `e2e/mock-server.mjs` (`npx playwright install chromium`
  first); `SHOTS=1 npx playwright test e2e/screenshots.spec.ts` refreshes `docs/ui-screenshots/`.
- **The seccomp profile is pinned.** `deploy/seccomp.json` is shared with the launcher, whose example config pins its
  sha256: update `seccomp_profile_sha256` in `launcher/examples/launcher.toml` with every change (a test checks).
- **Install files are tested for consistency**: the example configs against each other and the deploy mounts
  (`deploy/tests/test_config.py`), the launcher's example config against the seccomp profile
  (`launcher/tests/test_config.py`), the systemd unit against its tmpfiles entry and the example config
  (`launcher/tests/test_install_files.py`), the admin guide's suggested secret rules
  (`control_plane/tests/test_baseline_rules.py`).
- **The launcher's real-Docker test** is opt-in: `HISTARIUM_LAUNCHER_DOCKER_TESTS=1` on a Linux host with Docker.
- **Images**: `sudo python3 -m deploy build` builds `histarium-control-plane` (`control_plane/Dockerfile`) and
  `histarium-sandbox-base` (`sandbox/Dockerfile`) with the repository root as context. Harness versions and the agy
  sha512 are pinned in `sandbox/Dockerfile`; see [harness-notes.md](harness-notes.md), section 4, before bumping one.

## 4. Contracts in `shared_data`

Every message that crosses a component boundary is a model in `shared_data/`, one module per boundary: Pydantic
v2, strict, closed (`extra="forbid"`), frozen and size-bounded (`common.ContractModel`). Validation lives in the
models, so both ends refuse the same things.

| Module | Boundary |
| --- | --- |
| `common.py` | base model, slugs and ids, `Harness`, `ModelProvider`, host names, event provenance |
| `definitions.py`, `definition_loader.py` | the `sandbox.yaml` schema, the workspace resolver, the provider endpoint allowlists; safe YAML loading |
| `launcher.py` | operator → launcher Unix-socket protocol |
| `sessions.py` | operator ↔ session runner: commands, terminal stream framing, hook events |
| `runner_auth.py` | the runner HMAC challenge, runner proof and sealed channel |
| `operator_api.py` | operator API ↔ browser views (hand-copied into `operator_ui/src/api/types.ts`; keep in sync) |
| `runs.py` | runs and their recorded timelines |
| `control_plane_rpc.py` | proxy → operator RPC across the privilege split |
| `git_worker.py` | operator → git worker |

A new boundary gets its own module. Never loosen a model to accept an old shape: Histarium keeps no legacy
compatibility. Stored state is never migrated either: a schema change makes the control plane refuse to start and
the operator resets the state (admin guide, section 13).

## 5. The dev VM

Containment (Landlock, AppArmor, isolated gateway mode) cannot be tested on macOS or Docker Desktop. The Lima VM
setup, the differences from a server install, and the acceptance checks per area are in [dev-vm.md](dev-vm.md).

## 6. Probes (`checks/`)

Operational checks that run on a real Linux host with Docker; neither needs credentials.

| File | Role |
| --- | --- |
| `probe-image.sh` | Builds the sandbox image as `histarium-sandbox-base:probe` (or `SKIP_BUILD=1`) and checks the image, the cage in a hardened container, and each harness driven through the runner under the cage against fake providers. `CODEX_ONLY=1`, `AGY_ONLY=1`, `SECCOMP=unconfined` |
| `probe-isolation.sh <name>` | Against a sandbox the launcher started: host paths not visible, network membership, no `sandbox.yaml`, read-only paths. Run as root |
| `probe_runner.py`, `probe_codex.py`, `probe_agy.py` | The probe clients for Claude Code, Codex and agy: each runs in a second container from the image as `control-plane`, serves a fake provider and drives the runner (`probe_agy.py` also mounts `control_plane/src/sandbox_facing/userinfo.py` for agy's token check) |
| `sealed_runner.py` | The control plane's side of the sealed runner channel, mounted beside the probe clients |

```bash
bash checks/probe-image.sh                     # in the dev VM, from the repository copy
sudo bash checks/probe-isolation.sh demo       # with demo started from the UI
```

Every line must say PASS. Run both after any change to the sandbox image, the runner, the cage, the launcher's
mounts, the seccomp or AppArmor profiles, and after every harness bump. When `probe-image.sh` fails at "runner
started", rerun with `SECCOMP=unconfined` to see whether the seccomp profile is the cause; `EACCES` lines in the
terminal output point at Landlock grants.

## 7. Coding rules

- Four-space indentation, Python 3.12 syntax, type annotations everywhere, `from __future__ import annotations`
  where established. Ruff enforces `E`, `F`, `W` and `I` with a 120-character line limit.
- `snake_case` for modules, functions and variables; `PascalCase` for classes; a leading underscore for private
  helpers.
- Wire contracts are strict and live in `shared_data/` (section 4).
- **No fallbacks.** No graceful defaults or handling for unlikely cases: fail closed and report the error to a human.
  One credential mode per provider.
- **No legacy compatibility.** No migrations, no old-version handling; delete old paths outright.
- **Policy lives in host files.** Sandbox definitions and configs are edited on the host and kept in git; the UI
  shows them read-only and never edits them.
- Treat generated state, virtual environments, caches, `node_modules/`, `tmp/` and `worktrees/` as non-source.

## 8. Testing rules

- pytest and pytest-asyncio. Name files `test_<area>.py` and tests `test_<behavior>`.
- Add a regression test for every bug fix, especially around authorization, filesystem policy, secret handling,
  proxy routing and lifecycle callbacks.
- Sandbox coverage tracks branches and source files: `uv run python -m pytest --cov=src` when changing shared
  behavior.
- A security claim in `docs/security-overview.md` names the test that checks it; keep them in step.

## 9. Commits and pull requests

Concise, imperative commit subjects (`Add shared sandbox contracts and filesystem policies`); focused commits.
Pull requests explain the behavior and security impact, link design notes, list the commands run and include
screenshots for UI changes. Never commit API keys, OAuth tokens, generated Compose files or local runtime state.
