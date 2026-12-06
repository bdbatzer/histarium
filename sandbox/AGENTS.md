# Sandbox

The untrusted-execution half of Histarium: the `histarium-sandbox-base` image. One
container per project. Its entrypoint is the **session runner**
(`src/runner/`), which starts each CLI harness session (Claude Code, Codex or Antigravity CLI) in
a PTY through the **cage launcher** (Landlock first, then exec) and relays the
terminal and hook events to the control plane. The runner holds no credentials
of its own and makes no security decisions; the security stop is the
launcher's freeze or kill of the whole container.

## Layout

| Path | Purpose |
| --- | --- |
| `src/runner/` | Session runner, cage launcher, harness adapters, hook helper. See `src/runner/AGENTS.md`. |
| `src/security/` | Landlock filesystem restriction and process hardening. See `src/security/AGENTS.md`. |
| `tests/` | Runner and cage tests (real PTYs, fake harness in `tests/fixtures/fake_harness.py`); run on macOS and Linux without Docker. |
| `Dockerfile` | `histarium-sandbox-base`: Python 3.12 + runner venv, Node, Claude Code, Codex and Antigravity CLI at exact versions, git, ripgrep; uid 1000; `EXPOSE 7000`; entrypoint `/app/.venv/bin/python -I -u -m runner`, started in `/` (isolated: neither the working directory nor `PYTHONPATH` is on `sys.path`; a `.pth` file in the venv names `/app/sandbox/src` and `/app`, so the runner, which runs outside the cage with the runner secret, never imports code a harness can write; it refuses to start when not isolated). Only `sandbox/src` and `shared_data` are copied; `pyproject.toml` and `uv.lock` are bind-mounted for the install, so no build file is in the image. `--target test` adds the tests and test dependencies. |

## What the launcher must provide

- **Kernel:** Landlock ABI 6 or newer (Linux 6.12+), for signal scoping. On an
  older ABI the runner still starts (and logs the problem) but every
  `start_session` fails closed with `launch_failed`. Ubuntu 24.04's GA kernel
  (6.8) is ABI 4 and 24.04.2's HWE kernel (6.11) is ABI 5: neither is enough.
  Use Ubuntu 24.04 with the current HWE kernel (`linux-generic-hwe-24.04`,
  6.14 or later since 24.04.3) or Ubuntu 26.04; check with the ABI line of
  `checks/probe-image.sh`.
- **Environment:** `HISTARIUM_RUNNER_SECRET`, at least 32 characters, random per
  container start, also given to the control plane, which authenticates with
  the HMAC challenge-response in `shared_data/runner_auth.py` (never as a
  bearer token). The runner pops it at startup and refuses to start without it.
  The env var stays readable in `/proc/1/environ` (docker-init) and the
  runner's initial environ block; harnesses cannot read either because the
  cage's Landlock domain denies ptrace-mode access outside it. Optional overrides:
  `HISTARIUM_ANTHROPIC_BASE_URL` (default
  `http://control-plane:8080/proxy/anthropic`), `HISTARIUM_OPENAI_BASE_URL`
  (default `http://control-plane:8080/proxy/openai/v1`), `HISTARIUM_GOOGLE_BASE_URL`
  (default `http://control-plane:8080/proxy/google`), `HISTARIUM_FORWARD_PROXY_URL`
  (default `http://control-plane:8080`), `HISTARIUM_RUNNER_MCP_TOOLS`
  (path to a read-only JSON list of the sandbox's `SandboxMcpTool`s),
  `HISTARIUM_RUNNER_PORT`, `HISTARIUM_RUNNER_WORKSPACE`,
  `HISTARIUM_RUNNER_ATTACHMENTS`, `HISTARIUM_RUNNER_HARNESS_STATE`,
  `HISTARIUM_RUNNER_SESSIONS_ROOT`.
- **Mounts:** the workspace at `/workspace` (writable by uid 1000);
  attachments read-only at `/attachments` (optional; granted only if present);
  the sandbox's persistent harness state read-write at `/harness-state`
  (optional; Claude Code's transcripts and Codex's rollouts, see `src/runner/AGENTS.md`);
  a tmpfs at `/home/agent` with `uid=1000,gid=1000,mode=0700,exec,nosuid,nodev`
  and a size limit. The runner creates `/home/agent/sessions/<id>/{home,tmp,hook.sock}`
  there; `exec` matters because the harness's TMPDIR lives on it. A tmpfs at
  `/tmp` is still useful for the runner itself; the harness cannot write it.
- **Working directory:** `/` (the launcher passes `--workdir /`), never the workspace: only the caged harness
  enters `/workspace` (the cage's `--cwd`).
- **Container settings:** read-only root, `cap_drop: ALL`,
  `no-new-privileges`, user 1000 (the image default), internal network only
  with the control plane reachable as `control-plane`. `--init` is fine (the
  launcher keeps it); without it the runner is PID 1 and reaps orphans itself.
- **Seccomp:** must allow the Landlock syscalls, `prctl`, `setsid`, `ioctl`
  (`TIOCSCTTY`, `TIOCSWINSZ`, `TIOCGPGRP`), `clone`/`clone3` + `execve`
  (`posix_spawn`), `wait4`, `kill`, and whatever Claude Code and Node need.
  With `--init`, also `rt_sigtimedwait`: docker-init (tini) dies at once
  without it (`[FATAL tini (1)] Unexpected error in sigtimedwait`), and the
  stock `deploy/seccomp.json` lacks it (observed on Docker Desktop). Without
  `--init`, that profile ran the runner and an interactive Claude Code session
  (trust prompt, hooks, a model request through the base URL, stop) on Docker
  Desktop arm64 with Landlock stubbed out. It also lacks `getsid`, which the
  runner avoids by reading `/proc`. Validate the real profile with
  `checks/probe-image.sh` in the VM, including on x86_64.
- **Port:** the control plane connects to `sandbox:7000` over the internal
  network; nothing is published on the host.

## Image pinning and updates

`NODE_VERSION`, `CLAUDE_CODE_VERSION` and `CODEX_VERSION` are exact `ARG`s at the top of the
`Dockerfile`; Python dependencies come from `uv.lock` (aiohttp and cryptography, the runner channel's AEAD, are also pinned
exactly in `pyproject.toml`). Claude Code 2.1.x ships a native binary through
platform optional dependencies, so npm's install script is not needed (npm
skips it). To update Claude Code: change `CLAUDE_CODE_VERSION`, rebuild, run
`checks/probe-image.sh` in the dev VM, then roll out. Codex
(`@openai/codex`, a Node launcher that execs the native binary from its
`@openai/codex-linux-<arch>` platform package) lives read-only under
`/opt/histarium/codex`; to update it, change `CODEX_VERSION` here and in
`src/runner/adapters/codex.py`, check the adapter's config with `codex --strict-config`
(it catches config keys the new version dropped) and rerun
`checks/probe-image.sh` in the VM. Antigravity CLI (`agy`, one Go binary) lives read-only under
`/opt/histarium/antigravity` (its auto-updater skips itself there), downloaded from Google's immutable
versioned URL and checked against our own per-arch sha512 values (`AGY_VERSION`, `AGY_EXECUTION_ID`,
`AGY_SHA512_ARM64`, `AGY_SHA512_AMD64`); the build checks `agy --version`. **Google publishes no signature**:
the pinned sha512 refuses a later change of the file, not a bad first download. To update it: the manifest and
release list named in the `Dockerfile`, `AGY_VERSION` in `src/runner/adapters/antigravity.py`, then
`checks/probe-image.sh` and `docs/harness-notes.md`, section 4. Pin base images by digest for the server.

No credential ever enters the sandbox: the control plane holds its own Claude
sign-in (the token `claude setup-token` would make) or an Anthropic API key,
its own ChatGPT login or an OpenAI API key for Codex, and its own Google sign-in
for Antigravity CLI, and injects it at its proxy. Each harness holds only its session token.

## Tests and checks

```
cd sandbox
uv sync --extra test
uv run python -m pytest          # Linux-only tests (real Landlock, /proc sweep) skip elsewhere
uv run ruff check .
uv run mypy src
```

Linux without Landlock (for example Docker Desktop) runs everything except
the real-Landlock tests:

```
docker build -f sandbox/Dockerfile --target test -t histarium-sandbox-base:test .
docker run --rm -w /app/sandbox --entrypoint python histarium-sandbox-base:test -m pytest -q -p no:cacheprovider
```

The real image (cage, Landlock, Claude Code TUI, hooks, proxy routing) is
validated in the dev VM with `checks/probe-image.sh`; what each harness
sends and does is in `docs/harness-notes.md`.
