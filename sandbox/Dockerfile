# histarium-sandbox-base
#
# The untrusted-execution image. Its entrypoint is the session runner, which
# starts each CLI harness in a PTY under Landlock (see sandbox/AGENTS.md).
# Per-project images extend it: `FROM histarium-sandbox-base` plus hash-pinned
# project dependencies.
#
# Build (context is the repository root):
#   docker build -f sandbox/Dockerfile -t histarium-sandbox-base .
#
# Contents: Python 3.12 + the runner venv (aiohttp, pydantic), the cage launcher,
# the histarium-hook helper, Node, Claude Code, Codex and Antigravity CLI at exact versions, git.
# No credentials and no package-manager auth config are baked in, and nothing
# assumes network access at runtime.
#
# Pinning and updates:
#   - NODE_VERSION, CLAUDE_CODE_VERSION and CODEX_VERSION below are exact. To
#     update Claude Code: pick a version from `npm view @anthropic-ai/claude-code time`,
#     change CLAUDE_CODE_VERSION, rebuild, and rerun
#     checks/probe-image.sh in the dev VM before rolling it out. To
#     update Codex: the same with `npm view @openai/codex time` and CODEX_VERSION
#     (also CODEX_VERSION in sandbox/src/runner/adapters/codex.py), then rerun
#     checks/probe-image.sh in the VM (docs/harness-notes.md, section 4).
#   - Antigravity CLI (agy) is one Go binary from Google's immutable, versioned release URL. Google publishes
#     no signature for it: the only sha512 comes from the same origin as the binary (the updater's manifest,
#     https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_<arch>.json, and its
#     release list .../releases for the execution id). AGY_SHA512_* below are our own copies, so a later change
#     of the published file is refused, but they cannot vouch for the first download. To update: take the
#     version, execution id and both sha512 values from the manifest and the release list, change AGY_* here
#     and AGY_VERSION in sandbox/src/runner/adapters/antigravity.py, rebuild, rerun checks/probe-image.sh and
#     the checks in docs/harness-notes.md, section 4. It is installed read-only, so its auto-updater skips itself.
#   - Python dependencies come from sandbox/uv.lock (`uv lock --upgrade-package <name>`).
#   - The base images are pinned by tag; pin them by digest (`image@sha256:...`)
#     when deploying to the server.

ARG NODE_VERSION=24.22.3
ARG CLAUDE_CODE_VERSION=2.1.325
ARG CODEX_VERSION=0.169.0
ARG AGY_VERSION=1.5.23
ARG AGY_EXECUTION_ID=4790387785728000
ARG AGY_SHA512_ARM64=88cae256113f33260a6bff218c23e69724f07d2e62a50637b0195b5082abd73e7d2189fde58ed7ee8d6014b1720e71feab529f9a3579ddc26834c3c9eeeaa4e3
ARG AGY_SHA512_AMD64=cc4e39f1b45ea810ffebb0616d0d411202462429078fc95bd70ca944f6d9845c55b07c2a768107b19460aa8b7cdd83ec6894d050d43eba56dcee36414ca88397

# --- Stage 1: install Claude Code into its own prefix ---------------------------
FROM node:${NODE_VERSION}-trixie-slim AS harness
ARG CLAUDE_CODE_VERSION
# The package's postinstall links the platform-specific native binary.
RUN npm install --global --prefix /opt/histarium/claude-code --no-fund --no-audit --no-update-notifier \
        "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    && HOME=/tmp/version-check /opt/histarium/claude-code/bin/claude --version \
    && rm -rf /tmp/version-check /root/.npm
# Codex: a Node launcher that execs the native binary from its platform package
# (@openai/codex-linux-x64 or -arm64, an npm alias of @openai/codex@<version>-linux-<arch>).
ARG CODEX_VERSION
RUN npm install --global --prefix /opt/histarium/codex --no-fund --no-audit --no-update-notifier \
        "@openai/codex@${CODEX_VERSION}" \
    && mkdir -p /tmp/version-check \
    && HOME=/tmp/version-check CODEX_HOME=/tmp/version-check /opt/histarium/codex/bin/codex --version \
        | grep -qx "codex-cli ${CODEX_VERSION}" \
    && rm -rf /tmp/version-check /root/.npm

# --- Stage 1b: Antigravity CLI (agy), pinned by its versioned URL and our own sha512 ------------
FROM debian:trixie-slim AS antigravity
ARG AGY_VERSION
ARG AGY_EXECUTION_ID
ARG AGY_SHA512_ARM64
ARG AGY_SHA512_AMD64
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$(uname -m)" in \
      aarch64) dir=linux-arm; file=cli_linux_arm64.tar.gz; sum="$AGY_SHA512_ARM64" ;; \
      x86_64)  dir=linux-x64; file=cli_linux_x64.tar.gz;   sum="$AGY_SHA512_AMD64" ;; \
      *) echo "no Antigravity CLI build for $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --proto '=https' -o /tmp/agy.tar.gz \
      "https://storage.googleapis.com/antigravity-public/antigravity-cli/${AGY_VERSION}-${AGY_EXECUTION_ID}/${dir}/${file}"; \
    echo "${sum}  /tmp/agy.tar.gz" | sha512sum -c -; \
    mkdir -p /tmp/agy /opt/histarium/antigravity/bin; \
    tar -xzf /tmp/agy.tar.gz -C /tmp/agy; \
    install -m 0755 /tmp/agy/antigravity /opt/histarium/antigravity/bin/agy; \
    rm -rf /tmp/agy /tmp/agy.tar.gz; \
    mkdir -p /tmp/version-check; \
    HOME=/tmp/version-check /opt/histarium/antigravity/bin/agy --version | grep -qx "${AGY_VERSION}"; \
    rm -rf /tmp/version-check

# --- Stage 2: the sandbox base -------------------------------------------------
FROM astral/uv:python3.12-trixie-slim AS base

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        jq \
        ripgrep \
    && rm -rf /var/lib/apt/lists/*

# Node (for MCP servers, tools that need it and Codex's launcher; Claude Code
# itself is a native binary), Claude Code, Codex and Antigravity CLI, owned by root and read-only
# to the harness (agy's auto-updater skips itself when its directory is not writable). The cage grants
# /opt/histarium/claude-code, /opt/histarium/codex or /opt/histarium/antigravity read-only (the session's
# harness only); nothing else under /opt is reachable.
ARG AGY_VERSION
COPY --from=harness /usr/local/bin/node /usr/local/bin/node
COPY --from=harness /opt/histarium/claude-code /opt/histarium/claude-code
COPY --from=harness /opt/histarium/codex /opt/histarium/codex
COPY --from=antigravity /opt/histarium/antigravity /opt/histarium/antigravity
RUN chmod -R a-w /opt/histarium \
    && HOME=/tmp/version-check /opt/histarium/claude-code/bin/claude --version \
    && mkdir -p /tmp/version-check \
    && HOME=/tmp/version-check CODEX_HOME=/tmp/version-check /opt/histarium/codex/bin/codex --version \
    && HOME=/tmp/version-check /opt/histarium/antigravity/bin/agy --version | grep -qx "${AGY_VERSION}" \
    && rm -rf /tmp/version-check

WORKDIR /app

# Runner dependencies (cached layer). The project files are bind-mounted for the install only, so no
# Dockerfile, pyproject.toml or lockfile ever lands in the image (a sandbox must not see build files;
# checks/probe-image.sh checks the image filesystem).
RUN --mount=type=bind,source=sandbox/pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=sandbox/uv.lock,target=uv.lock \
    uv sync --no-dev --frozen --no-install-project

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Only the code: sandbox/src and shared_data (the root .dockerignore drops shared_data/tests).
COPY sandbox/src sandbox/src
COPY shared_data shared_data

# The import path is fixed by the image, never by the environment or the working directory: a .pth file
# in the venv's site-packages (read even by an isolated `python -I`) names the two image-owned code
# directories. The runner starts isolated (no PYTHONPATH, no current directory on sys.path), so nothing
# a harness writes (the workspace, /harness-state, the session tmpfs) can be imported as runner code.
RUN site="$(/app/.venv/bin/python -I -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')" \
    && printf '/app/sandbox/src\n/app\n' > "$site/histarium-sandbox.pth"

# The hook helper runs inside the cage, so it lives under /usr (read-only grant)
# and uses only the standard library (its shebang is /usr/local/bin/python3 -I).
RUN install -m 0755 /app/sandbox/src/runner/hook_helper.py /usr/local/bin/histarium-hook

# Non-root user 1000. /home/agent is the session-home parent: at runtime the
# launcher mounts a tmpfs there (uid=1000, mode 0700); the directory below only
# matters when the root filesystem is writable (development).
RUN useradd --uid 1000 --user-group --create-home --shell /bin/bash agent \
    && mkdir -p /workspace /attachments /home/agent/sessions \
    && chown agent:agent /workspace /home/agent /home/agent/sessions \
    && chmod 0700 /home/agent /home/agent/sessions

USER 1000:1000
# The runner starts in an image-owned, read-only directory; only the caged harness enters /workspace (the
# cage's --cwd). The launcher passes --workdir / as well.
WORKDIR /

EXPOSE 7000

# The launcher adds `--init` (docker-init as PID 1); without it the runner is
# PID 1 and reaps orphans itself (runner/reaper.py). Either way the launcher's
# environment, including HISTARIUM_RUNNER_SECRET, stays in PID 1's
# /proc/1/environ; harnesses cannot read it because the cage's Landlock domain
# blocks ptrace-mode access to processes outside it (and signals, and TCP bind).
# SIGTERM makes the runner stop every session and exit.
# -I (isolated): no current directory or script directory on sys.path, PYTHON* variables and the user
# site ignored; the runner refuses to start without it (runner/__main__.py).
ENTRYPOINT ["/app/.venv/bin/python", "-I", "-u", "-m", "runner"]

# --- Test image (`--target test`): the base plus the runner's tests and test dependencies ------------
# docker build -f sandbox/Dockerfile --target test -t histarium-sandbox-base:test .
FROM base AS test
USER root
WORKDIR /app
COPY sandbox/pyproject.toml sandbox/uv.lock sandbox/
COPY sandbox/tests sandbox/tests
RUN --mount=type=bind,source=sandbox/pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=sandbox/uv.lock,target=uv.lock \
    uv sync --frozen --extra test --no-install-project
USER 1000:1000
WORKDIR /workspace

# --- The sandbox base (the default target) ----------------------------------------------------------
FROM base
