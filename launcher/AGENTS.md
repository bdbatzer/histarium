# launcher

The host sandbox launcher: a plain systemd service with no AI
model in it and the only Histarium component holding Docker access. It listens
on a Unix socket (default `/run/histarium/launcher.sock`, 0660, group
`histarium-cp`), speaks the `LauncherRequest`/`LauncherResponse` protocol from
`shared_data/launcher.py`, and accepts exactly start, stop, freeze, thaw, kill
and status for sandbox names that have a definition under the definitions root
(thaw only from the operator container's uid). Its security value is that a
compromised control plane can do nothing through it except those six actions
on known sandboxes, always with the hardened container settings. Install steps: `docs/admin-guide.md`, section 3.

The control plane's session supervisor, in the operator container, is its only client; the proxy
container never mounts the socket and is not in its group.

## Layout

```
src/histarium_launcher/
  __main__.py      python -m histarium_launcher [--config PATH] [check [NAME]]
  check.py         the check command: config, host layout, every definition as a start reads it, each
                   sandbox's effective policy in plain terms, the .dockerignore rule, the definitions repo's git state
  config.py        LauncherConfig (strict TOML); root overlap, ownership/mode and seccomp checks
  docker_argv.py   pure argv builders; build_run_argv enforces the hardening
  engine.py        DockerRunner seam, subprocess runner (no shell), DockerEngine (inspect,
                   verification, engine requirements, networks, the control-plane container contracts)
  actions.py       Launcher: the six actions, preemptive freeze/kill, start sequence
  mounts.py        definitions (O_NOFOLLOW + digest), workspace re-resolution, protected mounts,
                   attachments and harness-state dirs
  placeholders.py  stdlib-only helper run as a child process as the workspace owner
  secrets_store.py per-start runner secret file (0640, group histarium-cp, atomic)
  server.py        Unix socket: framing, size/time limits, lifecycle cap, SO_PEERCRED, disconnects
  log.py           JSON journal lines on stderr
systemd/histarium-launcher.service   hardened unit
examples/launcher.toml             config with every key and its default
examples/sandbox-template/         a new sandbox's definitions folder: sandbox.yaml, Dockerfile, .dockerignore
tests/                             unit tests (fake Docker) + optional real-Docker test
```

The package is installed into its own venv together with a copy of
`shared_data` (hatchling `force-include`); production uses
`uv sync --frozen --no-editable`, tests use the editable install plus
`pythonpath = ["src", ".."]`.

## Key decisions (details in module docstrings)

- **Container settings** come only from `build_run_argv`: user 1000:1000,
  read-only root, `--cap-drop ALL`, `no-new-privileges`, the pinned seccomp
  profile, limits from `sandbox.yaml`, `--init`, `--restart no`, private IPC
  and cgroup namespaces, `--no-healthcheck`, `--stop-signal SIGTERM`, bounded
  `local` logs, sized tmpfs at `/tmp` and `/home/agent` (the session runner's
  per-session HOME parent), `--workdir /` (never the workspace: the runner runs outside the cage), one network, the image by local ID with
  `--pull never`, `histarium.*` labels (sandbox, workspace, definition sha256,
  image ref), and only these mounts: workspace rw, `/attachments` ro,
  `/harness-state` rw (the sandbox's `<harness_state_root>/<name>`), `.git`
  rw (mountpoint), protected paths ro. After `run` the container is inspected
  and removed unless it matches exactly.
- **Security stops are preemptive**: freeze and kill cancel any in-flight
  start or stop and act at once; a preempted start removes whatever it created
  (until it stays absent) and the security action acts a second time.
  start/stop return `busy` meanwhile. The server reads every request before
  applying any limit and never caps freeze or kill.
- **Runner secret**: fresh 32 random bytes per start, written to
  `<runner_secrets_dir>/<name>` and passed as `HISTARIUM_RUNNER_SECRET` by
  name (the value is never in argv); deleted on stop, kill and failed start.
  Inside the sandbox it stays readable in `/proc/<pid>/environ` of docker-init
  and the runner for the container's lifetime (popping it from the runner's
  environment does not erase that). This is safe only because the runner
  launches every harness under Landlock, whose ptrace scoping stops
  a harness reading other processes' environ or signalling them and whose
  network rules stop it binding the runner's port, and because the control
  plane proves the secret with an HMAC challenge instead of sending it.
- **Git identity**: a definition's optional `git_identity: {name, email}` is
  passed to the runner as `HISTARIUM_RUNNER_GIT_IDENTITY` (JSON), by name like
  the secret (`docker_argv.runner_env`); the runner sets `GIT_AUTHOR_*` and
  `GIT_COMMITTER_*` in every harness session (the sandbox's `.git/config` is
  read-only, so agents cannot set an identity themselves).
- **Protected paths** (`.git/hooks`, `.git/config`, `.envrc`, `.vscode`, and Antigravity's customization
  folders `.agents`, `.agent`, `_agents`, `_agent`, which hold hooks, rules, skills and plugins with their own
  hooks and MCP config; or the `.git` file of a worktree) get inert placeholders when missing, created
  by a child that permanently dropped to the workspace owner, then ro bind
  mounts. Missing, symlinked, special or hard-linked entries refuse the start.
- **Check command** (`check.py`, `python -m histarium_launcher check [NAME]`, as root on the host): the
  operator's way to see what a definition means before Start. Exit 0 valid, 1 any invalid definition or a
  missing or wrong `.dockerignore` (exact error printed), 2 config or host layout. The endpoints come from
  `shared_data.definitions.PROVIDER_ENDPOINTS` (the control plane's allowlist; for Google also
  `PROVIDER_LOCAL_ENDPOINTS`, the telemetry calls the control plane answers itself) and the digest from
  `definition_digest` (what the control plane records with each run). Each definitions folder must carry
  the template's `.dockerignore` excluding `sandbox.yaml` (so no `COPY` can put it in the image; `COPY` itself
  stays allowed), and it reports whether the definitions root is a git repository with uncommitted changes (`docs/admin-guide.md`,
  section 7.3). The UI stays read-only for configuration; nothing edits definitions.
- **Definitions and workspaces**: definitions are read with `O_NOFOLLOW` and
  must be root-owned and not group/world-writable; hidden entries under the
  root (`.git`) are not projects (`definition_loader.definition_dirs`); a start against a running
  container whose definition digest differs is refused (`invalid_definition`,
  state `running`); a workspace another valid definition names, or another
  running sandbox mounts, is refused.
- **Thaw only on the operator's Resume**: `thaw` (`docker unpause`) is the
  operator's Resume after a freeze, and the server accepts it only when
  `SO_PEERCRED` reports the operator container's uid (`operator_uid` in
  `launcher.toml`, required with no default, the same value the control-plane contract checks); any other
  peer, root included, or a platform without `SO_PEERCRED` gets
  `peer_not_allowed` before anything is inspected. It is a lifecycle action, so
  a freeze or kill preempts it; a freeze that preempted a thaw looks again after
  `PREEMPTED_THAW_SETTLE` (1 s) and pauses once more if a killed unpause landed late. ok only when the container then runs. Nothing
  else ever thaws: stop of a frozen sandbox kills it; start of a frozen or
  stopped leftover removes it and creates a fresh container.
- **Harness state**: `<harness_state_root>/<name>` is created on start if
  missing, refused if it is a symlink or owned by another user, and reset to
  uid/gid 1000, mode 0700. The session runner keeps conversation transcripts
  there across shut down and start. The launcher never reads inside it; the
  control plane does not mount it.
- **Names**: start needs a valid definition; the other actions need the
  definition file to exist (valid or not) or a launcher-labelled container.
  A container with the sandbox's name but without the labels is never touched.
- **Engine and network**: Docker >= 28 (isolated gateway mode) and cgroup v2
  are required for starts; `histarium-sbx-<name>` is `--internal`, IPv6 off,
  isolated gateway, recreated when stale; only the control plane's proxy
  container (alias `control-plane`) and the sandbox may be attached. Peer uid 0
  is refused by default.
- **Control-plane containers** (`engine.control_plane_problems`,
  config `proxy_container`, `operator_container`, `proxy_mounts`,
  `operator_mounts`; `proxy_uid` and `operator_uid` are required, with no default): before every start both are inspected and each is checked
  against its own contract: running, exactly its configured uid (`proxy_uid`,
  `operator_uid`) with a non-zero primary gid (the proxy's not
  `control_plane_group`), all capabilities dropped and none added,
  unprivileged, `no-new-privileges`, no unconfined seccomp, its configured
  AppArmor profile, its own pid, ipc and user namespaces, no host network, no
  devices, read-only root, `--init`, exactly its bind mounts (source = destination, with
  the configured read-only/read-write mode) and none forbidden (the Docker
  socket; for the proxy also every launcher root and the socket's directory,
  which the config refuses too), the operator in `control_plane_group` and on
  no `histarium-sbx-*` network, the proxy not in that group. Only the proxy is
  connected to a sandbox network; a network with the operator (or any other
  container) on it refuses the start. Any mismatch: nothing started. The uid
  checks assume no other host process runs as those uids and no userns
  remapping.
- **Refusal reasons** (`shared_data/launcher.py` `LauncherReason`): every
  refused or failed action answers with a reason from a closed set and a
  one-line message, the reason's fixed text or, for a broken contract,
  `<container> does not match its contract: <field>`. `EngineFailure`,
  `ImageRefused` and `mounts.WorkspaceMissing` carry the reason; Docker's
  stderr goes to the journal only (the message's character set admits no
  `/`). The control plane shows both in the UI.
- Docker CLI via `subprocess` rather than the Docker SDK: fixed commands,
  reviewable argv, no extra dependency.

## Known limits and deferred items

- uid 1000 in the sandbox is uid 1000 on the host (no user namespaces). On a
  host where that is a login user, that user owns what sandboxes write. The
  server deploy will use a dedicated sandbox uid that matches no host user.
- There is no kill latch: a `start` sent after a `kill` starts the sandbox
  again. The control plane decides; the launcher only orders the two.
- A `docker run` whose CLI is killed may still create its container in the
  daemon; the launcher keeps removing it (for up to 30 s) until it has been
  absent on three consecutive checks about 0.5 s apart, which narrows but
  cannot fully close that window. A
  container that appears later is still fully hardened, has a secret nobody
  holds, and shows up in `status`.
- Protected git metadata does not make a workspace safe for host `git`
  (`.git/commondir` and source files remain writable).

## Tests and checks

```
cd launcher
uv sync --extra test
uv run python -m pytest
uv run ruff check .
uv run mypy src tests
```

Tests run anywhere (macOS included) with a fake Docker runner and real Unix
sockets. `tests/test_check.py` covers the check command; `test_server.py`
`test_nothing_but_the_sandbox_own_folders_is_mounted` is the isolation
regression (no definitions, other projects' folders, launcher
socket, runner secrets or seccomp profile in a sandbox; read-only root,
attachments and protected paths); `test_each_control_plane_container_is_checked_against_its_contract`,
`test_control_plane_contract_violations_are_refused` and
`test_only_the_proxy_is_attached_and_the_operator_on_the_network_is_refused` are the privilege-split regressions
(and `test_config.py` `test_the_proxy_contract_never_allows_launcher_paths`); `test_thaw_is_refused_unless_the_peer_is_the_operator_container` is the Resume
regression (no `SO_PEERCRED`, the proxy's uid, root or any other uid: refused before anything is inspected); every refusal test asserts its
reason, and `test_dockers_own_words_never_reach_the_client` that Docker's stderr stays in the journal.
`tests/test_integration_docker.py` uses a real engine and is skipped
unless `HISTARIUM_LAUNCHER_DOCKER_TESTS=1`; see its docstring.
