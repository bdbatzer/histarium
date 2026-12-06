# deploy

Runs the **control plane's three containers** (the privilege split): `histarium-operator`,
`histarium-proxy` and `histarium-gitlog`, all from the one `histarium-control-plane` image. Sandboxes are not part of
the Compose project: the host launcher (`launcher/`) starts each one on its own internal network and connects
only the proxy to it when the operator starts a project. Standard library only, so it runs as root with the
system `python3` from the repository root: `sudo python3 -m deploy <command>`.

Step-by-step install: `docs/admin-guide.md` (the dev VM: `docs/dev-vm.md`).

## Layout

| Path | What it is |
|---|---|
| `__main__.py` | `python3 -m deploy` entry point |
| `src/config.py` | `DeployConfig`: optional strict TOML (`examples/deploy.toml`, default path `/etc/histarium/deploy.toml`); the three uids, the three host groups, the loopback bind, memory limits; the fixed mounts of each container (`OPERATOR_MOUNTS`, `PROXY_MOUNTS`, `GITLOG_MOUNTS`) |
| `src/compose.py` | `generate_compose(config)` -> the Compose document (JSON); `render()` |
| `src/cli.py` | `build`, `up` (with `preflight`: the host layout), `down`, `logs`, `enroll`, `compose` |
| `seccomp.json` | the **sandbox** seccomp profile, used by the launcher (its sha256 is pinned in `launcher/examples/launcher.toml`) |
| `apparmor/histarium-sandbox` | the host AppArmor profile every sandbox runs under (loaded per `docs/admin-guide.md`, section 3.2) |
| `apparmor/histarium-operator`, `histarium-proxy`, `histarium-gitlog` | one host AppArmor profile per control-plane container (same install steps). Each allows signals under the stacked label `docker-default` breaks on (tini's "forwarding signal: Permission denied" on `docker restart`) and denies ptrace; the proxy's also denies the operator's paths (state, `/run/histarium`, `/srv/histarium`, the git worker's) and writes to the shared directory, and runs no shell; the git worker's denies every network family but Unix sockets and every Histarium path but its own |
| `tests/` | config validation, Compose output, CLI commands and the host checks (no Docker) |

## Commands

- `build [--no-cache] [--only control-plane|sandbox-base]`: `docker build` of
  `histarium-control-plane:latest` (`control_plane/Dockerfile`) and
  `histarium-sandbox-base:latest` (`sandbox/Dockerfile`), context = repo root.
  Project images (`FROM histarium-sandbox-base`) are built by the admin from the
  project's definition directory.
- `up [--skip-checks]`: checks the host layout first (`cli.preflight`): every mounted path exists; the
  directories that keep the containers apart have their owner, group and mode (`cli.layout`, below; the
  setgid bits make new files take the sharing group); `/var/lib/histarium-shared/credentials` exists;
  `launcher.sock` exists; the three groups exist; `control-plane.toml`'s `[uids]` equal the deploy uids; the
  three AppArmor profiles are loaded in enforce mode (`/sys/kernel/security/apparmor/profiles`). Then it pipes
  the document to `docker compose -p histarium -f - up -d --remove-orphans`. No Compose file is written to disk.
  Recreating the proxy drops its connections to running sandbox networks; restart running sandboxes
  afterwards.
- `down`, `logs [-f] [--tail N] [operator|proxy|gitlog]`: the same project via `docker compose`.
- `enroll`: `docker exec histarium-operator python -m src.operator_app.enroll` (prints a one-time passkey
  enrollment code, valid 10 minutes).
- `compose`: print the generated document.

## The services (`src/compose.py`)

Common to all three (and what the launcher checks for the proxy and the operator before every start):
numeric non-root `user`, `cap_drop: [ALL]`, no `cap_add`, `privileged: false`, `no-new-privileges`, its own
`apparmor=` profile, `read_only: true` with a small `noexec` `/tmp` tmpfs, `init: true`, memory and pids
limits, rotated logs, `restart: unless-stopped`, `pull_policy: never`, bind mounts with
`create_host_path: false` and host path = container path, a health check
(`python -m src.healthcheck <service>`). The operator also gets a `nofile` ulimit of 65536: it refuses to start
below 16384 (every watched workspace keeps a bounded number of descriptors open).

| Service | Container | uid | `group_add` | Network | Mounts (host = container; ro unless rw) |
|---|---|---|---|---|---|
| `operator` | `histarium-operator` | 10001 | `histarium-cp`, `histarium-proxy` | `histarium-operator` (bridge); `127.0.0.1:8090` published | `/var/lib/histarium` rw, `/var/lib/histarium-runs` rw, `/var/lib/histarium-shared` rw, `/var/lib/histarium-proxy/relay`, `/var/lib/histarium-gitlog/jobs` rw, `/var/lib/histarium-gitlog/run`, `/run/histarium`, `/srv/histarium/sandboxes`, `/srv/histarium/workspaces`, `/srv/histarium/attachments` rw, `/etc/histarium/credentials`, `/etc/histarium/control-plane.toml` |
| `proxy` | `histarium-proxy` | 10002 | `histarium-proxy` | `histarium-egress` (bridge); the launcher adds each sandbox network; 8080 not published | `/var/lib/histarium-shared` (ro), `/var/lib/histarium-proxy` rw, `/etc/histarium/credentials`, `/etc/histarium/control-plane.toml` |
| `gitlog` | `histarium-gitlog` | 10003 | `histarium-gitlog` | `network_mode: none` | `/var/lib/histarium-gitlog/jobs` (ro), `/var/lib/histarium-gitlog/run` rw |

The operator and the proxy are on different bridges, so the proxy cannot address the operator's port 8090
either; the operator's listener binds only its own network's address, which is where the loopback publish
forwards to (`control_plane/src/operator_app/listener.py`). The proxy starts after the operator (`depends_on`;
it reads `access.db` and uses the operator's RPC socket, and fails closed until they exist).

Host directories (`cli.layout`; `docs/admin-guide.md`, section 4.1, creates them):

| Path | Owner:group | Mode | Why |
|---|---|---|---|
| `/var/lib/histarium` | 10001:10001 | 0700 | the operator's state |
| `/var/lib/histarium-runs` | 10001:10001 | 0700 | recorded runs; must be a filesystem of its own (`up` checks the device differs from `/var/lib/histarium`) |
| `/var/lib/histarium-shared` (+ `credentials/`) | 10001:histarium-proxy | 2750 | the operator writes, the proxy reads (setgid: new files get the group) |
| `/var/lib/histarium-proxy` | 10002:10002 | 0700 | the proxy's logs |
| `/var/lib/histarium-proxy/relay` | 10002:histarium-cp | 2750 | the relay socket, for the operator |
| `/var/lib/histarium-gitlog/jobs` | 10001:histarium-gitlog | 0750 | the operator's `.git` copies, for the git worker; a filesystem of its own, apart from the state's and the runs' (`up` checks `st_dev`), since a copy is as large as the repository |
| `/var/lib/histarium-gitlog/run` | 10003:histarium-cp | 2750 | the git worker's socket, for the operator |
| `/etc/histarium/credentials` (+ `*.env`), `/etc/histarium/control-plane.toml` | root:histarium-proxy | 0750 / 0640 | read by the proxy and the operator |

## Tests

`(cd deploy && uv run --project .. python -m pytest tests)` (deploy has no
`pyproject.toml` of its own; it uses the root project's environment).
`uv run --project .. ruff check .` and `uv run --project .. mypy src`.
`tests/test_config.py` also checks that the mounts match the control plane's defaults and exactly what the
launcher's example config checks (`proxy_mounts`, `operator_mounts`).
