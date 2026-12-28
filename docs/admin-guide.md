# Histarium administrator guide

How to install Histarium on a Linux server, reach it from your devices, define sandboxes and run it day to day.
It assumes Ubuntu LTS and a shell with `sudo`. For building and testing the code, see
[developer-guide.md](developer-guide.md); for the threat model and what each control does, see
[security-overview.md](security-overview.md).

Status: the full install below has been run in the development VM (Lima, Ubuntu 26.10). It has **not yet been run
on a real server**, and the Tailscale steps (section 5) are untested so far.

## Contents

1. [What gets installed where](#1-what-gets-installed-where)
2. [Host requirements](#2-host-requirements)
3. [Installing the launcher](#3-installing-the-launcher)
4. [Installing the control plane](#4-installing-the-control-plane)
5. [Reaching the operator UI through Tailscale Serve](#5-reaching-the-operator-ui-through-tailscale-serve)
6. [Passkeys](#6-passkeys)
7. [Sandboxes](#7-sandboxes)
8. [Signing in to the providers](#8-signing-in-to-the-providers)
9. [Probes: after install and after every harness bump](#9-probes-after-install-and-after-every-harness-bump)
10. [Day to day](#10-day-to-day)
11. [Updating](#11-updating)
12. [Backups](#12-backups)
13. [Resetting the state](#13-resetting-the-state)
14. [Rotating credentials](#14-rotating-credentials)
15. [When something fails](#15-when-something-fails)

## 1. What gets installed where

```
Server (reached only over Tailscale)
├─ systemd: histarium-launcher   root; the only Docker user; /run/histarium/launcher.sock
├─ Tailscale Serve               HTTPS on the tailnet → 127.0.0.1:8090
├─ container histarium-operator  uid 10001: operator UI and API, supervisor, state; its own network only
├─ container histarium-proxy     uid 10002: sandbox-facing proxy; egress network + each sandbox's network
├─ container histarium-gitlog    uid 10003: commit reader; no network
└─ container histarium-sbx-<name> uid 1000: one per sandbox, started by the launcher on its own internal network
```

| Path | What | Owner |
| --- | --- | --- |
| `/opt/histarium` | the repository (code, launcher venv) | root, not writable by others |
| `/etc/histarium/launcher.toml`, `seccomp.json` | launcher config and the sandbox seccomp profile | root |
| `/etc/histarium/control-plane.toml`, `credentials/` | control-plane config, optional API keys | root:histarium-proxy |
| `/etc/histarium/deploy.toml` | optional deploy settings | root |
| `/etc/apparmor.d/histarium-*` | four AppArmor profiles | root |
| `/etc/systemd/system/histarium-launcher.service`, `/etc/tmpfiles.d/histarium-launcher.conf` | the launcher unit and its runtime directory | root |
| `/srv/histarium/sandboxes/<name>/` | sandbox definitions (a git repository) | root |
| `/srv/histarium/workspaces/<name>/` | each sandbox's workspace, mounted at `/workspace` | uid 1000 |
| `/srv/histarium/attachments/<name>/` | uploads, read-only at `/attachments` | made by the launcher |
| `/srv/histarium/harness-state/<name>/` | harness conversations, at `/harness-state` | made by the launcher, uid 1000 |
| `/var/lib/histarium` | the operator's state: `state.db`, `access.db`, sign-ins, activity logs | 10001 |
| `/var/lib/histarium-runs` | recorded runs (own filesystem) | 10001 |
| `/var/lib/histarium-shared` | what the operator publishes to the proxy | 10001:histarium-proxy |
| `/var/lib/histarium-proxy` | the proxy's logs, relay socket, userinfo CA | 10002 |
| `/var/lib/histarium-gitlog` | `.git` copies (own filesystem) and the git worker's socket | see section 4.1 |
| `/run/histarium` | launcher socket, runner secrets | root:histarium-cp |

## 2. Host requirements

- **Kernel with Landlock ABI 6 or later: Linux 6.12+.** Every harness session runs under Landlock and fails closed
  below ABI 6. Ubuntu 24.04's GA kernel (6.8) and the 24.04.2 HWE kernel (6.11) are not enough; use the current
  24.04 HWE kernel (6.14 or later) or 26.04. Landlock must be in the active LSM list:
  `cat /sys/kernel/security/lsm` includes `landlock`.
- **Docker Engine 28.0 or later**, with the Compose plugin, from Docker's apt repository. Needed for isolated gateway
  mode on internal networks (the host gets no address on a sandbox's network). Older engines are refused.
  `sudo docker version --format '{{.Server.Version}}'`.
- **cgroup v2**: `sudo docker info --format '{{.CgroupVersion}}'` prints `2` (Ubuntu's default).
- **AppArmor enabled**: `sudo aa-status` works and `/sys/kernel/security/apparmor/profiles` is readable. Each
  control-plane container and every sandbox runs under its own profile; `deploy up` refuses without them.
- **systemd**, `git`, `python3` (3.11 or later; the deploy CLI uses only the standard library), `socat` (smoke test)
  and [uv](https://docs.astral.sh/uv/) for root (the launcher's environment; uv fetches Python 3.12 itself).
- **Two filesystems of their own** for `/var/lib/histarium-runs` (recordings have no size cap) and
  `/var/lib/histarium-gitlog/jobs` (`.git` copies, as large as the repositories). A disk partition or an LVM volume
  each; a loop-mounted image file works too (section 4.1). `deploy up` refuses when either shares a device with the
  state directory or each other.
- **Tailscale** for operator access (section 5). Nothing else should be exposed: block inbound traffic except over
  `tailscale0`.
- **uid 1000.** Sandboxes run as `1000:1000`, which without user namespaces is the same uid on the host. On a
  machine where uid 1000 is a real login user, that user owns everything a sandbox writes. Prefer a server where
  uid 1000 is no one (a dedicated sandbox uid is on the roadmap).
- Never add any user or service to the `docker` group: that would bypass the launcher.

```bash
uname -r
cat /sys/kernel/security/lsm
sudo docker version --format '{{.Server.Version}}' && sudo docker compose version
sudo docker info --format '{{.CgroupVersion}}'
sudo aa-status | head -3
sudo apt-get install -y git python3 socat
curl -LsSf https://astral.sh/uv/install.sh | sudo env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh
```

## 3. Installing the launcher

The launcher is a small root service and the only Histarium component with Docker access. It accepts six actions
over a Unix socket (start, stop, freeze, thaw, kill, status), only for sandboxes defined on the host, and always
applies the hardened container settings. Its code is `launcher/` (`launcher/AGENTS.md`).

### 3.1 Groups and code

```bash
sudo groupadd --system histarium-cp       # launcher socket, runner secrets, attachments: the operator only
sudo groupadd --system histarium-proxy    # config, API keys, the shared directory: proxy and operator
sudo groupadd --system histarium-gitlog   # the git worker's jobs directory
sudo git clone <repository URL> /opt/histarium
sudo chown -R root:root /opt/histarium && sudo chmod -R go-w /opt/histarium
cd /opt/histarium/launcher && sudo uv sync --frozen --no-editable
```

`--no-editable` installs the launcher and its copy of `shared_data` into `/opt/histarium/launcher/.venv`, so the
service needs no `PYTHONPATH`. The service runs that venv as root, so the tree must not be writable by anyone else.
Only the operator container joins `histarium-cp`; the launcher refuses to start sandboxes if the proxy does.

### 3.2 Directories, seccomp and AppArmor profiles

```bash
sudo install -d -m 0755 -o root -g root /srv/histarium /srv/histarium/sandboxes /srv/histarium/workspaces \
     /srv/histarium/attachments /srv/histarium/harness-state /etc/histarium
sudo install -m 0644 /opt/histarium/deploy/seccomp.json /etc/histarium/seccomp.json
sudo install -m 0644 /opt/histarium/launcher/examples/launcher.toml /etc/histarium/launcher.toml
sha256sum /etc/histarium/seccomp.json      # must equal seccomp_profile_sha256 in launcher.toml
for p in histarium-sandbox histarium-operator histarium-proxy histarium-gitlog; do
  sudo install -m 0644 /opt/histarium/deploy/apparmor/$p /etc/apparmor.d/$p && sudo apparmor_parser -r -W /etc/apparmor.d/$p
done
```

- **seccomp** (`deploy/seccomp.json`): every sandbox runs under it. Unlisted syscalls fail with EPERM; `clone` cannot
  create namespaces, `clone3` returns ENOSYS, io_uring is unavailable and `socket` is limited to AF_UNIX, AF_INET,
  AF_INET6 and AF_NETLINK. The launcher pins its sha256 (`seccomp_profile_sha256`) and re-checks it before every
  start: when the profile changes, install the new file and update the hash.
- **AppArmor**: `histarium-sandbox` for every sandbox; `histarium-operator`, `histarium-proxy` and `histarium-gitlog`
  for the control-plane containers. The proxy's profile denies the operator's paths and runs no shell; the git
  worker's denies every network family but Unix sockets. `apparmor_parser -r` replaces a loaded profile; recreate
  the containers that use it afterwards.

The launcher refuses to run unless the definitions root, every `sandbox.yaml` and its folder, the workspace root,
the seccomp profile and the Docker CLI are owned by root and not group- or world-writable. The attachments root,
the harness-state root and the runner-secrets directory must be owned by root and not group- or world-writable, so
neither the control plane nor a sandbox can swap a per-sandbox folder for a symlink.

### 3.3 `launcher.toml`

`/etc/histarium/launcher.toml` (`launcher/examples/launcher.toml`). Unknown keys are errors. The example is right for
a standard install; the settings:

| Setting | Default | Meaning |
| --- | --- | --- |
| `seccomp_profile_sha256` | required | sha256 of `seccomp_profile`; checked before every start |
| `operator_uid`, `proxy_uid` | required | the containers' uids (10001, 10002, as in `deploy.toml`); only `operator_uid` may thaw |
| `definitions_root`, `workspace_root`, `attachments_root`, `harness_state_root` | `/srv/histarium/...` | the roots; absolute, none inside another |
| `runner_secrets_dir`, `socket_path` | `/run/histarium/...` | the runtime directory (section 3.4) |
| `seccomp_profile`, `docker_binary` | `/etc/histarium/seccomp.json`, `/usr/bin/docker` | |
| `proxy_container`, `operator_container` | `histarium-proxy`, `histarium-operator` | the containers checked before every start |
| `control_plane_group` | `histarium-cp` | socket and runner-secret group |
| `proxy_apparmor_profile`, `operator_apparmor_profile` | `histarium-proxy`, `histarium-operator` | profiles the containers must run under |
| `[proxy_mounts]`, `[operator_mounts]` | as in the example | exactly the bind mounts each container must have (they match `deploy`) |
| `allowed_peer_uids` | `[]` | set to `[10001]` to accept socket connections from the operator only |
| `allow_root_peer` | `false` | peer uid 0 is refused unless true |
| `stop_timeout_seconds` | 10 | SIGTERM grace before SIGKILL on stop (max 60) |
| `require_isolated_gateway` | `true` | keep it; `false` allows Docker < 28 with a `SECURITY` warning on every start |

Before every start the launcher inspects both control-plane containers and checks each against its contract:
running, exactly its uid with a non-zero primary gid, all capabilities dropped, unprivileged, read-only root,
`--init`, `no-new-privileges`, seccomp not unconfined, its AppArmor profile, its own namespaces, no host network,
no devices, exactly its bind mounts, the operator (only) in `histarium-cp`, the operator on no sandbox network. Any
difference refuses the start (`control_plane_contract` or `operator_on_sandbox_network`, shown in the UI; the
journal lists every problem).

### 3.4 The service and its runtime directory

```bash
sudo /opt/histarium/launcher/.venv/bin/python -P -m histarium_launcher --config /etc/histarium/launcher.toml check
sudo install -m 0644 /opt/histarium/launcher/systemd/histarium-launcher.tmpfiles /etc/tmpfiles.d/histarium-launcher.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/histarium-launcher.conf
sudo install -m 0644 /opt/histarium/launcher/systemd/histarium-launcher.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now histarium-launcher
ls -ld /run/histarium /run/histarium/runner-secrets   # drwxr-x--- root histarium-cp
ls -l /run/histarium/launcher.sock                    # srw-rw---- root histarium-cp
```

The tmpfiles entry creates `/run/histarium` and `/run/histarium/runner-secrets` (0750, root:histarium-cp) early at
every boot, before Docker starts. The operator container bind-mounts `/run/histarium`, and Docker restarts it at
boot (`restart: unless-stopped`), possibly before the launcher has started; without the entry Docker fails the
mount ("open /run/histarium: no such file or directory") and the operator stays down. The launcher's unit then
keeps the same directory (`RuntimeDirectoryPreserve=yes`) and creates its socket there.

The unit runs as root with a reduced capability set, a read-only filesystem except the workspace, attachments and
harness-state roots (`ReadWritePaths=`), and no IP networking. If you change the roots in `launcher.toml`, update
`ReadWritePaths=`; keep the roots out of `/home` (`ProtectHome=yes`). Stopping or restarting the service never
stops sandboxes; they belong to dockerd. The service validates its config at start and refuses to run on an error.

Smoke test (as root it would be refused: peer uid 0):

```bash
printf '{"action":"status","sandbox":"demo"}\n' | \
  sudo setpriv --reuid 65534 --regid "$(getent group histarium-cp | cut -d: -f3)" --clear-groups \
  socat - UNIX-CONNECT:/run/histarium/launcher.sock
```

(`setpriv`, not `sudo -u nobody -g histarium-cp`: some sudoers rules, such as Lima's, allow no group switch.)

### 3.5 Sandbox networks

Each `histarium-sbx-<name>` network is created `--internal`, with IPv6 off and
`com.docker.network.bridge.gateway_mode_ipv4=isolated`: the host has no address on it, so a sandbox can reach only
the proxy, which the launcher attaches with the alias `control-plane`. A launcher-made network whose options drift
is recreated while only the proxy is attached; any other container on it, the operator above all, refuses the
start. Networks are kept after stop and reused.

## 4. Installing the control plane

### 4.1 Directories and filesystems

Ownership keeps the three containers apart (`deploy/AGENTS.md`, "Host directories"); `deploy up` checks it.

```bash
sudo install -d -m 0700 -o 10001 -g 10001 /var/lib/histarium                      # operator state
sudo install -d -m 2750 -o 10001 -g histarium-proxy /var/lib/histarium-shared \
     /var/lib/histarium-shared/credentials                                         # operator writes, proxy reads
sudo install -d -m 0700 -o 10002 -g 10002 /var/lib/histarium-proxy                # the proxy's state
sudo install -d -m 2750 -o 10002 -g histarium-cp /var/lib/histarium-proxy/relay    # relay socket, for the operator
sudo install -d -m 0755 -o root -g root /var/lib/histarium-gitlog
sudo install -d -m 2750 -o 10003 -g histarium-cp /var/lib/histarium-gitlog/run     # the git worker's socket
sudo install -m 0640 -o root -g histarium-proxy /opt/histarium/control_plane/examples/control-plane.toml \
     /etc/histarium/control-plane.toml
sudo install -d -m 0750 -o root -g histarium-proxy /etc/histarium/credentials
```

The two filesystems of their own. On a server, use a partition or an LVM volume for each and mount it with
`nodev,nosuid,noexec`; with spare space only, a loop-mounted image works (size them for your runs and
repositories):

```bash
# Recorded runs (no size cap; filling this never stops the security state):
sudo fallocate -l 50G /var/lib/histarium-runs.img && sudo chmod 0600 /var/lib/histarium-runs.img
sudo mkfs.ext4 -q -m 0 /var/lib/histarium-runs.img
sudo install -d -m 0755 /var/lib/histarium-runs
echo '/var/lib/histarium-runs.img /var/lib/histarium-runs ext4 loop,nodev,nosuid,noexec 0 2' | sudo tee -a /etc/fstab
sudo systemctl daemon-reload && sudo mount /var/lib/histarium-runs
sudo chown 10001:10001 /var/lib/histarium-runs && sudo chmod 0700 /var/lib/histarium-runs

# .git copies the commit log is read from (as large as the repositories):
sudo fallocate -l 10G /var/lib/histarium-gitlog-jobs.img && sudo chmod 0600 /var/lib/histarium-gitlog-jobs.img
sudo mkfs.ext4 -q -m 0 /var/lib/histarium-gitlog-jobs.img
sudo install -d -m 0755 /var/lib/histarium-gitlog/jobs
echo '/var/lib/histarium-gitlog-jobs.img /var/lib/histarium-gitlog/jobs ext4 loop,nodev,nosuid,noexec 0 2' | sudo tee -a /etc/fstab
sudo systemctl daemon-reload && sudo mount /var/lib/histarium-gitlog/jobs
sudo chown 10001:histarium-gitlog /var/lib/histarium-gitlog/jobs && sudo chmod 0750 /var/lib/histarium-gitlog/jobs
```

### 4.2 `control-plane.toml`

`/etc/histarium/control-plane.toml` (`control_plane/examples/control-plane.toml`) is read by the operator and the
proxy. Unknown keys are errors. Keep every path at its default (the container mounts are fixed) and `[uids]` equal
to the deploy uids. What you must set or check:

| Setting | Value |
| --- | --- |
| `[sandbox_facing] max_held_bytes_per_sandbox` | required, no default: bytes of in-flight model replies the proxy may hold for one frozen sandbox (the example's 64 MiB is fine) |
| `[operator] origin` | the exact origin the browser uses: `https://<host>.<tailnet>.ts.net` behind Tailscale Serve (section 5); `http://localhost:8090` only for local testing |
| `[operator] rp_id` | the WebAuthn RP ID: the origin's host name (`<host>.<tailnet>.ts.net`). Passkeys are bound to it; changing it means enrolling again |
| `[operator] check_host` | `true`: the `Host` header must be the origin's host |
| `[uids]` | `operator = 10001`, `proxy = 10002`, `gitlog = 10003` (`deploy up` compares them with `deploy.toml`) |
| `[sandbox_facing] max_body_bytes` | at most 12 MiB (12582912) |
| `[web_push] contact` | optional: `mailto:<your address>` turns on Web Push notifications (section 10). Push services may write to it about this server. Without the section there are none |

Everything else has working defaults (rate limits, timeouts, provider upstreams, the sign-in clients).

### 4.3 API keys (optional)

Each provider has one credential mode. Without a key file, the control plane signs in itself from the UI
(section 8). With a key, there is no sign-in for that provider; a key and a sign-in for the same provider at once
stop the control plane. Google has no key mode (a `google.env` stops the proxy).

```bash
read -rs KEY
printf 'ANTHROPIC_API_KEY=%s\n' "$KEY" | sudo tee /etc/histarium/credentials/anthropic.env >/dev/null  # or OPENAI_API_KEY in openai.env
unset KEY
sudo chown root:histarium-proxy /etc/histarium/credentials/anthropic.env
sudo chmod 0640 /etc/histarium/credentials/anthropic.env
```

### 4.4 Build and start

```bash
cd /opt/histarium
sudo python3 -m deploy build      # histarium-control-plane:latest and histarium-sandbox-base:latest
sudo python3 -m deploy up         # checks the host layout, [uids] and the AppArmor profiles, then starts the three containers
sudo docker ps --filter name=histarium-   # histarium-operator, histarium-proxy, histarium-gitlog (healthy)
curl -s http://127.0.0.1:8090/health      # {"status":"ok"}
```

`deploy` is standard-library Python run as root from the repository root. Its commands: `build [--no-cache]
[--only control-plane|sandbox-base]`, `up`, `down`, `logs [-f] [operator|proxy|gitlog]`, `enroll`, `compose`
(prints the generated Compose document; nothing is written to disk). Its optional config is
`/etc/histarium/deploy.toml` (`deploy/examples/deploy.toml`: uids, groups, the loopback bind and port, memory
limits); the defaults match everything above. The operator port is published on `127.0.0.1:8090` only.

Checks: `sudo docker inspect -f '{{.AppArmorProfile}}' histarium-proxy` prints `histarium-proxy` (likewise the
others), and `sudo docker network inspect histarium-egress` does not list the operator.

## 5. Reaching the operator UI through Tailscale Serve

**Untested so far on a real server.** The commands are from Tailscale's documentation
([Tailscale Serve](https://tailscale.com/kb/1242/tailscale-serve), [Serve](https://tailscale.com/kb/1312/serve),
[Enabling HTTPS](https://tailscale.com/kb/1153/enabling-https)) as of December 2026; check them against the
current pages.

The operator port stays bound to host loopback (`operator_bind = "127.0.0.1"` in `deploy.toml`). Tailscale Serve
terminates HTTPS on the tailnet with a certificate for the machine's tailnet name and proxies to it, so the UI is
reachable only from your tailnet and passkeys get a real HTTPS origin.

1. Install Tailscale and join the tailnet ([install docs](https://tailscale.com/kb/1031/install-linux)):

   ```bash
   curl -fsSL https://tailscale.com/install.sh | sh
   sudo tailscale up
   ```

2. In the admin console, open the **DNS** page, make sure MagicDNS is enabled, and under **HTTPS Certificates**
   select **Enable HTTPS**. The machine's name and the tailnet's DNS name are then published in the public
   Certificate Transparency log; do not use a name that says something sensitive. Serve needs this.
3. Serve the operator port in the background (it persists across reboots):

   ```bash
   sudo tailscale serve --bg --https=443 127.0.0.1:8090
   tailscale serve status            # shows https://<host>.<tailnet>.ts.net/ → http://127.0.0.1:8090
   ```

   To stop serving: `sudo tailscale serve --https=443 off` (or `sudo tailscale serve reset` to clear all Serve
   config).
4. Set the origin in `/etc/histarium/control-plane.toml`, then `sudo python3 -m deploy up`:

   ```toml
   [operator]
   origin = "https://<host>.<tailnet>.ts.net"
   rp_id = "<host>.<tailnet>.ts.net"
   ```

   With an HTTPS origin the operator sends HSTS. Passkeys enrolled under another RP ID (for example `localhost`) do
   not carry over: enroll again (section 6).
5. Open `https://<host>.<tailnet>.ts.net` from a device on the tailnet.

Notes:

- Serve adds identity headers (`Tailscale-User-Login`, `Tailscale-User-Name`, `Tailscale-User-Profile-Pic`).
  Histarium ignores them: only the passkey session authenticates.
- Histarium checks that the `Host` header equals the origin's host. If requests fail with a host error behind
  Serve, Serve is rewriting `Host`: set `check_host = false` (the exact `Origin` check still applies) and report it.
- Keep inbound traffic closed except through Tailscale (for example `ufw default deny incoming`, `ufw allow in on
  tailscale0`). Do not use Tailscale Funnel: it would publish the UI to the internet.

## 6. Passkeys

Passkeys (WebAuthn with user verification) are the only operator credential.

```bash
cd /opt/histarium && sudo python3 -m deploy enroll   # one-time code, valid 10 minutes, single use
```

Open the operator origin, choose "Create passkey", enter the code and a device name, and confirm with the
device's authenticator. Afterwards "Sign in with passkey" works with it. Add further devices from Settings while
signed in (that needs a passkey confirmation) or with a new code.

The session cookie is `Secure`, `HttpOnly`, `SameSite=Strict`; it idle-expires after 2 hours and expires after 12.
These actions each need a fresh passkey confirmation for that one action: shutting down a frozen or cut-off
sandbox, Resume, starting a sandbox after a security stop, toggling approval holds, approving an outbound
connection, adding or removing a device, signing in to a provider, deleting a past run.

## 7. Sandboxes

A sandbox is a project and the trust boundary: one container, one workspace, its own network and policy. It is
defined on the host only; the UI shows definitions read-only and never edits them.

### 7.1 A new sandbox

Start every sandbox from the template folder (`sandbox.yaml`, a minimal `Dockerfile` and the standard
`.dockerignore`, which keeps `sandbox.yaml`, itself and `.git` out of the image build):

```bash
NAME=demo
sudo cp -r /opt/histarium/launcher/examples/sandbox-template /srv/histarium/sandboxes/$NAME
sudo chown -R root:root /srv/histarium/sandboxes/$NAME && sudo chmod -R go-w /srv/histarium/sandboxes/$NAME
sudo sed -i -e "s/^name: example/name: $NAME/" -e "s/^workspace: example/workspace: $NAME/" \
     -e "s/histarium-sandbox-example/histarium-sandbox-$NAME/" /srv/histarium/sandboxes/$NAME/sandbox.yaml
sudoedit /srv/histarium/sandboxes/$NAME/sandbox.yaml
```

For example:

```bash
sudo tee /srv/histarium/sandboxes/demo/sandbox.yaml >/dev/null <<'EOF'
name: demo
workspace: demo
harnesses: [claude-code]
image: histarium-sandbox-demo:latest
extra_domains: [pypi.org, files.pythonhosted.org]
limits: {memory_mib: 4096, cpus: 2, pids: 1024}
# Required: a frozen sandbox not resumed within this many minutes is shut down (container destroyed).
security: {freeze_timeout_minutes: 60}
# Optional: the author and committer of the agents' commits (.git/config is read-only in the sandbox,
# so without this git guesses an identity or refuses to commit).
# git_identity: {name: Demo Agents, email: demo-agents@example.com}
# Suggested secret rules (the only secret rules there are; keep or delete). A request that matches
# one is refused (block); anything not covered here may leave the sandbox unnoticed. A regex must
# match a bounded length (no *, + or {n,}: write {20,256}), so recorded files of any size can be
# redacted in pieces exactly as whole.
secret_rules:
  - name: anthropic-key
    action: block
    regex: 'sk-ant-[a-z]{2,8}[0-9]{2}-[A-Za-z0-9_-]{20,256}'
  - name: aws-access-key
    action: block
    regex: 'AKIA[0-9A-Z]{16}'
  - name: private-key
    action: block
    regex: '-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----'
EOF
```

### 7.2 `sandbox.yaml` reference

The schema is `shared_data/definitions.py` (`ProjectDefinition`); it is strict and unknown keys are refused.

| Key | Required | Meaning |
| --- | --- | --- |
| `name` | yes | a slug; must equal the folder name |
| `workspace` | yes | the folder under `/srv/histarium/workspaces`, mounted read-write at `/workspace`. A workspace another definition names or another running sandbox mounts refuses the start; so does a symlink |
| `harnesses` | yes | any of `claude-code`, `codex`, `antigravity`. Decides which model providers (Anthropic, OpenAI, Google) the sandbox can reach. Changing it means editing the definition and restarting the sandbox |
| `image` | yes | the project image (section 7.4); must exist locally (`--pull never`) and declare no `VOLUME` |
| `security.freeze_timeout_minutes` | yes | 1 to 10080: a frozen sandbox not resumed within it is shut down |
| `extra_domains` | no | up to 64 exact host names reachable on port 443 through the forward proxy. Each is a **trusted data sink**: anything in the workspace can be sent there. Never list dual-use hosts such as `github.com` or paste sites |
| `secret_rules` | no | up to 128 rules, each `name`, `action` (`warn`: record and send; `block`: refuse; `stop_sandbox`: refuse and freeze the sandbox) and exactly one matcher: `contains` (literal, 4 to 4096 characters), `regex` (Python `re`, bounded length) or `shell_sets` (a shell command that sets or exports that environment variable). The most severe matching action applies. Rules are per sandbox; there are no global rules |
| `limits` | no | `memory_mib` (512 to 262144, default 16384), `cpus` (0.25 to 128, default 8), `pids` (64 to 32768, default 1024) |
| `git_identity` | no | `name` and `email` for the agents' commits |
| `recording` | no | `exclude`: up to 32 workspace paths (a file, or a directory and everything below it: `data/`, `.venv/`, `runs/cache`) the run recorder neither reads nor watches, for generated data, environments and checkpoints that would fill the recordings volume. A blind spot in the record: what agents write there is seen only through their tool calls, and a script kept there and run is recorded as its command only. Plain paths; not `.git`. The workspace's `.gitignore` is not consulted (agents write it) |
| `budget` | no | per run: `tokens` (at least 1000) and/or `tool_calls` (at least 1). Tokens are the providers' own counts: input without prompt-cache reads, plus output (reasoning included). Past either, the proxy holds the next model request (up to 4 minutes, then a retryable 429) until the operator continues the run; each Continue allows one more budget from what was used. Without it, runs are counted and never held |
| `mcp_tools` | no | up to 32 MCP servers. `kind: sandbox` with `name` and `command` (an argv list) runs inside the cage as the harness's child, with no extra environment or credentials. `kind: trusted` (control-plane actions such as the oracle) is in the schema but not built yet |

Independent of the rules, the exact credentials the control plane holds trigger `stop_sandbox` wherever they appear
in a request (the credential tripwire).

### 7.3 Definitions in git and `check`

Keep `/srv/histarium/sandboxes/` a root-owned git repository so every policy change has history:

```bash
cd /srv/histarium/sandboxes
sudo git init -q -b main
sudo git add -A && sudo git -c user.name="$USER" -c user.email="$USER@localhost" commit -qm "Add demo"
sudo /opt/histarium/launcher/.venv/bin/python -P -m histarium_launcher check          # or: check demo
```

`check` validates `launcher.toml` and the host layout (exit 2 on a problem), then reads every definition exactly as
a start would and prints each sandbox's effective policy: the workspace path, harnesses with their providers and
endpoints, extra domains, secret rule names and actions, MCP tools, limits, freeze timeout, git identity, image, the
definition digest the runs record, and the git state of the definitions (uncommitted changes are listed). An
invalid definition, or a folder without the standard `.dockerignore`, makes it exit 1 with the exact error. It
changes nothing. Run it after every definition change, before Start. The launcher, the control plane and `check`
skip hidden entries such as `.git`.

### 7.4 Project images

The template's `Dockerfile` is `FROM histarium-sandbox-base:latest`; add the project's dependencies there, ideally
from a hash-pinned lockfile kept in the folder (`COPY` is fine; only `sandbox.yaml` is kept out):

```bash
sudo docker build -t histarium-sandbox-demo:latest /srv/histarium/sandboxes/demo
```

Rebuild every project image (`--no-cache` after a base change) whenever `deploy build` rebuilt the base image.
Package registries are better baked into the image than listed in `extra_domains`.

### 7.5 Workspaces

The workspace belongs to the sandbox's uid. Initialise git on the host before the first start: the launcher mounts
`.git/config` and `.git/hooks` read-only, so `git init` inside the sandbox fails.

```bash
sudo install -d -m 0755 -o 1000 -g 1000 /srv/histarium/workspaces/demo
sudo setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/tmp git -C /srv/histarium/workspaces/demo init -q -b main
```

(`setpriv`, not `sudo -u`: uid 1000 may have no passwd entry.) SHA-1 and SHA-256 repositories both work (`git init --object-format=sha256`); the
recorder reads the format from the ids the refs name.

Protected paths, mounted read-only over the writable workspace (missing ones get inert placeholders, created as the
workspace owner): `.git/hooks`, `.git/config`, `.envrc`, `.vscode`, and `.agents`, `.agent`, `_agents`, `_agent`. A
symlink, special or hard-linked file there refuses the start.

**Never run `git`, an editor's automation or anything else from a workspace on the host.** Its contents are
agent-written and untrusted; git also follows redirections the sandbox can still write (such as `.git/commondir`).
The same applies to `/srv/histarium/harness-state/` (harness conversations; delete a sandbox's folder to forget
them). The operator reads workspaces as "other": a file the agent makes `0600` shows as unreadable in the UI.

## 8. Signing in to the providers

Credentials never enter a sandbox. Each harness session holds only an opaque per-session token, and the proxy swaps
in the real credential. The control plane signs in on its own, from the UI:

1. In a sandbox, choose "+ New session" and a harness. The UI first asks the control plane for the provider's
   status (`ok`, `needs_sign_in`, `unreachable`; cached 30 s). Unreachable: a dialog says why and nothing starts.
2. Needs sign-in: confirm with your passkey, then:
   - **Claude (Claude Code)**: open "Anthropic's sign-in page", sign in, paste back the code the page shows (the
     flow of `claude setup-token`; the token lasts a year).
   - **ChatGPT (Codex)**: open the URL shown and enter the one-time code (device-code flow). If ChatGPT refuses
     device codes, enable device code sign-in for Codex in the account's security settings. Use a login of the
     control plane's own; never copy `~/.codex/auth.json` from another machine (refresh tokens rotate).
   - **Google (Antigravity CLI)**: open "Google's sign-in page", sign in to the account agy should use, paste the
     code (or the page's whole address).
3. The session opens.

Where they live: what the proxy injects is in `/var/lib/histarium-shared/credentials/` (0640, uid 10001, group
`histarium-proxy`; the operator writes, the proxy reads). The ChatGPT and Google logins with their refresh tokens
stay with the operator in `/var/lib/histarium/credentials/` (0600); the operator refreshes them and publishes only
the access token. A provider refusing a credential mid-session marks its sessions ("sign in again"), which opens the
same dialog.

## 9. Probes: after install and after every harness bump

Two scripts in `checks/` verify containment on the real host. Run both after installing, after every update of the
sandbox image, and after every harness version bump.

- **Image probe** (`checks/probe-image.sh`, as a user who can run Docker or with `sudo`; no credentials): builds
  `histarium-sandbox-base:probe` and checks the image (pinned harness versions, read-only installs, no credential
  files, no build files) and the cage in a hardened container (Landlock ABI, the runner's secrets unreadable from the
  harness, the runner unkillable, port 7000 held); then drives Claude Code, Codex and Antigravity CLI through the
  runner under the cage against fake providers (only allowlisted calls, only the session token as the bearer, hooks,
  interrupt, resume). It loads the sandbox AppArmor profile with `sudo`. Options: `SKIP_BUILD=1`, `CODEX_ONLY=1`,
  `AGY_ONLY=1`, `SECCOMP=unconfined` (to isolate a seccomp problem).

  ```bash
  cd /opt/histarium && bash checks/probe-image.sh
  ```

- **Isolation probe** (`checks/probe-isolation.sh`, against a sandbox the launcher started from the UI): one line per
  host path that must not be visible inside (`/srv/histarium`, `/etc/histarium`, `/var/lib/histarium*`,
  `/run/histarium`, the profiles, `/opt/histarium/deploy`, the Docker socket); only the proxy on the sandbox's
  network and the operator's name unresolvable; no `sandbox.yaml` in the image or the running sandbox; the
  protected workspace paths, `/attachments` and the root filesystem read-only.

  ```bash
  sudo bash /opt/histarium/checks/probe-isolation.sh demo
  ```

Every line must say PASS. After a harness bump, also follow [harness-notes.md](harness-notes.md), section 4.

## 10. Day to day

The operator UI, per sandbox: **Start** begins a run; **Terminals** has one live terminal per harness session
("+ New session", Interrupt types the harness's own interrupt key, Attach uploads a file to `/attachments` and types
its path, Close ends the session); **Agent graph**, **File changes** and **Commits** show the run at the player's
time; **Runs** in the menu lists past runs, which replay the same views. The Guide (?) explains every part.

- **Shut down** (⏻) ends the sessions and removes the container; the workspace and harness state are kept.
  Conversations continue with each harness's own resume (`/resume`) in a new session.
- **Emergency freeze** (⏸) cuts off the sandbox's access at once (tokens kept but refused, approvals canceled,
  streams and tunnels closed) and pauses the container. A `stop_sandbox` secret rule or the credential tripwire does
  the same. The header shows the countdown to the freeze timeout.
- **Resume** (▶, passkey) names what froze the sandbox and when; after the launcher confirms the container runs
  again, the same sessions continue. In-flight model replies held during the freeze are delivered. Only the operator
  can resume; nothing in a sandbox and nothing the proxy can do lifts a freeze.
- **Freeze timeout**: a frozen sandbox not resumed within `security.freeze_timeout_minutes` is shut down
  (`freeze_timed_out` event, run sealed as "frozen, then shut down after the timeout").
- **Budget reached** (with `budget` in `sandbox.yaml`): a banner names the run's use and the next model request
  waits. **Continue** (passkey) allows one more budget; events `budget_reached` and `budget_continued`. A request
  held longer than 4 minutes gets a retryable 429, so a harness may report an error; send the turn again after
  continuing. A sandbox's Details show its budget and the live run's use.
- **Shut down while frozen** destroys the frozen container without thawing it and needs a passkey. After a freeze
  ends in a shut down, the sandbox stays cut off and the next Start needs a passkey.
- **Security events** appear in the bar at the bottom: refused connections (`egress_denied`), refused provider
  features (`provider_denied`), secret rule matches, stops. Approval holds (when turned on) ask before a new
  outbound connection; an approval permits that one request only.
- **Notifications** (with `[web_push]`): Settings › "Notifications on this device" asks the browser for permission
  and subscribes it; "Send a test notification" checks the path. A notification says only approval needed, turn
  finished or failed, or security stop; tapping it opens that session's terminal. On an iPhone or iPad, add the
  operator page to the home screen first (Share › Add to Home Screen) and turn notifications on from there: Safari
  tabs cannot get Web Push. The operator container needs outbound HTTPS to the browsers' push services
  (`fcm.googleapis.com`, `updates.push.services.mozilla.com`, `*.push.apple.com`, `*.notify.windows.com`).
  Removing a passkey stops notifications to the browsers it turned them on for.
- **Runs**: a run is everything from Start to Shut down. Every model exchange, tool call and result, every version
  of every changed workspace file and every commit is recorded, redacted with the sandbox's rules, and sealed when
  the run ends. Delete a past run from its menu (passkey); the live run cannot be deleted.

## 11. Updating

Histarium never migrates stored state. When a release needs new state, the control plane refuses to start and
says so (`deploy logs`); reset it then (section 13).

```bash
cd /opt/histarium && sudo git pull && sudo chmod -R go-w /opt/histarium
cd /opt/histarium/launcher && sudo uv sync --frozen --no-editable
sudo install -m 0644 /opt/histarium/launcher/systemd/histarium-launcher.service /etc/systemd/system/
sudo install -m 0644 /opt/histarium/launcher/systemd/histarium-launcher.tmpfiles /etc/tmpfiles.d/histarium-launcher.conf
sudo systemctl daemon-reload && sudo systemctl restart histarium-launcher
cd /opt/histarium && sudo python3 -m deploy build && sudo python3 -m deploy up
sudo docker build --no-cache -t histarium-sandbox-demo:latest /srv/histarium/sandboxes/demo   # each project image
```

Then shut down and start each running sandbox (new image). Also:

- When `deploy/seccomp.json` changed: install it to `/etc/histarium/seccomp.json` and set `seccomp_profile_sha256`
  in `/etc/histarium/launcher.toml` to its new sha256 before restarting the launcher (`check` confirms it).
- When a profile under `deploy/apparmor/` changed: reinstall and reload it (section 3.2) and recreate the containers
  that use it (`deploy up`; sandboxes at their next start).
- When `launcher/examples/launcher.toml` or `control_plane/examples/control-plane.toml` gained a required key: add
  it to your copy (both refuse unknown and missing required keys).
- Recreating the proxy container drops its connections to sandbox networks: shut down and start running sandboxes
  afterwards.
- After a sandbox image or harness change, run the probes (section 9).

## 12. Backups

State (back it up; stop the control plane with `sudo python3 -m deploy down` first so the SQLite files are
consistent):

| Path | Contents | Lost without it |
| --- | --- | --- |
| `/srv/histarium/workspaces/` | the projects' work | the work itself |
| `/srv/histarium/sandboxes/` | definitions and their git history | the policies |
| `/srv/histarium/harness-state/` | harness conversations | `/resume` history |
| `/srv/histarium/attachments/` | uploaded files | the uploads |
| `/var/lib/histarium/` | `state.db`, `access.db`, passkeys, security events, the audit log, sign-ins with refresh tokens | passkeys (re-enroll), event history, sign-ins (sign in again) |
| `/var/lib/histarium-runs/` | recorded runs | the replays |
| `/etc/histarium/` | configs and API keys | the configuration |

Treat the backup as secret: it holds API keys, refresh tokens and everything the agents saw.

Can be rebuilt: `/opt/histarium` (git), the images (`deploy build`, project `docker build`), `/run/histarium`,
`/var/lib/histarium-gitlog` (scratch), `/var/lib/histarium-shared` (republished by the operator; if not, sign in
again), `/var/lib/histarium-proxy` (logs worth keeping for an investigation; the userinfo CA is made again at the
next start).

## 13. Resetting the state

When `deploy logs` shows "state store ... has schema version N, this control plane needs M", or for a clean
slate. It forgets passkeys, sessions, security events, approvals, notification subscriptions and recorded runs;
workspaces, attachments and harness state are kept. Shut down running sandboxes first.

```bash
cd /opt/histarium && sudo python3 -m deploy down
sudo rm -rf /var/lib/histarium/state.db* /var/lib/histarium/access.db* /var/lib/histarium/reserve.bin \
     /var/lib/histarium-shared/access.db* /var/lib/histarium-proxy/pending-cutoffs.json \
     /var/lib/histarium-proxy/pending-events.jsonl
sudo find /var/lib/histarium-runs -mindepth 1 -delete
sudo python3 -m deploy up && sudo python3 -m deploy enroll     # then enroll a passkey again
```

## 14. Rotating credentials

The proxy holds whatever it injects. After a suspected proxy compromise or a lost disk:

- **Claude sign-in**: revoke it in the Claude account (Settings › Claude Code, or the account's sessions), delete
  `/var/lib/histarium-shared/credentials/anthropic*.json`, sign in again from the UI.
- **ChatGPT login**: sign out of the device in the ChatGPT account's security settings (this revokes the refresh
  token), delete `/var/lib/histarium/credentials/openai-chatgpt.json` and the access file under
  `/var/lib/histarium-shared/credentials/`, sign in again.
- **Google sign-in**: remove the app's access in the Google account's security settings, delete
  `/var/lib/histarium/credentials/google-oauth.json` and `/var/lib/histarium-shared/credentials/google-access.json`,
  sign in again.
- **API keys**: create a new key, replace the file (section 4.3), revoke the old key.
- **Web Push key**: delete `/var/lib/histarium/web-push-key.pem`; a new one is made at the next start, every browser's
  subscription ends with the old key, and each turns notifications on again in Settings.
- Then `sudo python3 -m deploy down && sudo python3 -m deploy up`, so no process keeps an old value in memory.

## 15. When something fails

Each piece logs to its own place; start with the one the error names. The UI shows a launcher refusal as a reason
code and a one-line message ("Start failed: ... (operator_on_sandbox_network)"); the launcher's journal has the
rest.

| Log | What it covers | How to read it |
| --- | --- | --- |
| The launcher's journal | every launcher request and its answer, why a start was refused (contract problems, Docker's own error text), the engine checks at startup | `sudo journalctl -u histarium-launcher --since "10 min ago"` (`-f` to follow) |
| Container logs | the operator (supervisor, API, sign-ins, recorder, RPC server), the proxy (model and forward proxy, relay), the git worker; startup refusals (state schema, config, credentials) | `cd /opt/histarium && sudo python3 -m deploy logs`, or `sudo docker logs --since 10m histarium-operator` (`histarium-proxy`, `histarium-gitlog`) |
| `/var/lib/histarium/activity/*.jsonl` | the operator's logs: `security-events.jsonl` (every security event; also in the UI) and `operator-audit.jsonl` (sign-ins, step-ups, approvals, stops, resumes) | `sudo tail -n 50 /var/lib/histarium/activity/security-events.jsonl` |
| `/var/lib/histarium-proxy/activity/*.jsonl` | the proxy's logs: `activity.jsonl` (each model request and its answer, redacted) and `security-audit.jsonl` (what the proxy refused and why, including quiet refusals such as `telemetry_refused`); pending stops in `/var/lib/histarium-proxy/pending-cutoffs.json`. Written by the proxy, so not to be trusted after a compromise | `sudo tail -n 50 /var/lib/histarium-proxy/activity/security-audit.jsonl` |
| The launcher's `check` | the launcher config and the host layout (roots, owners, modes, the seccomp hash, each definition and its `.dockerignore`) | `sudo /opt/histarium/launcher/.venv/bin/python -P -m histarium_launcher --config /etc/histarium/launcher.toml check` |
| `deploy up`'s preflight | the control-plane host layout: directories, owners, setgid bits, separate filesystems, groups, uids, AppArmor profiles | `sudo python3 -m deploy up` prints every problem and the command that fixes it |
| The kernel log | seccomp and AppArmor denials inside sandboxes | `sudo dmesg | grep -E 'seccomp|apparmor="DENIED"'` |

Common cases:

- **The operator container is down after a reboot** with "open /run/histarium: no such file or directory": the
  tmpfiles entry is missing (section 3.4).
- **Start failed: control_plane_contract**: a control-plane container differs from what the launcher expects (the
  journal names the field). Usually `launcher.toml` and `deploy.toml` disagree, or a container was started by hand.
- **No notifications arrive**: no "Notifications on this device" in Settings means `[web_push]` is missing or the
  browser cannot get Web Push (on an iPhone or iPad: open the page from the home screen). Otherwise use "Send a test
  notification": "no subscribed browser took the notification" comes with a line in the operator's log, "Web Push to
  <host> refused (HTTP n)" or "failed" (no outbound HTTPS to that push service). The browser or the operating system
  may also block notifications for the site; check its notification settings.
- **"Eligibility check failed" in Antigravity CLI**: the forward proxy's token-check answer failed; see the proxy's
  logs and `security-overview.md`, section 4.2.1.

`journalctl --since` reads the host's local time zone, while the JSON logs and the UI use UTC: convert before
comparing, or use relative times.
