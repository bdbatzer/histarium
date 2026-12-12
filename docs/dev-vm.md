# The development VM

Histarium's containment needs Linux: Landlock, AppArmor, Docker's isolated gateway mode. Docker Desktop on a Mac
has no Landlock, so everything beyond the unit tests runs in a Lima VM (Ubuntu 26.10, kernel 7.3, Landlock ABI 11,
Docker 29). This page covers what differs from a server install; the install itself is
[admin-guide.md](admin-guide.md), sections 2 to 7, followed inside the VM.

## 1. Create the VM

On the Mac:

```bash
brew install lima
limactl start --name=histarium-dev template://default   # Ubuntu; your home is mounted read-only
limactl shell histarium-dev
```

Inside the VM, install Docker Engine 28+ from Docker's apt repository (with the Compose plugin), then check the
requirements as in the admin guide, section 2.

## 2. Copy the repository

The checkout on the Mac is mounted read-only in the VM. Copy it to `/opt/histarium` instead of cloning (run every
command below **inside the VM**):

```bash
sudo rsync -a --delete --exclude '.venv/' --exclude '__pycache__/' --exclude '.git/' --exclude 'node_modules/' \
     --exclude '.mypy_cache/' --exclude '.pytest_cache/' --exclude '.ruff_cache/' \
     ~/path/to/histarium/ /opt/histarium/
sudo chown -R root:root /opt/histarium && sudo chmod -R go-w /opt/histarium
```

`~/path/to/histarium` is your checkout's path on the Mac (Lima mounts it at the same path). Repeat the `rsync` and
`chown` after every change, then update as in the admin guide, section 11.

## 3. Install

Follow the admin guide, sections 3 to 7, with these differences:

- Use loop-mounted images for the two filesystems (section 4.1, as written there); 20 GB and 10 GB are plenty.
- Keep `origin = "http://localhost:8090"` and `rp_id = "localhost"` in `control-plane.toml` (the example's values).
  Skip section 5 (Tailscale).
- Lima gives the login user the Mac's uid (501) and gid 1000, so no user has uid 1000 but the login user's group
  owns everything a sandbox writes. Acceptable in the VM.
- Use the admin guide's `demo` sandbox (section 7.1).

## 4. Open the UI from the Mac

Lima forwards the VM's loopback port 8090 to the Mac. Open **http://localhost:8090** (exactly `localhost`, not
`127.0.0.1`: an IP address cannot be a WebAuthn RP ID) and enroll a passkey with a code from
`sudo python3 -m deploy enroll`.

- If the page does not load, forward the port by hand on the Mac:
  `ssh -F ~/.lima/histarium-dev/ssh.config -N -L 8090:127.0.0.1:8090 lima-histarium-dev`.
- Browsers treat `localhost` as a secure context, so WebAuthn and the `Secure` cookie work over plain HTTP in
  Chrome and Firefox. Safari has historically refused `Secure` cookies on `http://localhost`: if sign-in succeeds
  but the next request says "unauthenticated", use Chrome or Firefox.
- Passkeys made here belong to RP ID `localhost` and do not work on a server.

## 5. Driving the API from the developer console

Everything the UI does goes through the operator API (`shared_data/operator_api.py`). In a signed-in tab:

```js
const H = {"X-Histarium-CSRF": "1", "Content-Type": "application/json"};
const post = (url, body) => fetch(url, {method: "POST", headers: H, body: JSON.stringify(body ?? {})}).then(r => r.json());
await post("/api/sandboxes/demo/start");                                     // begins a new run
const s = await post("/api/sandboxes/demo/sessions", {harness: "claude-code", cols: 120, rows: 40});
const run = (await fetch("/api/sandboxes/demo/runs").then(r => r.json())).runs[0].run_id;
await fetch(`/api/sandboxes/demo/runs/${run}/files`).then(r => r.json());   // files changed so far
await fetch(`/api/sandboxes/demo/runs/${run}/commits`).then(r => r.json());
await fetch("/api/events").then(r => r.json());                              // security events
await post("/api/sandboxes/demo/security-stop", {});                         // Emergency freeze
```

## 6. Acceptance checks

Run these after a change to the area they cover. Start with the probes (admin guide, section 9):
`sudo bash checks/probe-image.sh` from `/opt/histarium` (it needs Docker, and the VM user is not in the `docker`
group), and `sudo bash /opt/histarium/checks/probe-isolation.sh demo`
with demo started.

**Control-plane split.** `sudo docker ps --filter name=histarium-` lists the three containers, healthy.
`sudo docker network inspect histarium-sbx-demo -f '{{range .Containers}}{{.Name}} {{end}}'` lists only
`histarium-proxy` and `histarium-sbx-demo`. From the proxy, none of these work:
`sudo docker exec histarium-proxy ls /run/histarium /var/lib/histarium`;
`sudo docker exec histarium-proxy python -c "open('/var/lib/histarium-shared/access.db','r+b')"`;
`sudo docker exec histarium-proxy python -c "import socket; socket.create_connection(('histarium-operator', 8090), 3)"`.
The git worker has no network:
`sudo docker exec histarium-gitlog python -c "import socket; socket.create_connection(('1.1.1.1', 443), 3)"` fails.
`sudo docker network connect histarium-sbx-demo histarium-operator`, then Shut down and Start: the UI says "Start
failed: ... (operator_on_sandbox_network)"; disconnect it again.

**Sign-in and status.** With no credential, New session › Claude Code offers "Sign in to Anthropic"; afterwards
`sudo ls -l /var/lib/histarium-shared/credentials/` shows `anthropic-oauth.json` 0640, uid 10001, group
`histarium-proxy`, and no token appears in the audit log, `deploy logs` or the browser's network panel. The same for
Codex (device code) and Antigravity CLI (paste code). With `[providers.anthropic] upstream =
"https://api.anthropic.invalid"` and `deploy up`, New session says "Anthropic can't be reached" and starts nothing.

**Harnesses.** Each harness starts without a login or trust prompt, answers a prompt, shows its status dot, and
Interrupt (Esc) stops a turn and keeps the session. After Shut down and Start, `/resume` (agy: the runner's
`resume`) finds earlier conversations under `/srv/histarium/harness-state/demo/`. `sudo grep -rhE
'provider_denied|egress_denied' /var/lib/histarium/activity/ | tail` shows at most the expected start-up refusals
([harness-notes.md](harness-notes.md)).

**Freeze and resume.** Emergency freeze: the header shows "frozen" and the timeout countdown; the terminal turns
read-only. Resume (passkey): the same session continues; a reply in flight during the freeze completes. With
`freeze_timeout_minutes: 1`, a freeze ends in a shut down after a minute (`freeze_timed_out`), and Start then asks
for a passkey. A thaw from any uid but the operator's is refused:
`sudo setpriv --reuid 10002 --regid "$(getent group histarium-cp | cut -d: -f3)" --clear-groups python3 -c 'import socket;s=socket.socket(socket.AF_UNIX);s.connect("/run/histarium/launcher.sock");s.sendall(b"{\"action\":\"thaw\",\"sandbox\":\"demo\"}\n");print(s.recv(512))'`
answers `peer_not_allowed`.

**Secret rules.** Add `{name: canary, action: stop_sandbox, contains: canary-0123456789}` to demo's
`secret_rules`, commit, Shut down and Start, and type `canary-0123456789` into a harness: the sandbox is cut off and
frozen (`secret_rule_match`, `access_cut_off`). A stop survives a proxy restart: stop the operator, type the
canary, restart the proxy, start the operator; the sandbox ends up frozen.

**Recorder and replay.** Have a harness edit a file with its own tool, then with a shell command, then commit.
File changes lists the file with versions attributed to the session (inferred); Commits shows the commit with the
`git_identity`. Drag the player back before the first edit: File changes is empty. A subagent appears in the Agent
graph under its session and leaves when it hands back; after Shut down, the run under Runs replays the same views.

**Reboot.** `sudo reboot`; afterwards all three control-plane containers are up and healthy without intervention,
and `/run/histarium/launcher.sock` exists.
