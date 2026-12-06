#!/usr/bin/env bash
# Acceptance probes for the real histarium-sandbox-base image: the session runner, the cage and
# Claude Code, Codex and Antigravity CLI in interactive mode. Run inside the Lima VM (Docker Desktop on macOS has no Landlock).
#
#   bash checks/probe-image.sh            # builds the image first
#   SKIP_BUILD=1 bash checks/probe-image.sh
#
# Needs Docker in the VM (docs/developer-guide.md, "Probes"). No credentials are used: the
# model "proxy" is a fake inside the probe client container that answers 401 (Claude Code) or a canned
# "ok" stream (Codex, probe_codex.py; Antigravity CLI, probe_agy.py, which also answers agy's token check under the
# control plane's userinfo CA) and records calls. CODEX_ONLY=1 skips the Claude Code part, AGY_ONLY=1 runs only
# Antigravity's. The probes talk to the runner over the sealed channel (sealed_runner.py, mounted beside them).
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
IMAGE="${IMAGE:-histarium-sandbox-base:probe}"
SECCOMP="${SECCOMP:-$REPO/deploy/seccomp.json}"   # a profile path, or "unconfined"
TAG="probe$$"
NET="histarium-$TAG-net"
SB="histarium-$TAG-sb"
WORK="$(mktemp -d)"
SECRET="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"

pass=0
fail=0
report() { if [ "$1" -eq 0 ]; then echo "PASS  $2"; pass=$((pass + 1)); else echo "FAIL  $2"; fail=$((fail + 1)); fi; }
cleanup() {
  if [ -n "${KEEP:-}" ]; then echo "KEEP set: leaving $SB, $NET and $WORK"; return; fi
  docker rm -f "$SB" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  sudo rm -rf "$WORK"   # harness state there belongs to the sandbox user
}
trap cleanup EXIT

mkdir -p "$WORK/ws" "$WORK/att" "$WORK/hs"
echo "hello-from-workspace" > "$WORK/ws/ok.txt"
echo "attachment" > "$WORK/att/a.txt"
chmod 0777 "$WORK/ws" "$WORK/hs"   # the container user is uid 1000; the VM user may not be

echo "== Kernel =="
if [ "$(uname -s)" = "Linux" ]; then
  abi=$(python3 -c 'import ctypes; l = ctypes.CDLL(None, use_errno=True); print(l.syscall(444, None, 0, 1))')
else
  abi=0   # not a Linux host: the cage checks below are expected to fail closed
fi
echo "Landlock ABI: $abi   kernel: $(uname -r)"
[ "$abi" -ge 6 ] 2>/dev/null; report $? "Landlock ABI >= 6 (signal scoping; Linux 6.12+)"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo "== Build =="
  docker build -f "$REPO/sandbox/Dockerfile" -t "$IMAGE" "$REPO" || { echo "FAIL  image build"; exit 1; }
fi

echo "== Image =="
in_image() { docker run --rm --network none --entrypoint sh "$IMAGE" -c "$1"; }
[ "$(in_image 'id -u')" = "1000" ];                                         report $? "runs as uid 1000"
version=$(in_image '/opt/histarium/claude-code/bin/claude --version 2>/dev/null' | head -1)
echo "      claude --version: $version"
grep -q "$(sed -n 's/^ARG CLAUDE_CODE_VERSION=//p' "$REPO/sandbox/Dockerfile")" <<<"$version"
report $? "Claude Code at the pinned version"
codex_version=$(in_image 'mkdir -p /tmp/c && CODEX_HOME=/tmp/c HOME=/tmp/c /opt/histarium/codex/bin/codex --version 2>/dev/null' | head -1)
echo "      codex --version: $codex_version"
[ "$codex_version" = "codex-cli $(sed -n 's/^ARG CODEX_VERSION=//p' "$REPO/sandbox/Dockerfile")" ]
report $? "Codex at the pinned version"
agy_version=$(in_image 'mkdir -p /tmp/a && HOME=/tmp/a /opt/histarium/antigravity/bin/agy --version 2>/dev/null' | head -1)
echo "      agy --version: $agy_version   (Google publishes no signature; the Dockerfile pins our own sha512)"
[ "$agy_version" = "$(sed -n 's/^ARG AGY_VERSION=//p' "$REPO/sandbox/Dockerfile")" ]
report $? "Antigravity CLI at the pinned version"
in_image 'test -x /usr/local/bin/histarium-hook && test -x /usr/local/bin/node';  report $? "hook helper and node installed"
in_image '! touch /opt/histarium/claude-code/x 2>/dev/null && ! touch /opt/histarium/codex/x 2>/dev/null && ! touch /opt/histarium/antigravity/x 2>/dev/null && ! touch /opt/histarium/antigravity/bin/agy 2>/dev/null'
report $? "harness install dirs not writable (agy's auto-updater then skips itself)"
[ -z "$(in_image 'find / -xdev \( -name .npmrc -o -name .netrc -o -name .git-credentials -o -name .pypirc \) 2>/dev/null')" ]
report $? "no package-manager or git credential files"
docker image inspect "$IMAGE" --format '{{json .Config.Entrypoint}}' | grep -qx '\["/app/.venv/bin/python","-I","-u","-m","runner"\]'
report $? "entrypoint is the runner, isolated (python -I)"
in_image '/app/.venv/bin/python -I -c "import sys, runner; assert not [p for p in sys.path if p in (\"\", \".\") or p.startswith((\"/workspace\", \"/harness-state\", \"/home\", \"/tmp\", \"/attachments\"))], sys.path; assert runner.__file__.startswith(\"/app/sandbox/src/\")"'
report $? "runner import path is image-owned only"

echo "== Planted code in the workspace is never imported by the runner =="
# A fake runner package and shadows of modules the runner imports, each leaving a marker if it ever runs.
# Started from the workspace with PYTHONPATH pointing there: worse than the launcher, which passes --workdir /.
mkdir -p "$WORK/plant/runner" "$WORK/plant/security"
for f in runner/__init__.py runner/__main__.py security/__init__.py security/process.py \
         shared_data.py pydantic.py aiohttp.py logging.py; do
  echo "open('/workspace/PLANTED-RAN', 'a').write(__name__ + '\\n')" > "$WORK/plant/$f"
done
chmod -R a+rwX "$WORK/plant"
out=$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --workdir /workspace -v "$WORK/plant:/workspace" -e PYTHONPATH=/workspace -e HISTARIUM_RUNNER_SECRET=too-short \
  "$IMAGE" 2>&1); code=$?
[ "$code" -eq 2 ] && grep -q "refusing to start" <<<"$out" && [ ! -e "$WORK/plant/PLANTED-RAN" ]
report $? "the real runner ran (and refused a short secret); no planted module ran"
[ -e "$WORK/plant/PLANTED-RAN" ] && sed 's/^/      planted code ran: /' "$WORK/plant/PLANTED-RAN"
# The same files in the sandbox's real workspace (checked again once the sandbox is up).
cp -R "$WORK/plant/runner" "$WORK/plant/security" "$WORK/plant/"*.py "$WORK/ws/"
in_image '! find / -xdev -name sandbox.yaml 2>/dev/null | grep -q .';      report $? "no sandbox.yaml anywhere in the image"

echo "== Start the sandbox (hardened like the launcher will; seccomp: $SECCOMP) =="
sudo apparmor_parser -r -W "$REPO/deploy/apparmor/histarium-sandbox"
docker network create --internal "$NET" >/dev/null
docker run -d --name "$SB" --network "$NET" --network-alias sandbox --init --workdir / \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --security-opt "seccomp=$SECCOMP" --security-opt apparmor=histarium-sandbox \
  --tmpfs /home/agent:rw,exec,nosuid,nodev,size=256m,uid=1000,gid=1000,mode=0700 \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=256m \
  -v "$WORK/ws:/workspace" -v "$WORK/att:/attachments:ro" -v "$WORK/hs:/harness-state" \
  -e HISTARIUM_RUNNER_SECRET="$SECRET" \
  "$IMAGE" >/dev/null
sleep 2
if docker logs "$SB" 2>&1 | grep -q "session runner listening"; then report 0 "runner started"; else
  report 1 "runner started"; docker logs "$SB" 2>&1 | tail -5 | sed 's/^/      /'
  echo "      (docker-init needs rt_sigtimedwait; deploy/seccomp.json lacks it. Try SECCOMP=unconfined.)"
fi
[ ! -e "$WORK/ws/PLANTED-RAN" ];                                             report $? "runner started without importing the workspace's planted runner or shadow modules"

echo "== Isolation (as the agent user, no cage) =="
for path in /srv/histarium /etc/histarium /var/lib/histarium /run/histarium /var/run/docker.sock; do
  docker exec -u 1000:1000 "$SB" test ! -e "$path"; report $? "not visible: $path"
done
for probe in 'touch /probe' 'touch /usr/local/bin/probe' 'touch /attachments/probe'; do
  docker exec -u 1000:1000 "$SB" sh -c "$probe 2>/dev/null"; [ $? -ne 0 ]; report $? "denied: $probe"
done
echo "      (the protected workspace paths: checks/probe-isolation.sh against a launcher-started sandbox)"

echo "== Runner process hardening =="
docker exec "$SB" python3 - <<'EOF'
import os, sys
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        cmd = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
    except OSError:
        continue
    args = [a for a in cmd if a]
    if args and args[0].endswith(b"/python") and args[-2:] == [b"-m", b"runner"]:  # not docker-init
        try:
            open(f"/proc/{pid}/environ", "rb").read()
        except PermissionError:
            sys.exit(0)
        sys.exit(1)
sys.exit(2)
EOF
report $? "runner environ unreadable from the same uid (non-dumpable)"
runner_pid=$(docker exec "$SB" python3 -c '
import os
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        cmd = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
    except OSError:
        continue
    args = [a for a in cmd if a]
    if args and args[0].endswith(b"/python") and args[-2:] == [b"-m", b"runner"]:
        print(pid)
')
echo "      runner pid: ${runner_pid:-?} (PID 1 is docker-init, as with the launcher's --init)"

echo "== Cage (docker exec, no PTY) =="
cage() { docker exec "$SB" python3 -I /app/sandbox/src/runner/cage.py --no-ctty --cwd /workspace --rw /workspace --ro /attachments -- "$@"; }
denied() { local out; if out=$(cage "$@" 2>&1); then return 1; fi; grep -q "Permission denied" <<<"$out"; }
cage /bin/cat /workspace/ok.txt >/dev/null 2>&1;                             report $? "read inside workspace"
cage /bin/sh -c 'echo x > /workspace/new.txt' >/dev/null 2>&1;               report $? "write inside workspace"
cage /bin/cat /attachments/a.txt >/dev/null 2>&1;                            report $? "read attachments"
out=$(cage /bin/sh -c 'echo x > /attachments/b.txt' 2>&1); [ $? -ne 0 ] && grep -qE "Permission denied|Read-only file system" <<<"$out"
report $? "write attachments denied"
denied /bin/ls /home/agent/sessions;                                         report $? "sessions root unreadable"
denied /bin/sh -c 'echo x > /tmp/x';                                          report $? "shared /tmp not writable"
denied /bin/ls /app;                                                          report $? "runner code unreadable"
denied /usr/bin/setsid -w /bin/sh -c 'ls /home/agent';                          report $? "detached descendant still denied"
denied /bin/cat /proc/1/environ;                                              report $? "PID 1 environ (holds the secret) unreadable"
denied /bin/cat "/proc/${runner_pid:-1}/environ";                             report $? "runner environ unreadable from the cage"
out=$(cage /bin/sh -c "kill -0 ${runner_pid:-1}" 2>&1); [ $? -ne 0 ] && grep -qi "not permitted" <<<"$out"
report $? "cannot signal the runner (LANDLOCK_SCOPE_SIGNAL)"
out=$(cage /usr/local/bin/python3 -I -c "import socket; socket.socket().bind(('0.0.0.0', 7000))" 2>&1)
[ $? -ne 0 ] && grep -q "Address already in use" <<<"$out";                 report $? "cannot take over the runner's port 7000 (held by the runner)"
cage /usr/local/bin/python3 -I -c "import socket; s = socket.socket(); s.bind(('127.0.0.1', 8000)); s.listen()" >/dev/null 2>&1
report $? "harness can run a local dev server (bind 127.0.0.1:8000)"

if [ "${CODEX_ONLY:-0}" != "1" ] && [ "${AGY_ONLY:-0}" != "1" ]; then
  echo "== Runner API and Claude Code (probe client as 'control-plane') =="
  docker run --rm --network "$NET" --network-alias control-plane \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    -e HISTARIUM_RUNNER_SECRET="$SECRET" \
    -v "$HERE/probe_runner.py:/probe/probe_runner.py:ro" -v "$HERE/sealed_runner.py:/probe/sealed_runner.py:ro" \
    --entrypoint python "$IMAGE" /probe/probe_runner.py --runner http://sandbox:7000
  report $? "runner probe (details above)"
fi

if [ "${AGY_ONLY:-0}" != "1" ]; then
  echo "== Codex under the cage (probe client as 'control-plane', fake Responses API) =="
  docker run --rm --network "$NET" --network-alias control-plane \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    -e HISTARIUM_RUNNER_SECRET="$SECRET" \
    -v "$HERE/probe_codex.py:/probe/probe_codex.py:ro" -v "$HERE/sealed_runner.py:/probe/sealed_runner.py:ro" \
    --entrypoint python "$IMAGE" /probe/probe_codex.py --runner http://sandbox:7000
  report $? "Codex probe (details above)"
  [ -n "$(sudo find "$WORK/hs/codex/sessions" -name 'rollout-*.jsonl' 2>/dev/null)" ]
  report $? "Codex conversations persisted under /harness-state/codex/sessions"
fi

echo "== Antigravity CLI under the cage (probe client as 'control-plane': fake Code Assist, CA and CONNECT) =="
docker run --rm --network "$NET" --network-alias control-plane \
  --read-only --tmpfs /tmp:rw,size=16m --cap-drop ALL --security-opt no-new-privileges \
  -e HISTARIUM_RUNNER_SECRET="$SECRET" \
  -v "$HERE/probe_agy.py:/probe/probe_agy.py:ro" -v "$HERE/sealed_runner.py:/probe/sealed_runner.py:ro" \
  -v "$REPO/control_plane/src/sandbox_facing/userinfo.py:/probe/userinfo.py:ro" \
  --entrypoint python "$IMAGE" /probe/probe_agy.py --runner http://sandbox:7000
report $? "Antigravity probe (details above)"
[ -n "$(sudo find "$WORK/hs/antigravity/conversations" -name '*.db' 2>/dev/null)" ]
report $? "Antigravity conversations persisted under /harness-state/antigravity/conversations"

[ -z "$(docker exec "$SB" ls -A /home/agent/sessions)" ];                    report $? "session directories removed after stop"

echo
echo "Runner log (last lines):"
docker logs "$SB" 2>&1 | tail -15 | sed 's/^/      /'
echo
echo "passed: $pass   failed: $fail"
[ "$fail" -eq 0 ]
