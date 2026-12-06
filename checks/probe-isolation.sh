#!/usr/bin/env bash
# Isolation regression checks against a sandbox the launcher started (from the UI), in the Lima VM or on
# the server: definitions and Histarium's own state are never visible inside a sandbox, and the paths that
# must stay read-only are. Run after Start:
#
#   sudo bash checks/probe-isolation.sh demo
#
# Checked from inside the running container as the agent user (uid 1000, without the cage, which only
# narrows what a harness sees further). The write probes target read-only paths; if one unexpectedly
# succeeds it is reported as a failure. docs/security-overview.md, "What a sandbox can never see", says
# where each path lives and why.
set -uo pipefail

NAME="${1:?usage: probe-isolation.sh <sandbox name>}"
SB="histarium-sbx-$NAME"

pass=0
fail=0
report() { if [ "$1" -eq 0 ]; then echo "PASS  $2"; pass=$((pass + 1)); else echo "FAIL  $2"; fail=$((fail + 1)); fi; }
inside() { docker exec -u 1000:1000 -w /workspace "$SB" sh -c "$1"; }

[ "$(docker inspect -f '{{.State.Running}}' "$SB" 2>/dev/null)" = "true" ] || { echo "$SB is not running"; exit 2; }
image=$(docker inspect -f '{{index .Config.Labels "histarium.image"}}' "$SB")
echo "== $SB (image $image) =="

echo "== Host paths not visible inside the sandbox =="
# /srv/histarium covers the definitions (sandbox.yaml, Dockerfile, lockfiles) and every project's workspace,
# attachments and harness state; this sandbox sees only its own, mounted at /workspace, /attachments and
# /harness-state.
for path in /srv/histarium /etc/histarium /var/lib/histarium /var/lib/histarium-shared /var/lib/histarium-proxy \
            /var/lib/histarium-gitlog /run/histarium /opt/histarium/deploy /etc/apparmor.d/histarium-sandbox \
            /etc/apparmor.d/histarium-operator /etc/apparmor.d/histarium-proxy /etc/apparmor.d/histarium-gitlog \
            /var/run/docker.sock; do
  inside "test ! -e '$path'"; report $? "not visible: $path"
done

echo "== Only the proxy shares the sandbox's network (roadmap step 4c) =="
members=$(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "$SB" 2>/dev/null | xargs -n1 | sort | xargs)
[ "$members" = "$(printf '%s\n' histarium-proxy "$SB" | sort | xargs)" ]
report $? "network $SB has only histarium-proxy and the sandbox (found: $members)"
inside "! getent hosts histarium-operator >/dev/null"; report $? "the operator container's name does not resolve inside the sandbox"

echo "== sandbox.yaml is nowhere in the image =="
docker run --rm --network none --entrypoint sh "$image" -c '! find / -xdev -name sandbox.yaml 2>/dev/null | grep -q .'
report $? "no sandbox.yaml in $image"
inside '! find / -xdev -name sandbox.yaml 2>/dev/null | grep -q .'; report $? "no sandbox.yaml in the running sandbox's root filesystem"

echo "== Read-only inside the sandbox =="
for probe in 'touch /workspace/.git/hooks/probe' 'echo "[x]" >> /workspace/.git/config' 'echo x >> /workspace/.envrc' \
             'touch /workspace/.vscode/probe' 'touch /attachments/probe' 'touch /probe' 'touch /usr/local/bin/probe'; do
  inside "$probe 2>/dev/null"; [ $? -ne 0 ]; report $? "denied: $probe"
done
inside 'touch /workspace/.histarium-probe && rm /workspace/.histarium-probe'; report $? "the workspace itself is writable"

echo
echo "passed: $pass   failed: $fail"
[ "$fail" -eq 0 ]
