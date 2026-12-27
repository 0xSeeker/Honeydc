#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Adds AgentSnare to HoneyDC as a user would, in a copy of this repository, and checks that both play the same server.
# Without Kibana; ci/stack.sh covers that. Removes everything again.
#   ci/join.sh <address of this machine>
# AGENTSNARE_DIR=folder uses that AgentSnare instead of the one on GitHub. PORT_ADD=20000 moves the ports, for a machine
# where they are taken.
set -euo pipefail
cd "$(dirname "$0")/.."
IP=${1:?address of this machine} ADD=${PORT_ADD:-0} top=$(mktemp -d)
mkdir "$top/HoneyDC"
git ls-files -z --cached --others --exclude-standard | xargs -0 cp --parents -t "$top/HoneyDC" 2>/dev/null || true
[[ -z ${AGENTSNARE_DIR:-} ]] || cp -R "$AGENTSNARE_DIR" "$top/AgentSnare"
cd "$top/HoneyDC"
if [[ $ADD != 0 ]]; then
  cat > docker-compose.override.yml <<YML
services:
  gateway: {ports: !override ["$IP:$((ADD + 389)):389/tcp", "$IP:$((ADD + 8530)):8530/tcp"]}
YML
fi
# shellcheck disable=SC2329  # used by the trap
cleanup() {
  local code=$?
  [[ $code == 0 ]] || docker compose logs --no-color --tail 30 honeydc agentsnare || true
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
  docker run --rm --user 0 -v "$top/HoneyDC/data:/d" honeydc:local sh -c 'rm -rf /d/*' || true
  rm -rf "$top"
  exit "$code"
}
trap cleanup EXIT
fail=0
check() { if [[ $2 == true ]]; then echo "ok    $1"; else echo "FAIL  $1"; fail=1; fi; }
is() { if "$@" >/dev/null 2>&1; then echo true; else echo false; fi; }

tools/join_agentsnare.sh --ip "$IP" --no-start
check "names saved for both" "$(is grep -qE '^HDC_DOMAIN=.+\..+' .env)"
check "nothing started yet" "$(is test -z "$(docker ps -q --filter name='^honeydc$')")"
cp .env first
tools/join_agentsnare.sh honeydc agentsnare
check "a second run changes nothing in .env" "$(is cmp .env first)"
for _ in $(seq 1 40); do
  [[ $(docker logs honeydc 2>&1) == *'"startup"'* && $(docker logs honeydc-agentsnare 2>&1) == *'"startup"'* ]] && break
  sleep 0.5
done
name() { docker logs "$1" 2>&1 | python3 -c 'import json, sys
for line in sys.stdin:
    if "\"startup\"" in line: print(*sorted(str(v).lower() for v in json.loads(line).values() if isinstance(v, str)))'; }
domain=$(sed -n 's/^HDC_DOMAIN=//p' .env)
check "HoneyDC uses the name" "$(is grep -qiF -- "$domain" <<< "$(name honeydc)")"
check "AgentSnare got the same name" "$(is grep -qxiF -- "AK_ORG_DNS=$domain" <<< "$(docker exec honeydc-agentsnare env)")"
for p in 389 8530; do check "port $p answers" "$(is timeout 5 bash -c "exec 3<>/dev/tcp/$IP/$((ADD + p))")"; done
# own texts, put where the README says
docker run --rm --network none --user 0 -v "$PWD/data/agentsnare:/d" honeydc:local sh -c \
  'mkdir -p /d/lures && echo "page for {{HOST}}" > /d/lures/page.txt && echo "stop text" > /d/lures/stop.txt && chown -R 2000:2000 /d/lures'
docker compose restart agentsnare >/dev/null 2>&1
own=false
for _ in $(seq 1 20); do
  line=$(docker logs honeydc-agentsnare 2>&1 | grep '"startup"' | tail -1)
  [[ $line == *'"page": "custom"'* && $line == *'"stop": "custom"'* ]] && { own=true; break; }
  sleep 0.5
done
check "AgentSnare takes page.txt and stop.txt from data/agentsnare/lures" "$own"
ci/hardening.sh honeydc || fail=1
exit $fail
