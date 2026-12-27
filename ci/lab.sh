#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Starts the fake domain controller (gateway, HoneyDC, Samba) from docker-compose.yml on an isolated Docker network with no
# published port, runs one of the check scripts from another container, then examines what was logged. Leaves nothing behind.
#   ci/lab.sh clients             real tools: nmap, NetExec, impacket, BloodHound, FreeRDP, dig, curl
#   ci/lab.sh fuzz [seconds]      malformed input on every port of HoneyDC
#   ci/lab.sh shell               a shell in the attacker container, to try things by hand
#   ci/lab.sh run <script>        your own script in the attacker container; it finds the names in /lab.env
# Build first: ci/build.sh; docker build -t honeydc-attacker:ci ci/attacker
# KEEP=/some/name saves both logs as /some/name.events and /some/name.samba
set -euo pipefail
cd "$(dirname "$0")/.."
what=${1:?clients, fuzz or shell} SECONDS_=${2:-45}
ATTACKER=${ATTACKER_IMAGE:-honeydc-attacker:ci} tmp=$(mktemp -d)
export COMPOSE_PROJECT_NAME=honeydc-lab-$$ HDC_DATA=$tmp/data HDC_MAX_PER_SOURCE=200
unset HDC_PUBLIC_IP HDC_WEBHOOK
# an own small range: next to T-Pot, with its many networks, Docker has no automatic one left
cat > "$tmp/lab.yml" <<YML
services:
  init: {container_name: !reset null}
  gateway: {container_name: !reset null, ports: !reset []}
  honeydc: {container_name: !reset null}
  samba: {container_name: !reset null}
networks:
  decoy: {internal: true, ipam: {config: [{subnet: "198.18.$((RANDOM % 256)).$((RANDOM % 16 * 16))/28"}]}}
YML
dc() { docker compose --env-file /dev/null -f docker-compose.yml -f "$tmp/lab.yml" ${COMPOSE_EXTRA:+-f "$COMPOSE_EXTRA"} "$@"; }
# shellcheck disable=SC2329  # used by the trap
cleanup() {
  docker rm -f "$COMPOSE_PROJECT_NAME-target" >/dev/null 2>&1 || true
  dc down -v --timeout 2 >/dev/null 2>&1 || true
  docker run --rm --network none --user 0 -v "$tmp:/t" honeydc:local rm -rf /t/data || true
  rm -rf "$tmp"
}
trap cleanup EXIT
mkdir -p "$HDC_DATA/share"; echo "a file of the owner" > "$HDC_DATA/share/readme-of-the-owner.txt"
dc up -d --no-build --quiet-pull gateway honeydc samba 2> "$tmp/up" || { cat "$tmp/up"; exit 1; }
ready=false
for _ in $(seq 1 180); do grep -q "Samba is ready" <<< "$(dc logs samba 2>&1)" && { ready=true; break; }; sleep 0.5; done
[[ $ready == true ]] || { echo "FAIL  Samba did not start"; dc logs --tail 30 samba; exit 1; }
inside() { dc exec -T honeydc python3 -c "$1"; }
inside '
import json, shlex
for t in json.load(open("/data/honeydc/state.json"))["tokens"]:
    print("%s_u=%s\n%s_p=%s" % (t["location"], t["user"], t["location"], shlex.quote(t["password"])))' > "$tmp/lab.env"
inside '
import json
d = next(json.loads(line) for line in open("/data/honeydc/log/honeydc.json") if "\"startup\"" in line)
print("DOMAIN=%s\nNETBIOS=%s\nDC=%s" % (d["domain"], d["netbios"], d["hostname"]))' >> "$tmp/lab.env"
echo "DECOY_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(dc ps -q gateway)")" >> "$tmp/lab.env"
fail=0
# somebody who took over the Samba container must not get out, not even to a neighbour; HoneyDC neither
docker run -d --rm --name "$COMPOSE_PROJECT_NAME-target" --network "${COMPOSE_PROJECT_NAME}_decoy" honeydc:local python3 -m http.server -d /tmp 8000 >/dev/null
target=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$COMPOSE_PROJECT_NAME-target")
try='import socket, sys
try: socket.create_connection((sys.argv[1], int(sys.argv[2])), 2); print("open")
except OSError: print("closed")'
result() { if [[ $1 == "$2" ]]; then echo "ok    $3"; else echo "FAIL  $3"; fail=1; fi; }
sees() { result "$(dc exec -T "$1" python3 -c "$try" "$2" "$3")" "$4" "$5"; }
for _ in 1 2 3 4 5; do                     # first be sure that the neighbour does answer others
  neighbour=$(docker run --rm --network "${COMPOSE_PROJECT_NAME}_decoy" honeydc:local python3 -c "$try" "$target" 8000)
  [[ $neighbour != open ]] || break
done
result "$neighbour" open "a neighbour answers other machines"
sees samba "$target" 8000 closed "no way out of the Samba container"
sees honeydc "$target" 8000 closed "no way out of the HoneyDC container"
sees samba 127.0.0.1 445 open "Samba answers inside"
docker rm -f "$COMPOSE_PROJECT_NAME-target" >/dev/null
attacker() { docker run --rm --network "${COMPOSE_PROJECT_NAME}_decoy" -v "$PWD/ci:/ci:ro" -v "$tmp/lab.env:/lab.env:ro" --entrypoint bash "$@"; }
# shellcheck disable=SC2016  # expanded in the container
case $what in
  clients) attacker "$ATTACKER" /ci/attacker/checks.sh || fail=1;;
  fuzz) attacker "$ATTACKER" -c '. /lab.env; exec python3 /ci/fuzz.py "$DECOY_IP" --seconds "$0"' "$SECONDS_" || fail=1;;
  shell) attacker -it "$ATTACKER" --rcfile /lab.env || true;;
  run) attacker -v "${2:?script}:/run.sh:ro" "$ATTACKER" /run.sh || fail=1;;
esac
sleep 1
inside 'print(open("/data/honeydc/log/honeydc.json").read(), end="")' > "$tmp/log"
[[ -z ${KEEP:-} ]] || { cp "$tmp/log" "$KEEP.events"; cp "$HDC_DATA/samba/log/samba.log" "$KEEP.samba"; }
[[ $what == shell || $what == run ]] || python3 ci/check_log.py "$what" "$tmp/log" "$tmp/lab.env" || fail=1
for s in gateway honeydc samba; do
  [[ $(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$(dc ps -aq "$s")") == "true 0" ]] || { echo "FAIL  $s stopped"; dc logs --tail 20 "$s"; fail=1; }
done
exit $fail
