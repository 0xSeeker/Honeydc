#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Starts the whole stack as a user would, attacks the published ports, and checks that the events reach Elasticsearch,
# that the dashboard is in Kibana and that the containers are hardened. Uses its own data folder and removes it all.
#   ci/stack.sh <address of this machine>
# COMPOSE_EXTRA=file.yml adds a compose file (other ports, for a machine where they are taken); PORT_ADD then says what
# to add to each port number, e.g. 20000.
set -euo pipefail
cd "$(dirname "$0")/.."
IP=${1:?address of this machine} ADD=${PORT_ADD:-0}
HDC_DATA=$(mktemp -d) HDC_PUBLIC_IP=$IP HDC_KIBANA_PORT=$((ADD + 64296 > 65535 ? 25601 : ADD + 64296))
export HDC_DATA HDC_PUBLIC_IP HDC_KIBANA_PORT
dc() { docker compose -f docker-compose.yml ${COMPOSE_EXTRA:+-f "$COMPOSE_EXTRA"} "$@"; }
# shellcheck disable=SC2329  # used by the trap
cleanup() {
  local code=$?
  [[ $code == 0 ]] || dc logs --no-color --tail 40 || true
  dc down -v --remove-orphans >/dev/null 2>&1 || true
  docker run --rm --user 0 -v "$HDC_DATA:/d" honeydc:local sh -c 'rm -rf /d/*' || true
  rmdir "$HDC_DATA" || true
  exit "$code"
}
trap cleanup EXIT
fail=0
check() { if [[ $2 == true ]]; then echo "ok    $1"; else echo "FAIL  $1"; fail=1; fi; }
es() { docker exec honeydc-elasticsearch curl -s "http://127.0.0.1:9200/$1"; }

ci/build.sh
dc up -d --quiet-pull
for c in honeydc honeydc-samba honeydc-gateway; do ci/hardening.sh "$c" || fail=1; done
for _ in $(seq 1 60); do [[ $(docker logs honeydc-samba 2>&1) == *"Samba is ready"* ]] && break; sleep 1; done
sleep 2

python3 - "$IP" "$ADD" <<'PY'
import socket, struct, sys
host, add = sys.argv[1], int(sys.argv[2])
with socket.create_connection((host, 80 + add), 5) as s:
    s.sendall(b"GET /from-ci HTTP/1.0\r\n\r\n")
    assert b"Microsoft-IIS" in s.recv(4096)
q = struct.pack(">HHHHHH", 7, 256, 1, 0, 0, 0) + b"\7example\3com\0" + struct.pack(">HH", 1, 1)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(5)
    s.sendto(q, (host, 53 + add))
    assert s.recv(512)[3] & 15 == 5                                        # refused: not an open resolver
for i in range(6):                                                         # one password, six accounts
    who = b"user%d" % i
    bind = b"\x02\x01\x03\x04" + bytes([len(who)]) + who + b"\x80\x06Test1!"
    with socket.create_connection((host, 389 + add), 5) as s:
        s.sendall(b"\x30" + bytes([len(bind) + 5]) + b"\x02\x01\x01\x60" + bytes([len(bind)]) + bind)
        assert b"52e" in s.recv(4096)
body = struct.pack("<HHHHI16sQ", 36, 2, 1, 0, 0, b"c" * 16, 0) + struct.pack("<HH", 0x202, 0x210)
hello = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, b"") + body
with socket.create_connection((host, 445 + add), 5) as s:
    s.sendall(struct.pack(">I", len(hello)) + hello)
    answer = s.recv(4096)
    assert answer[4:8] == b"\xfeSMB" and answer[70] & 2, answer                # file sharing, signing required
print("ok    published ports answer")
PY

found=false
for _ in $(seq 1 60); do
  if [[ $(es 'honeydc-*/_count?q=event:attack.password-spraying') == *'"count":1'* ]]; then found=true; break; fi
  sleep 3
done
check "the attack is in Elasticsearch, by name" "$found"
found=false
for _ in $(seq 1 20); do
  if [[ $(es 'honeydc-*/_count?q=event:connect%20AND%20protocol:smb') == *'"count":'[1-9]* ]]; then found=true; break; fi
  sleep 3
done
check "the connection to the file shares too" "$found"
[[ $(es 'honeydc-*/_mapping/field/src_ip') == *'"type":"ip"'* ]] && ok=true || ok=false; check "index template used" "$ok"
[[ $(es 'honeydc-*/_ilm/explain?filter_path=indices.*.policy') == *'"policy":"honeydc"'* ]] && ok=true || ok=false; check "retention policy used" "$ok"
found=false
for _ in $(seq 1 150); do
  [[ $(docker inspect -f '{{.State.Status}}' honeydc-setup) == exited ]] && { found=true; break; }
  sleep 3
done
[[ $(docker inspect -f '{{.State.ExitCode}}' honeydc-setup) == 0 ]] || found=false
check "dashboard installed" "$found"
[[ $(curl -s -m 20 "http://127.0.0.1:$HDC_KIBANA_PORT/kibana/api/data_views/data_view/honeydc") == *'honeydc-*'* ]] && ok=true || ok=false
check "Kibana answers on 127.0.0.1" "$ok"
exit $fail
