#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Starts the optional Portainer as a user would and checks that it needs its setup code, can manage a container, and
# cannot be reached from a container on another network (as the decoy is). Uses its own project and removes it all.
#   ci/portainer.sh [image for the test containers]      (HDC_PORTAINER_PORT sets the port, default 19443)
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${1:-honeydc:local} PORT=${HDC_PORTAINER_PORT:-19443}
export HDC_PORTAINER_PORT=$PORT
NAME=honeydc-ci-portainer-$$ NET=honeydc-ci-decoyside-$$ TARGET=honeydc-ci-target-$$
over=$(mktemp)
printf 'services:\n  portainer:\n    container_name: %s\n' "$NAME" > "$over"
dc() { docker compose -p "$NAME" -f docker-compose.portainer.yml -f "$over" "$@"; }
# shellcheck disable=SC2329  # used by the trap
cleanup() {
  docker rm -f "$TARGET" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  dc down -v >/dev/null 2>&1 || true
  rm -f "$over"
}
trap cleanup EXIT
dc up -d --quiet-pull
for _ in $(seq 1 60); do curl -skf -m 5 "https://127.0.0.1:$PORT/api/system/status" >/dev/null && break; sleep 1; done

docker network create --internal --subnet "198.18.$((RANDOM % 256)).$((RANDOM % 16 * 16))/28" "$NET" >/dev/null
docker run -d --name "$TARGET" --network "$NET" --entrypoint sleep "$IMAGE" 600 >/dev/null
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME")
gateway=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$NET")
published=$(docker inspect -f '{{range .NetworkSettings.Ports}}{{range .}}{{.HostIp}} {{end}}{{end}}' "$NAME")
token=$(docker logs "$NAME" 2>&1 | sed -nE 's/.*setup_token=([^ ]+).*/\1/p' | tail -1)

PORT=$PORT TOKEN=$token TARGET=$TARGET PUBLISHED=$published python3 - <<'PY'
import json, os, secrets, ssl, sys, urllib.error, urllib.parse, urllib.request
base, tls, failed = "https://127.0.0.1:%s/api" % os.environ["PORT"], ssl._create_unverified_context(), []


def call(method, path, body=None, **headers):
    form = isinstance(body, str)
    data = body.encode() if form else None if body is None else json.dumps(body).encode()
    headers = {k.replace("_", "-"): v for k, v in headers.items()}
    headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(base + path, data, headers, method=method), timeout=30, context=tls) as r:
            text = r.read()
            return r.status, json.loads(text) if text else None
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")[:200]


def check(name, ok, detail=""):
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, "" if ok else ": %s" % (detail,)))
    if not ok:
        failed.append(name)


check("published on 127.0.0.1 only", os.environ["PUBLISHED"].split() == ["127.0.0.1"], os.environ["PUBLISHED"])
admin = {"Username": "admin", "Password": secrets.token_urlsafe(24)}
status, _ = call("POST", "/users/admin/init", admin)
check("first login refused without the setup code", status in (401, 403), status)
status, answer = call("POST", "/users/admin/init", admin, X_Setup_Token=os.environ["TOKEN"])
check("first login with the setup code", status == 200, answer)
status, answer = call("POST", "/auth", admin)
auth = {"Authorization": "Bearer %s" % (answer["jwt"] if status == 200 else "")}
status, envs = call("GET", "/endpoints", **auth)
if status == 200 and not envs:                                             # the web page does this at the first login
    status, env = call("POST", "/endpoints", urllib.parse.urlencode({"Name": "local", "EndpointCreationType": 1}), **auth)
    envs = [env]
check("this machine's Docker is connected", status == 200, envs)
if not failed:
    docker = "/endpoints/%d/docker/containers" % envs[0]["Id"]
    status, found = call("GET", docker + "/json", **auth)
    ids = [c["Id"] for c in found if "/" + os.environ["TARGET"] in c["Names"]] if status == 200 else []
    check("containers listed", len(ids) == 1, found)
    before = call("GET", "%s/%s/json" % (docker, ids[0]), **auth)[1]["State"]["StartedAt"]
    status, answer = call("POST", "%s/%s/restart?t=1" % (docker, ids[0]), **auth)
    after = call("GET", "%s/%s/json" % (docker, ids[0]), **auth)[1]["State"]
    check("a container restarted from Portainer", status == 204 and after["Running"] and after["StartedAt"] != before, answer)
sys.exit(bool(failed))
PY

docker exec -i "$TARGET" python3 - "$ip" "$gateway" 9443 "$PORT" <<'PY'
import itertools, ssl, sys, urllib.request
# An open port alone proves nothing: next to T-Pot, honeytrap answers on every unused port. Ask for Portainer's status.
tls = ssl._create_unverified_context()
for host, port in itertools.product(sys.argv[1:3], sys.argv[3:]):
    try:
        answer = urllib.request.urlopen("https://%s:%s/api/system/status" % (host, port), timeout=3, context=tls).read()
    except OSError:
        continue
    sys.exit("FAIL  the decoy's side can reach https://%s:%s: %s" % (host, port, answer[:80]))
print("ok    not reachable from the decoy's side")
PY
