#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Adds AgentSnare's web tripwire for AI agents (port 8530) to HoneyDC: one name, one address, one dashboard.
# AgentSnare stays a project of its own and is not changed. Can be run again at any time.
#   tools/join_agentsnare.sh [--ip ADDRESS] [--agentsnare FOLDER] [--no-start] [service...]
#     --ip          this machine's address on the network you defend (default: HDC_PUBLIC_IP in .env)
#     --agentsnare  AgentSnare's folder (default: ../AgentSnare, fetched from GitHub if it is not there)
#     --no-start    only prepare .env
#     service...    start these only, for example: honeydc samba agentsnare   (default: everything, with Kibana)
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=https://github.com/0xSeeker/AgentSnare
die() { echo "join_agentsnare: $*" >&2; exit 1; }
get() { sed -n "s/^$1=//p" .env | tail -1 | sed "s/^[\"']//; s/[\"']\$//"; }
put() {                                                      # put NAME VALUE: change the line in .env, or add it
  NAME=$1 VALUE=$2 awk 'BEGIN { n = ENVIRON["NAME"]; line = n "=" ENVIRON["VALUE"] }
    index($0, n "=") == 1 || index($0, "#" n "=") == 1 { if (!done) print line; done = 1; next } { print }
    END { if (!done) print line }' .env > .env.new
  cat .env.new > .env; rm .env.new
}

ip='' folder='' start=yes
while [[ ${1:-} == --* ]]; do
  case $1 in
    --ip) ip=${2:?--ip needs an address}; shift 2;;
    --agentsnare) folder=${2:?--agentsnare needs a folder}; shift 2;;
    --no-start) start=no; shift;;
    --help) sed -n '3,10s/^# \{0,1\}//p' "$0"; exit 0;;
    *) die "unknown option $1 (see --help)";;
  esac
done
docker compose version >/dev/null 2>&1 || die "Docker with the compose plugin is needed, and the right to use it"
[[ -e .env ]] || cp .env.example .env

# the address
ip=${ip:-$(get HDC_PUBLIC_IP)}
[[ $ip =~ ^[0-9]+(\.[0-9]+){3}$ ]] || die "give this machine's address, probably: --ip $(hostname -I 2>/dev/null | awk '{ print $1 }')"
put HDC_PUBLIC_IP "$ip"

# AgentSnare's folder
folder=${folder:-$(get HDC_AGENTSNARE_DIR)}; folder=${folder:-../AgentSnare}
if [[ ! -e $folder ]]; then
  echo "== fetching AgentSnare from $REPO into $folder"
  git clone -q --depth 1 "$REPO" "$folder"
fi
[[ -e $folder/docker/agentsnare/Dockerfile ]] || die "$folder is not AgentSnare: docker/agentsnare/Dockerfile is missing"
put HDC_AGENTSNARE_DIR "$(cd "$folder" && pwd)"

# both must show the same name: the one in .env, or else the one the decoy already uses or will use
if [[ -z $(get HDC_DOMAIN) || -z $(get HDC_HOSTNAME) ]]; then
  echo "== building HoneyDC and asking for its name"
  base() { COMPOSE_FILE=docker-compose.yml docker compose "$@"; }
  base build -q init
  names=$(base run --rm -T init python3 -m honeydc.samba_export --names)
  while IFS='=' read -r name value; do put "$name" "${value%$'\r'}"; done <<< "$names"
  [[ -n $(get HDC_DOMAIN) && -n $(get HDC_HOSTNAME) ]] || die "the decoy did not say its name"
fi

files=$(get COMPOSE_FILE); files=${files:-docker-compose.yml}    # from now on every "docker compose" here means both
[[ :$files: == *:docker-compose.agentsnare.yml:* ]] || files+=:docker-compose.agentsnare.yml
[[ ! -e docker-compose.override.yml || :$files: == *:docker-compose.override.yml:* ]] || files+=:docker-compose.override.yml
put COMPOSE_FILE "$files"
echo "== joined as $(get HDC_HOSTNAME).$(get HDC_DOMAIN) on $ip (saved in .env)"
[[ $start == yes ]] || { echo "Start both with: docker compose up -d --build"; exit 0; }

# another web server may already hold the port
if [[ ! -e docker-compose.override.yml && -z $(docker ps -q --filter name='^honeydc-agentsnare$') ]] && command -v ss >/dev/null; then
  taken=$(ss -Hltn "sport = :8530" | awk '{ print $4 }' | grep -E "^(0\.0\.0\.0|\*|\[::\]|${ip//./\\.}):" || true)
  [[ -z $taken ]] || die "port 8530 is already used on this machine"
fi
docker compose up -d --build "$@"
echo "== running. Tripwire: $ip port 8530. Its events are in the same dashboard."
