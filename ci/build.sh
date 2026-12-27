#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Builds the three images of the fake domain controller for the other scripts here. Compiling Samba takes about five
# minutes the first time; after that Docker keeps the result. On GitHub, Samba is built once and loaded by each job.
#   ci/build.sh
set -euo pipefail
cd "$(dirname "$0")/.."
images=(gateway honeydc)
if [[ -z ${CI:-} ]] || ! docker image inspect honeydc-samba:local >/dev/null 2>&1; then images+=(samba); fi
docker compose --env-file /dev/null -f docker-compose.yml build -q "${images[@]}"
