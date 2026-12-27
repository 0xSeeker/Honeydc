#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Fails when an image of the decoy has a known serious vulnerability with a fix available. Build first: ci/build.sh
#   ci/trivy.sh [image...]
set -euo pipefail
(( $# )) || set -- honeydc:local honeydc-gateway:local honeydc-samba:local
fail=0
for image in "$@"; do
  echo "== $image"
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v honeydc-trivy:/root/.cache aquasec/trivy:0.77.0 \
    image --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$image" || fail=1
done
exit $fail
