#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Repository rules CI enforces: licence headers, nothing private tracked, generated files up to date, the image holds
# only the decoy package.
#   ci/check_repo.sh [image]      (default honeydc:local; the image check is skipped if absent)
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${1:-honeydc:local}
SPDX='SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0'
bad=0
while IFS= read -r f; do
  [[ -e $f ]] || continue          # deleted or moved but not yet committed
  grep -qF "$SPDX" <(head -3 "$f") || { echo "missing SPDX header: $f"; bad=1; }
done < <(git ls-files --cached --others --exclude-standard -- '*.py' '*.sh' '*.conf' '*Dockerfile' 'docker-compose*.yml')

tracked=$(git ls-files -- '.env' 'data/*' '*.key' '*.pem' '*.crt' '*state.json*' '*honeytoken.json')
[[ -z $tracked ]] || { echo "private files tracked by git:"; echo "$tracked"; bad=1; }

python3 tools/make_dashboard.py | cmp -s - elk/dashboard.ndjson \
  || { echo "elk/dashboard.ndjson is not what tools/make_dashboard.py writes"; bad=1; }
python3 -c 'import json; json.load(open("elk/index-template.json")); [json.loads(l) for l in open("elk/dashboard.ndjson")]' || bad=1

if docker image inspect "$IMAGE" >/dev/null 2>&1; then
  extra=$(docker run --rm --entrypoint find "$IMAGE" /opt/honeydc -type f ! -path '/opt/honeydc/honeydc/*.py' ! -name schema.txt ! -name nbfs.txt)
  [[ -z $extra ]] || { echo "unexpected files in $IMAGE:"; echo "$extra"; bad=1; }
else
  echo "note: image $IMAGE not built, image content check skipped"
fi
[[ $bad == 0 ]] && echo "repository checks passed"
exit $bad
