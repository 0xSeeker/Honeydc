#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Installs the index template, the retention policy and the Kibana dashboard. Safe to run again.
set -euo pipefail
ES=http://elasticsearch:9200 KB=http://kibana:5601/kibana
[[ ${RETENTION_DAYS:=30} =~ ^[0-9]+$ ]] || { echo "HDC_RETENTION_DAYS must be a number of days"; exit 1; }
put() { curl -sSf -o /dev/null -X PUT -H 'Content-Type: application/json' "$ES/$1" -d "$2" && echo "installed: $1"; }
put _ilm/policy/honeydc '{"policy":{"phases":{"hot":{"actions":{}},"delete":{"min_age":"'"$RETENTION_DAYS"'d","actions":{"delete":{}}}}}}'
put _index_template/honeydc "$(< /elk/index-template.json)"
answer="Kibana did not answer"
for _ in $(seq 1 200); do
  if grep -q '"level":"available"' <<< "$(curl -s -m 10 "$KB/api/status")"; then
    answer=$(curl -s -m 60 -X POST -H 'kbn-xsrf: honeydc' --form file=@/elk/dashboard.ndjson \
      "$KB/api/saved_objects/_import?overwrite=true") || answer="no answer to the import"
    if grep -q '"success":true' <<< "$answer"; then echo "installed: dashboard"; exit 0; fi
  fi
  sleep 3
done
echo "dashboard not installed: $answer"; exit 1
