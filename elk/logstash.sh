#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Starts Logstash with HoneyDC's pipeline. The GeoLite2 files inside the image are named explicitly, so that
# Logstash does not go and fetch newer ones.
set -euo pipefail
[[ $(arch) != aarch64 ]] || export _JAVA_OPTIONS=-XX:UseSVE=0
city=$(compgen -G '/usr/share/logstash/vendor/bundle/jruby/*/gems/logstash-filter-geoip-*/vendor/GeoLite2-City.mmdb' | head -1)
GEOIP_DIR=$(dirname "$city")
export GEOIP_DIR
exec /usr/share/logstash/bin/logstash -f /elk/logstash.conf --pipeline.ecs_compatibility disabled \
  --api.enabled false --log.level warn
