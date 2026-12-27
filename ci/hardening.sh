#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Checks that a running container keeps its hardening: read-only root filesystem, every Linux capability dropped, no-new-privileges, a
# memory limit, non-root. Samba and the gateway need root and the few rights listed here, and nothing more.
#   ci/hardening.sh [container]        (default: honeydc)
set -euo pipefail
C=${1:-honeydc}
bad=0
ok()  { echo "ok    $*"; }
bad() { echo "FAIL  $*"; bad=1; }
q() { docker inspect -f "$1" "$C"; }
[[ "$(q '{{.State.Running}}')" == true ]] || { echo "container $C is not running"; exit 1; }
case $C in
  *samba*) rights="CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID" root=yes;;
  *gateway*) rights="CAP_NET_ADMIN" root=yes;;
  *) rights="" root=no;;
esac
[[ $root == yes ]] || { if [[ "$(q '{{.Config.User}}')" == 2000:2000 ]]; then ok "runs as 2000:2000"; else bad "user is '$(q '{{.Config.User}}')', not 2000:2000"; fi; }
if [[ "$(q '{{.HostConfig.ReadonlyRootfs}}')" == true ]]; then ok "read-only root filesystem"; else bad "root filesystem is writable"; fi
if [[ " $(q '{{join .HostConfig.CapDrop " "}}') " == *" ALL "* ]]; then ok "all capabilities dropped"; else bad "capabilities not dropped (cap_drop: ALL)"; fi
given=$(q '{{join .HostConfig.CapAdd "\n"}}' | sed '/^$/d; s/^CAP_//; s/^/CAP_/' | sort | paste -sd' ')
if [[ $given == "$rights" ]]; then ok "added capabilities: ${rights:-none}"; else bad "capabilities added: $given"; fi
if [[ "$(q '{{join .HostConfig.SecurityOpt " "}}')" == *no-new-privileges* ]]; then ok "no-new-privileges"; else bad "no-new-privileges not set"; fi
if [[ "$(q '{{.HostConfig.Privileged}}')" == false ]]; then ok "not privileged"; else bad "privileged container"; fi
if (( $(q '{{.HostConfig.Memory}}') > 0 )); then ok "memory limit $(( $(q '{{.HostConfig.Memory}}') / 1048576 )) MiB"; else bad "no memory limit"; fi
if [[ "$(q '{{.HostConfig.NetworkMode}}')" != host ]]; then ok "not on the host network"; else bad "uses the host network"; fi
[[ $root == no ]] || exit $bad
uids=$(docker top "$C" -eo pid,uid,args | awk 'NR>1 && /honeydc/ {print $2}' | sort -u)
if [[ "$uids" == 2000 ]]; then ok "decoy process uid 2000"; else bad "decoy process uid(s): '${uids}'"; fi
exit $bad
