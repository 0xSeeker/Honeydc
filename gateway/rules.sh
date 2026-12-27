#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Nothing inside may start a connection: not HoneyDC, and above all not Samba, which is real software that somebody may
# break into one day. Answers to visitors pass. With HDC_WEBHOOK, HoneyDC's own user (2000) may reach the outside.
set -eu
webhook=''
[ -z "${HDC_WEBHOOK:-}" ] || webhook='meta skuid 2000 meta l4proto { tcp, udp } accept'
nft -f - <<RULES
add table inet honeydc
delete table inet honeydc
table inet honeydc {
  chain out {
    type filter hook output priority 10; policy drop;
    $webhook
    ip daddr 127.0.0.11 drop
    oifname "lo" accept
    ct state established,related accept
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
  }
}
RULES
echo "honeydc: no outgoing connections${webhook:+, except for the webhook}"
trap 'exit 0' TERM INT
while :; do sleep 3600 & wait $!; done
