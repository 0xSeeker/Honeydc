# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Owns the one network address of the fake domain controller; the other containers live inside it (network_mode: service).
FROM alpine:3.23
RUN apk upgrade --no-cache && apk add --no-cache nftables
COPY rules.sh /rules.sh
CMD ["/bin/sh", "/rules.sh"]
