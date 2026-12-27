#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Starts from nothing every time, and once a day (HDC_RESET_HOURS), so that nothing an intruder changes can stay.
set -eu
umask 022
python3 /opt/provision.py "${1:?file written by honeydc.samba_export}"
echo "honeydc: Samba is ready"
exec timeout -k 10 "${HDC_RESET_HOURS:-24}h" samba -F --no-process-group
