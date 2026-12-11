#!/bin/bash
set -Eeuo pipefail
exec 3>/dev/ttyS1
stty -F /dev/ttyS1 raw -echo
trap 'echo "P0-DECISION rejected line $LINENO" >&3' ERR
until systemctl is-active --quiet p0-appliance.service; do
    if systemctl --failed --plain --no-legend --no-pager | grep -q '^p0'; then echo 'P0-DECISION rejected startup' >&3; exit 1; fi
    sleep 2
done
systemctl is-active --quiet p0v3-vm-guard.service
python3 -IB "$CREDENTIALS_DIRECTORY/p0-crowdsec-journey" >&3
