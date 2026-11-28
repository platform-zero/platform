#!/bin/bash
# Read-only observer for the deliberately damaged, separately restored test disk.
set -euo pipefail
site=/var/lib/p0
mountpoint -q "$site"
[[ ! -e $site/site-id && ! -L $site/site-id && -f $site/.site-id.sha256 && ! -L $site/.site-id.sha256 ]]
[[ $(stat -c '%u:%g:%a:%h' "$site/.site-id.sha256") == 0:0:400:1 ]]
[[ $(systemctl show -p ActiveState --value p0-site-prepare.service) == failed ]]
[[ $(systemctl show -p ActiveState --value p0-appliance.service) == inactive ]]
journalctl -b -q -u p0-site-prepare.service -o cat --no-pager --grep='^p0-site: missing original site-id;' | grep '^p0-site: missing original site-id;' >/dev/null
echo 'P0-IDENTITY-LOSS refused-original-missing'
