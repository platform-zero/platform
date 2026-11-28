#!/bin/bash
# Test observer: no provisioning, starts no services, never prints site input values.
set -eu
site=/var/lib/p0
disk=$(findmnt -nro SOURCE --mountpoint "$site")
[[ $(blkid -s LABEL -o value "$disk") == P0SITE ]]
[[ $(findmnt -nro FSTYPE --mountpoint "$site") == ext4 ]]
opts=$(findmnt -nro OPTIONS --mountpoint "$site")
[[ ,$opts, == *,rw,* ]]
printf 'P0-MOUNT services=%s archives=%s prepare=%s appliance=%s\n' "$(wc -l </usr/share/p0/services.list)" "$(wc -l </usr/share/p0/images.tsv)" "$(systemctl show --value -p ActiveState p0-site-prepare.service)" "$(systemctl show --value -p ActiveState p0-appliance.service)"
printf 'P0-MOUNT uuid=%s\n' "$(blkid -s UUID -o value "$disk")"
