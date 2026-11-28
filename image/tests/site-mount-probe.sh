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
# On a fresh full image independently count actual generated files; never read a secret into the log.
if [[ -s /usr/share/p0/site-policy.list && ! -e $site/commission.policy ]]; then
    printf 'P0-MOUNT unclaimed (no site policy supplied)\n'
elif [[ -s /usr/share/p0/site-pki.tsv ]]; then
    pki=0; rendered=0; standing=0
    while IFS=$'\t' read -r name _ _ _ source; do
        case $source in
            site-pki|site-render|fresh-env)
                [[ -s $site/inputs/$name && ! -L $site/inputs/$name ]] || { echo "missing generated file $name"; exit 1; }
                if [[ $source == site-pki ]]; then ((pki+=1)); else ((rendered+=1)); fi ;;
            site) if [[ -f $site/inputs/$name ]]; then ((standing+=1)); fi ;;
        esac
    done < /usr/share/p0/inputs.tsv
    if [[ -e $site/inputs/firefly-db-ca.pem ]]; then cmp "$site/inputs/firefly-db-ca.pem" "$site/inputs/postgres-ca.pem"; fi
    if [[ -e $site/inputs/mastodon-rss-ca.pem ]]; then
        cmp "$site/inputs/mastodon-rss-ca.pem" "$site/inputs/mastodon-ca.pem"
        [[ $(stat -c '%u:%g:%a' "$site/inputs/mastodon-rss-ca.pem") == '10000:10000:400' ]]
    fi
    printf 'P0-MOUNT generated-pem=%s generated-other=%s existing-external=%s\n' "$pki" "$rendered" "$standing"
fi
printf 'P0-MOUNT uuid=%s\n' "$(blkid -s UUID -o value "$disk")"
