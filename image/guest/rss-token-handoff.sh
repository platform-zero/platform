#!/usr/bin/env bash
# Transfer only the fresh native Mastodon issuer's ledger. Never log token bytes.
set -euo pipefail
umask 077
site=/var/lib/p0
issuer=p0v3-vm-mastodon-rss-feature
state=$site/initializers
source_dir=$site/volumes/mastodon-bootstrap
source=$source_dir/rss-tokens.json
target=$site/inputs/mastodon-rss-tokens.json
die() { echo "p0-rss: $*" >&2; exit 1; }
mountpoint -q "$site" || die 'P0SITE is not mounted'
identity=$(awk -F '\t' -v issuer="$issuer" '$1 == issuer {print $2}' "$state/plan.tsv")
[[ $identity =~ ^[a-f0-9]{64}$ ]] || die 'no authorized native issuer'
for receipt in started completed; do
    file=$state/$issuer.$receipt
    [[ -f $file && ! -L $file && $(<"$file") == "$identity" ]] || die 'native issuance has no matching completion'
done
[[ -d $source_dir && ! -L $source_dir && $(stat -c '%u:%g:%a' "$source_dir") == 991:991:700 &&
   -f $source && ! -L $source && $(stat -c '%u:%g:%a:%h' "$source") == 991:991:600:1 ]] || die 'invalid native ledger custody'
tmp=$(mktemp -- "$site/inputs/.rss-handoff.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
dd if="$source" of="$tmp" iflag=nofollow,nonblock,count_bytes count=131073 status=none
size=$(stat -c %s "$tmp")
(( size > 0 && size <= 131072 )) || die 'invalid native ledger size'
if [[ -e $target || -L $target ]]; then
    [[ -f $target && ! -L $target && $(stat -c '%u:%g:%a:%h' "$target") == 10000:10000:400:1 ]] || die 'unsafe existing ledger'
    cmp -s -- "$tmp" "$target" || die 'existing ledger differs from native issuance'
else
    chown 10000:10000 "$tmp"
    chmod 0400 "$tmp"
    sync -f "$tmp"
    ln -T -- "$tmp" "$target"
    rm -- "$tmp"
    sync -f "$site/inputs"
fi
