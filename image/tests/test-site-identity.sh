#!/bin/bash
set -euo pipefail
if (( EUID != 0 )); then exec fakeroot -- bash "$0"; fi
umask 077
# shellcheck source=image/guest/site-identity.sh
source "$(dirname "$0")/../guest/site-identity.sh"
w=$(mktemp -d); trap 'rm -rf -- "$w"' EXIT
s=$w/site; mkdir -p "$s/inputs" "$s/volumes/postgres"; touch "$s/inputs/.commission.sha256"
die() { printf 'identity refused: %s\n' "$*" >&2; exit 1; }
refuse() { if ( "$@" ) >"$w/reason" 2>&1; then echo 'unexpected issuance or verification success' >&2; exit 1; fi; grep -Fq 'identity refused:' "$w/reason"; }
[[ $(site_identity_status "$s") == no ]]; site_identity_commit "$s" no
cp -a "$s" "$w/restored"; original=$(< "$s/site-id"); [[ ${#original} == 36 && $(site_identity_status "$w/restored") == yes ]]
site_identity_commit "$w/restored" yes; diff -qr "$s" "$w/restored"
printf 'postgres\t999\t999\n' > "$w/plan"
site_require_storage "$s" "$w/plan"
rmdir "$s/volumes/postgres"; refuse site_require_storage "$s" "$w/plan"
[[ ! -e $s/volumes/postgres ]]
ln -s "$w/restored/volumes/postgres" "$s/volumes/postgres"; refuse site_require_storage "$s" "$w/plan"
rm "$s/volumes/postgres"; mkdir "$s/volumes/postgres"
# A protected pre-claim site is ratcheted in place, never reissued just because the old image lacked a claim.
rm "$w/restored/.site-id.sha256"; site_identity_commit "$w/restored" yes; diff -qr "$s" "$w/restored"
rm "$s/site-id"; refuse site_identity_status "$s"; refuse site_identity_commit "$s" no; [[ ! -e $s/site-id ]]
cp -a "$w/restored/site-id" "$s/site-id"; chmod 0600 "$s/site-id"; refuse site_identity_status "$s"
printf '%s\n' 'aaaaaaaa-bbbb-4ccc-9ddd-eeeeeeeeeeee' > "$s/site-id"; chmod 0400 "$s/site-id"; refuse site_identity_status "$s"
rm "$s/site-id" "$s/.site-id.sha256"; touch "$s/volumes/postgres/PG_VERSION"; refuse site_identity_status "$s"
rm "$s/volumes/postgres/PG_VERSION"; touch "$s/inputs/native.key"; refuse site_identity_status "$s"
rm "$s/inputs/native.key"; ln -s /nonexistent "$s/site-id"; refuse site_identity_status "$s"; rm "$s/site-id"
for marker in oci-canonical site-render pki initializers site-vapid ca-claims ca-history.jsonl ca-history.jsonl.pending .ca-timer-cut .ca-timer-cut.pending; do mkdir "$s/$marker"; refuse site_identity_status "$s"; rmdir "$s/$marker"; done
[[ ! -e $s/.site-id.sha256 && ! -e $s/site-id ]]
echo 'PASS: original UUID, exact restore, protected legacy UUID, changed/lost file or claim, prior custody/volume/store and symlink refusal.'
