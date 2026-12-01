#!/bin/bash
# Private mount/user namespace; never opens an actual site or writes host /var/lib or /root.
set -euo pipefail
here=$(realpath "$(dirname "$0")/../guest")
if [[ ${1:-} != in-namespace ]]; then
    if (( EUID == 0 )); then exec unshare -m --propagation private -- "$0" in-namespace; fi
    exec unshare --user --map-root-user --map-auto -m --propagation private -- "$0" in-namespace
fi
[[ $EUID == 0 && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
umask 077
mount -t tmpfs -o mode=0755 tmpfs /var/lib
mkdir /var/lib/p0; mount -t tmpfs -o mode=0700 tmpfs /var/lib/p0
mount -t tmpfs -o mode=0755 tmpfs /usr/libexec
mount -t tmpfs -o mode=0700 tmpfs /root
mkdir /usr/libexec/p0 /var/lib/p0/inputs
install -m 0755 "$here/site-commission.sh" /usr/libexec/p0/site-commission
site=/var/lib/p0
printf '%s\n' owner-login > /root/plan
printf '%s\n' P0-COMMISSION-V1 owner-login=labowner owner-email=labowner@p0.invalid qbittorrent=not-accepted 'Local test notice' | /usr/libexec/p0/site-commission enroll "$site" /root/plan
mkdir -p "$site/site-render/slots"
printf '%s\n' original > "$site/site-render/complete"; chmod 0400 "$site/site-render/complete"
openssl rand 32 > "$site/site-render/slots/keycloak-owner-password"; chmod 0400 "$site/site-render/slots/keycloak-owner-password"
handoff() { "$here/owner-access.sh" "$@" >/root/stdout 2>/root/stderr; }
handoff keycloak /root/owner
[[ ! -s /root/stdout && $(stat -c '%a:%h' /root/owner) == 400:1 ]]
{ printf 'login=labowner\ninitial-password='; od -An -tx1 -v "$site/site-render/slots/keycloak-owner-password" | tr -d '[:space:]'; printf '\n'; } | cmp - /root/owner
if handoff keycloak /root/owner || handoff postgres-admin /root/admin; then exit 1; fi
ln -s /root/new /root/dangling; if handoff keycloak /root/dangling; then exit 1; fi
[[ ! -e /root/new && ! -e /root/admin && ! -s /root/stdout ]]
if handoff mail /root/reader; then exit 1; fi
# Entirely new empty mount; the V1 site's policy is not edited.
mount -t tmpfs -o mode=0700 tmpfs "$site"; mkdir "$site/inputs" /root/site-mail-templates
printf '%s\n' P0-COMMISSION-V2 owner-login=labowner owner-email=labowner@p0.invalid qbittorrent=not-accepted owner-mail=private-delivery 'Local test notice' | /usr/libexec/p0/site-commission enroll "$site" /root/plan
mkdir -p "$site/site-render/slots"; printf original > "$site/site-render/complete"; chmod 0400 "$site/site-render/complete"
openssl rand 32 > "$site/site-render/slots/owner-mail-reader"; chmod 0400 "$site/site-render/slots/owner-mail-reader"
handoff mail /root/reader; [[ ! -s /root/stdout && $(stat -c '%a:%h' /root/reader) == 400:1 ]]
{ printf 'login=labowner@p0.home.arpa\ninitial-password='; od -An -tx1 -v "$site/site-render/slots/owner-mail-reader" | tr -d '[:space:]'; printf '\n'; } | cmp - /root/reader
if handoff mail /root/reader || handoff keycloak-mail-submit /root/sender || handoff mail-recovery-admin /root/admin; then exit 1; fi
if handoff wiki-member-a-reader /root/wiki; then exit 1; fi
# Third independent site: six distinct outputs; none exports an operator or sender.
mount -t tmpfs -o mode=0700 tmpfs "$site"; mkdir "$site/inputs" /root/site-wiki-templates
printf '%s\n' P0-COMMISSION-V3 owner-login=labowner owner-email=labowner@p0.invalid qbittorrent=not-accepted owner-mail=private-delivery wiki-member-a=writer wiki-member-b=editor wiki-nonmember=visitor 'Local test notice' | /usr/libexec/p0/site-commission enroll "$site" /root/plan
mkdir -p "$site/site-render/slots"; printf original > "$site/site-render/complete"
for pair in member-a:writer member-b:editor nonmember:visitor; do
    for kind in reader password; do
        slot=wiki-${pair%:*}-$kind; file=$site/site-render/slots/$slot
        openssl rand 32 > "$file"; chmod 0400 "$file"
        handoff "$slot" "/root/$slot"; [[ ! -s /root/stdout && $(stat -c '%a:%h' "/root/$slot") == 400:1 ]]
        name=${pair#*:}; if [[ $kind == reader ]]; then name+=@p0.home.arpa; fi
        { printf 'login=%s\ninitial-password=' "$name"; od -An -tx1 -v "$file" | tr -d '[:space:]'; printf '\n'; } | cmp - "/root/$slot"
        if handoff "$slot" "/root/$slot"; then exit 1; fi
    done
done
if handoff wiki-unknown-password /root/bad || handoff keycloak-mail-submit /root/sender; then exit 1; fi
# Separate V4 selection: the native, mailbox and issuer inputs are never aliases.
if handoff seafile-reader-native /root/foreign; then exit 1; fi
mount -t tmpfs -o mode=0700 tmpfs "$site"; mkdir "$site/inputs" /root/site-seafile-templates
for name in identity-realm.json identity-runtime.env mail-users.json mail-seed.json seafile-users.json caddy.json; do touch "/root/site-seafile-templates/$name"; done
printf '%s\n' P0-COMMISSION-V4 owner-login=labowner owner-email=labowner@p0.invalid qbittorrent=not-accepted owner-mail=private-delivery seafile-reader=filereader seafile-outsider=filevisitor 'Local test notice' | /usr/libexec/p0/site-commission enroll "$site" /root/plan
mkdir -p "$site/site-render/slots"; printf original > "$site/site-render/complete"
for pair in reader:filereader outsider:filevisitor; do
    for kind in issuer mailbox native; do
        slot=seafile-${pair%:*}-$kind; file=$site/site-render/slots/$slot; name=${pair#*:}
        openssl rand 32 > "$file"; chmod 0400 "$file"; [[ $kind == issuer ]] || name+=@p0.home.arpa
        handoff "$slot" "/root/$slot"; [[ ! -s /root/stdout && $(stat -c '%a:%h' "/root/$slot") == 400:1 ]]
        { printf 'login=%s\ninitial-password=' "$name"; od -An -tx1 -v "$file" | tr -d '[:space:]'; printf '\n'; } | cmp - "/root/$slot"
        if handoff "$slot" "/root/$slot"; then exit 1; fi
    done
done
if handoff wiki-member-a-password /root/foreign || handoff seafile-admin-native /root/admin; then exit 1; fi
# FORGEJO1 consumes exactly one acknowledged handoff from a completed native initializer.
mount -t tmpfs -o mode=0700 tmpfs "$site"
mount -t tmpfs -o mode=0755 tmpfs /usr/share
mkdir /usr/share/p0 "$site/inputs" /root/site-forgejo-templates
: > /root/site-forgejo-templates/forgejo-migration.env
printf '%s\n' P0-COMMISSION-FORGEJO1 owner-login=labowner owner-email=labowner@p0.invalid qbittorrent=not-accepted forgejo-roster=owner-collaborator-nonmember 'No product notices selected.' | /usr/libexec/p0/site-commission enroll "$site" /root/plan
state=$site/initializers; people=$site/volumes/forgejo-bootstrap/forgejo-people; unit=p0v3-vm-forgejo-owner-init
mkdir -p "$state" "$people"
chown 1000:1000 "$people"
runtime_id=$(printf 'compiled native roster job' | sha256sum | cut -d ' ' -f1)
printf '%s\t%s\n' "$unit" "$runtime_id" > /usr/share/p0/initializers.tsv
install -m 0400 /usr/share/p0/initializers.tsv "$state/plan.tsv"
printf '%s\n' "$runtime_id" > "$state/$unit.started"
if handoff forgejo-owner-initial /root/fj-early; then exit 1; fi
[[ ! -e $state/$unit.fjowner.handoff ]]
printf '%s\n' "$runtime_id" > "$state/$unit.completed"
for pair in owner:fjowner collaborator:fjcollab nonmember:fjvisitor; do
    name=${pair#*:}; output=/root/$name
    secret=$(openssl rand -hex 32)
    printf '%s\n' "$name" > "$people/$name.intent"
    printf "generated random password is '%s'\nNew user '%s' has been successfully created!\n" "$secret" "$name" > "$people/$name.result"
    chmod 0400 "$people/$name.result"; chown 1000:1000 "$people/$name."{intent,result}
    if handoff "forgejo-${pair%:*}-initial" /root/dangling; then exit 1; fi
    [[ ! -e $state/$unit.$name.handoff ]]
    handoff "forgejo-${pair%:*}-initial" "$output"
    printf 'login=%s\ninitial-password=%s\n' "$name" "$secret" | cmp - "$output"
    [[ -d $state/$unit.$name.handoff && ! -s /root/stdout && $(stat -c '%a:%h' "$output") == 400:1 ]]
    if handoff "forgejo-${pair%:*}-initial" "$output-again"; then exit 1; fi
    [[ ! -e $output-again ]]; unset secret
done
if handoff forgejo-bootstrap-initial /root/admin; then exit 1; fi
echo 'PASS: local owner handoff, no plaintext stdout or arbitrary master grant, protected no-replace output.'
