# shellcheck shell=bash
# Sourced under the prepare-site mount lock. Never generate an ID over evidence of prior issuance.
site_identity_exists() { [[ -e $1 || -L $1 ]]; }
site_identity_file() { [[ -f $1 && ! -L $1 && $(stat -c '%u:%g:%a:%h' -- "$1") == 0:0:400:1 ]]; }
site_identity_verify() {
    local root=$1 id uuid='^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    if ! site_identity_file "$root/site-id" || [[ $(stat -c %s -- "$root/site-id") != 37 ]]; then die 'invalid original site-id custody'; fi
    if ! IFS= read -r id < "$root/site-id" || [[ ! $id =~ $uuid ]]; then die 'invalid original site-id'; fi
    if site_identity_exists "$root/.site-id.sha256"; then
        site_identity_file "$root/.site-id.sha256" || die 'unsafe original site-id claim'
        sha256sum < "$root/site-id" | cmp -s "$root/.site-id.sha256" - || die 'original site-id differs from claim'
    fi
}
site_identity_status() {
    local root=$1 p evidence
    if site_identity_exists "$root/site-id"; then site_identity_verify "$root" || return 1; printf yes; return; fi
    for p in .site-id.sha256 pki site-render site-vapid initializers oci-canonical kopia-staging ca-claims ca-history.jsonl ca-history.jsonl.pending .ca-timer-cut .ca-timer-cut.pending; do
        ! site_identity_exists "$root/$p" || die 'missing original site-id; restore the whole site, do not reissue'
    done
    for p in volumes inputs; do
        site_identity_exists "$root/$p" || continue
        [[ -d $root/$p && ! -L $root/$p ]] || die 'unsafe site directory before identity issuance'
        if [[ $p == inputs ]]; then
            # An independently presented commissioning policy is allowed on an otherwise empty site.
            evidence=$(find "$root/inputs" -mindepth 1 -maxdepth 1 ! -name .commission.sha256 -print -quit) || die 'cannot inspect prior inputs'
        else
            evidence=$(find "$root/volumes" -mindepth 1 -maxdepth 1 ! -type d -print -quit) || die 'cannot inspect volume roots'
            if [[ -z $evidence ]]; then evidence=$(find "$root/volumes" -mindepth 2 -maxdepth 2 -print -quit) || die 'cannot inspect prior volume state'; fi
        fi
        [[ -z $evidence ]] || die 'missing original site-id; restore the whole site, do not reissue'
    done
    printf no
}
# A missing data directory on a returning site must not trigger application
# first-run setup. New volumes require an explicit offline migration.
site_require_storage() {
    local root=$1 plan=$2 name uid gid rest
    for name in inputs volumes; do
        [[ -d $root/$name && ! -L $root/$name ]] || die 'missing or unsafe original storage root'
    done
    [[ -f $plan && ! -L $plan ]] || die 'missing volume plan'
    while IFS=$'\t' read -r name uid gid rest || [[ -n $name ]]; do
        [[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ && $uid =~ ^[0-9]+$ && $gid =~ ^[0-9]+$ && ! $rest ]] || die 'invalid volume plan'
        [[ -d $root/volumes/$name && ! -L $root/volumes/$name ]] || die 'missing or unsafe original volume; restore before boot'
    done < "$plan"
}
site_identity_commit() (
    set -euo pipefail
    local root=$1 prior=$2 tmpdir src
    tmpdir=$(mktemp -d -- "$root/.issue-site-id.XXXXXXXX"); trap 'rm -rf -- "$tmpdir"' EXIT
    if [[ $prior == yes ]]; then
        # Pre-claim layouts keep their protected original UUID in place, never an imported replacement.
        site_identity_verify "$root"
        site_identity_exists "$root/.site-id.sha256" && return 0
        src=$root/site-id
    else
        if [[ $prior != no ]] || site_identity_exists "$root/site-id" || site_identity_exists "$root/.site-id.sha256"; then die 'site identity appeared during preparation'; fi
        src=$tmpdir/id; cp -- /proc/sys/kernel/random/uuid "$src"; chmod 0400 "$src"
    fi
    sha256sum < "$src" > "$tmpdir/claim"; chmod 0400 "$tmpdir/claim"
    ln -T -- "$tmpdir/claim" "$root/.site-id.sha256"; rm -- "$tmpdir/claim"; sync -f "$root"
    if [[ $prior == no ]]; then ln -T -- "$src" "$root/site-id"; rm -- "$src"; sync -f "$root"; fi
    site_identity_verify "$root"
)
