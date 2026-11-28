#!/usr/bin/env bash
# A durable, non-replayable attempt on the P0SITE filesystem. A failed or
# interrupted job needs operator recovery, not an automatic retry.
set -Eeuo pipefail
trap 'exit 255' ERR
umask 077
site=/var/lib/p0
state=$site/initializers
die() { echo "p0-initializer: $*" >&2; exit 255; }
[[ $# -ge 3 ]] || die 'invalid arguments'
action=$1 unit=$2 identity=$3; shift 3
[[ $unit =~ ^p0v3-vm-[a-z][a-z0-9-]{0,39}$ && $identity =~ ^[a-f0-9]{64}$ ]] || die 'invalid initializer identity'
mountpoint -q "$site" || die 'P0SITE is not mounted'
[[ -d $state && ! -L $state && $(stat -c '%u:%g:%a' "$state") == 0:0:700 ]] || die 'invalid initializer journal'
plan=$state/plan.tsv
[[ -f $plan && ! -L $plan ]] || die 'missing initializer plan'
grep -Fxq -- "$unit"$'\t'"$identity" "$plan" || die "$unit was not authorized on the original site"
started=$state/$unit.started
completed=$state/$unit.completed
valid() { [[ -f $1 && ! -L $1 && $(<"$1") == "$identity" ]]; }
absent() { [[ ! -e $1 && ! -L $1 ]]; }
publish() {
    local target=$1
    tmp=$(mktemp -- "$state/.receipt.XXXXXXXX")
    trap 'rm -f -- "$tmp"' EXIT
    printf '%s\n' "$identity" > "$tmp"
    sync -f "$tmp"
    ln -T -- "$tmp" "$target"
    sync -f "$state"
}
case $action in
    check)
        if valid "$started" && valid "$completed"; then exit 1; fi # systemd skips without failure
        if ! absent "$started" || ! absent "$completed"; then
            die "$unit has an uncertain or changed attempt; refusing replay"
        fi
        ;;
    begin)
        if ! absent "$started" || ! absent "$completed"; then die "$unit already attempted"; fi
        for input in "$@"; do
            [[ $input =~ ^[a-z][a-z0-9.-]{0,79}$ && -f $site/inputs/$input && ! -L $site/inputs/$input ]] || die "missing or invalid input $input for $unit"
        done
        publish "$started"
        ;;
    complete)
        if ! valid "$started" || ! absent "$completed"; then die "$unit has no matching uncompleted intent"; fi
        # sync -f is syncfs: flush native effects on the site disk before committing success.
        sync -f "$site"
        publish "$completed"
        ;;
    *) die 'invalid action' ;;
esac
