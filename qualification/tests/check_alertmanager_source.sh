#!/bin/bash
# Reconstruct the proposed integration without touching this worktree or invoking
# a live dispatcher. Tests consume only throwaway synthetic source/IO.
set -euo pipefail
repo=$(git rev-parse --show-toplevel); cd "$repo"
scratch=$(mktemp -d); trap 'rm -rf -- "$scratch"' EXIT
src=$scratch/src; mkdir "$src"; git archive HEAD | tar -x -C "$src"
# The source, including the shared selector, is now part of the committed tree.
# Applying an overlay here would test different bytes from the release source.
for path in image/{build-debian13.sh,guest/site-{commission,render}.sh,guest/owner-access.sh,tests/private-browser-transport.sh} qualification/runners/guest_alertmanager_native.sh; do bash -n "$src/$path"; done
# Legal decision deliberately left unset, no guest enrollment. Exercise the
# real encoder and the exact guest validate function on bounded public text.
printf 'offline notice\n' > "$scratch/notice"
encode=(python3 -IB "$src/image/commission-policy.py" --owner-login labowner --owner-email labowner@p0.invalid --planka-notice "$scratch/notice" --private-owner-mail)
"${encode[@]}" --alertmanager-excluded alertsvisitor "$scratch/profile"
grep -Fxq P0-COMMISSION-ALERTMANAGER1 "$scratch/profile"; grep -Fxq qbittorrent=not-accepted "$scratch/profile"
if "${encode[@]}" --alertmanager-excluded alertsvisitor --wiki-roster a b c "$scratch/mixed" 2>/dev/null; then exit 1; fi
if "${encode[@]}" --alertmanager-excluded alertsvisitor --ntfy-roster ntfyreader ntfyvisitor "$scratch/mixed" 2>/dev/null; then exit 1; fi
validate=$(awk '/^validate\(\) \{/{on=1} on{print} on && /^}/{exit}' "$src/image/guest/site-commission.sh")
check_profile() ( set -euo pipefail; declare -A people; fail(){ exit 1; }; eval "$validate"; validate "$1"; [[ $alertmanager_roster == enrolled && ${people[alertmanager-excluded]} == alertsvisitor ]]; )
check_profile "$scratch/profile"; printf 'seafile-reader=foreign\n' >> "$scratch/profile"; if check_profile "$scratch/profile"; then exit 1; fi
# The no-effects v2 admission requires non-/tmp paths for dummy image/browser;
# test-owned temporary names live only for this process and do not launch either.
python3 -IB "$src/qualification/tests/test_alertmanager_host.py" -v
node --test "$src/qualification/runners/test_guest_alertmanager.cjs"
python3 -IB "$src/qualification/runners/test_alertmanager_browser_detail.py" -v
