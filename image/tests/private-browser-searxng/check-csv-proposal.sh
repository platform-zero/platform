#!/usr/bin/env bash
# Source-only patch review. No browser, phases, products, receipts or pin changes.
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
r=qualification/runners
t=image/tests/private-browser-searxng
mkdir -p "$scratch/$r" "$scratch/$t"
cp "$root/$r/"{guest_searxng.cjs,guest_searxng.py,guest_multi_origin.cjs,guest_https_relay.py} "$scratch/$r/"
cp "$root/$t/"{audit-csv-refusal.cjs,test-account-sso.cjs} "$scratch/$t/"
cd "$scratch"
proposal="$root/qualification/coordination/browser-audit/proposals/searxng-csv-refusal.patch"
patch -p1 --batch --fuzz=0 --dry-run < "$proposal"
patch -p1 --batch --fuzz=0 < "$proposal"
node --test "$t/audit-csv-refusal.cjs"
node "$t/test-account-sso.cjs"
python3 -IB - <<'PY'
import runpy
check = runpy.run_path('qualification/runners/guest_searxng.py')['result_for']
# In-memory packet admission only. No call to validate/execute/save.
check({}, None, None, 403, 403)
for bad in (400, 404, 200, 403.0, '403', True):
    for pair in ((bad, 403), (403, bad)):
        try:
            check({}, None, None, *pair)
        except ValueError:
            continue
        raise AssertionError('incorrect structured CSV statuses admitted')
print('Structured statuses: 1 positive, 12 negatives OK')
PY
sha256sum "$r/guest_searxng.cjs" "$r/guest_searxng.py"
