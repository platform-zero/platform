#!/usr/bin/env bash
# Offline review on temporary public source copies only. Never invoke a product,
# guest, case admission/execution command, image builder or commissioning enroll.
set -euo pipefail
src=$(cd "$(dirname "$0")/../../.." && pwd)
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT
cd "$src"; p=qualification/coordination/browser-audit/proposals; t=image/tests/private-browser-searxng
patches=(searxng-csv-refusal searxng-nonmember-commission searxng-nonmember-case searxng-nonmember-relay)
for proposal in "${patches[@]}"; do
    while read -r path; do cp --parents "$path" "$tmp"; done < <(awk '$1=="diff" && $2=="--git" {print substr($3,3)}' "$p/$proposal.patch")
done
cp --parents qualification/runners/{guest_multi_origin.cjs,guest_https_relay.py,guest_keycloak_browser.py,guest_owner_mail.py,keykeeper-browser.py,guest_searxng_nonmember.cjs,guest_searxng_nonmember.py} "$tmp"
cp --parents image/{ovmf_test.py,cold-site.py} "$t/"{audit-csv-refusal.cjs,test-account-sso.cjs,test-nonmember.cjs,test-nonmember-contexts.cjs,test-nonmember-custody.py,test-nonmember-optin.py,test-integration.py} "$tmp"
cd "$tmp"; for proposal in "${patches[@]}"; do
    git apply --check "$src/$p/$proposal.patch"; git apply "$src/$p/$proposal.patch"
done
bash -n image/tests/private-browser-transport.sh
for f in image/{build-debian13.sh,guest/{owner-access,site-render,site-commission}.sh}; do bash -n "$f"; done
node --test "$t/"{test-nonmember.cjs,test-nonmember-contexts.cjs,audit-csv-refusal.cjs,test-account-sso.cjs}
python3 -IB "$t/test-nonmember-custody.py" -v
python3 -IB "$t/test-nonmember-optin.py" -v
python3 -IB "$t/test-integration.py" Integration.test_every_first_party_executable_is_pinned Integration.test_search_wait_observes_serving_jobs_on_every_handoff_mail_only_on_first_use WorkerOrder.test_search_only_after_checked_named_witness -v
