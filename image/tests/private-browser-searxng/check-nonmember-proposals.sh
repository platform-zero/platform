#!/usr/bin/env bash
# Source only. The integration baseline is the coordinator's feature tip, not
# the published main ref (which predates qualification). No checkout or VM.
set -euo pipefail
src=$(cd "$(dirname "$0")/../../.." && pwd)
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT
base=9933c23ed702bfff19770dc1cfa15dae3a105f93
p=qualification/coordination/browser-audit/proposals; t=image/tests/private-browser-searxng
[[ $# == 0 || ( $# == 1 && $1 == --closures ) ]] || exit 2
cd "$src"; git archive "$base" | tar -x -C "$tmp"
cp --parents qualification/runners/{searxng-browser.py,guest_searxng_nonmember.cjs,guest_searxng_nonmember.py,test_searxng_browser_oracle.py} "$tmp"
cp -r "$t/." "$tmp/$t/"
cd "$tmp"
for proposal in csv-refusal nonmember-commission nonmember-case nonmember-relay; do
    git apply --check "$src/$p/searxng-$proposal.patch"; git apply "$src/$p/searxng-$proposal.patch"
done
if [[ ${1:-} == --closures ]]; then python3 -IB "$t/test-host-entry.py" --closures; exit; fi
bash -n image/tests/private-browser-transport.sh
for f in image/{build-debian13.sh,guest/{owner-access,site-render,site-commission}.sh}; do bash -n "$f"; done
node --test "$t/"{test-nonmember.cjs,test-nonmember-contexts.cjs,audit-csv-refusal.cjs,test-account-sso.cjs}
python3 -IB qualification/runners/test_searxng_browser_oracle.py -v
python3 -IB "$t/test-nonmember-custody.py" -v
python3 -IB "$t/test-nonmember-optin.py" -v
python3 -IB "$t/test-integration.py" Integration.test_every_first_party_executable_is_pinned Integration.test_search_wait_observes_serving_jobs_on_every_handoff_mail_only_on_first_use Integration.test_actual_compiler_adapter_authorities_and_group WorkerOrder.test_search_only_after_checked_named_witness -v
python3 -IB "$t/test-host-entry.py" -v
