#!/bin/bash
# Clean, disposable *source* assembly; never run an appliance or import case evidence.
set -euo pipefail
umask 077
root=$(git -C "$(dirname -- "$0")" rev-parse --show-toplevel)
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
git -C "$root" archive HEAD | tar -x -C "$work"
cd "$work"
p=qualification/coordination/browser-audit/proposals/grafana-appliance-integration.patch
git apply --whitespace=error -- "$p"
for script in image/{build-debian13,guest/site-render,guest/site-commission,guest/grafana-handoff,tests/private-browser-transport}.sh; do bash -n "$script"; done
# Syntax-check the observer relay, do not start it.
awk '/<<.PERL.$/{p=1;next} /^PERL$/{p=0} p' image/tests/private-browser-transport.sh | perl -c
bash qualification/runners/test_guest_grafana_guest.sh
CGO_ENABLED=0 GOOS=linux GOPROXY=off GOTOOLCHAIN=local go test image/guest/grafana-people{,_test}.go
node --test qualification/runners/test_guest_grafana.cjs
for test in test_guest_grafana_host test_guest_grafana_entry test_grafana_browser_audit test_appliance_keycloak_case; do
    python3 -IB "qualification/runners/$test.py" -v
done
printf 'Grafana source assembly checked; dispatch remains held.\n'
