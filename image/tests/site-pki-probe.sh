#!/bin/bash
# Read-only observer, not installed in the release. No secret material in serial output.
set -eu
trap 'echo "Canonical observer failed at line $LINENO" >&2' ERR
mountpoint -q /var/lib/p0
cd /var/lib/p0/inputs
openssl verify -trusted postgres-ca.pem -purpose sslserver -verify_hostname postgres postgres.pem >/dev/null
if openssl verify -trusted postgres-ca.pem -verify_hostname not-postgres postgres.pem >/dev/null 2>&1; then exit 1; fi
[[ $(stat -c '%u:%g:%a' postgres-key.pem) == 999:999:400 ]]
[[ $(stat -c '%u:%g:%a' /var/lib/p0/pki/postgres/ca-key.pem) == 0:0:400 ]]
# This is a PKI-only boot witness. Do not mask the independent site-input failure.
missing=$(journalctl -b -u p0-site-prepare.service -o cat | grep 'unprovisioned runtime site inputs:')
[[ $missing == *postgres-hba.conf* && $missing != *postgres.pem* && $missing != *postgres-ca.pem* && $missing != *postgres-key.pem* ]]
[[ $(systemctl show -p ActiveState --value p0-site-prepare.service) == failed ]]
fp=$(sha256sum postgres-ca.pem postgres.pem | sha256sum)
printf 'P0-PKI postgres-public-identity=%s\n' "${fp%% *}"
