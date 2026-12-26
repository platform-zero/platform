#!/bin/bash
# Isolated commissioned domain. No issuer, DNS update, or public network.
set -euEo pipefail
umask 077
ulimit -c 0
trap 'echo "Canonical observer failed at line $LINENO" >&2' ERR
[[ $# == 9 && $1 == services && $2 == edge-reload && $EUID == 0 && $(systemd-detect-virt --vm) == kvm ]]
[[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-disruptive") == provider.caddy:reload-once ]]
[[ $(<"$CREDENTIALS_DIRECTORY/p0-regression") == "$3" && $(</opt/ca/runner.sha256) == "$4" ]]
[[ $(sha256sum </usr/share/p0/assurance.json) == "$5  -" ]]
[[ $(findmnt -no FSTYPE /run) == tmpfs && $(wc -l </proc/swaps) == 1 ]]
for unit in p0-ca.timer p0-ca.service; do
    [[ $(systemctl show -P LoadState "$unit") == loaded ]]
done
echo "P0_COORD reserved $3 edge"
end=$((SECONDS+4800))
declare -A activated=()
last_import=0
until systemctl is-active --quiet p0-domain-link.service; do
    if [[ ${P0_ACTIVITY_FD:-} == 1 ]]; then
        if [[ -f /run/p0-import-count ]]; then
            imported=$(</run/p0-import-count)
            [[ $imported =~ ^[1-9][0-9]{0,2}$ ]]
            if (( imported > last_import )); then
                last_import=$imported
                echo "P0_ACTIVITY imported $imported"
            fi
        fi
        for unit in p0-site-prepare p0v3-vm-{postgres,keycloak,caddy}; do
            if [[ ! ${activated[$unit]+yes} ]] && systemctl is-active --quiet "$unit.service"; then
                activated[$unit]=1
                echo "P0_ACTIVITY active $unit.service"
            fi
        done
    else
        (( SECONDS < end ))
    fi
    failed=$(systemctl list-units --state=failed --no-legend --plain --no-pager 'p0*.service')
    if [[ -n $failed ]]; then
        case ${failed%% *} in
            p0v3-vm-caddy.service|p0v3-vm-keycloak.service|p0v3-vm-postgres.service)
                echo "P0_CA_BOOT failed ${failed%% *}"; exit 1;;
        esac
        false
    fi
    sleep 3
done
for unit in p0-site-prepare p0v3-vm-{postgres,keycloak,caddy} p0-domain-link; do
    systemctl is-active --quiet "$unit.service"
done
for unit in p0-appliance.service p0-ca.timer p0-ca.service p0v3-vm-erp-native-site-install.service p0v3-vm-mariadb.service; do
    [[ $(systemctl show -P ActiveState "$unit") == inactive ]]
done
jobs=$(systemctl list-jobs --no-legend --no-pager p0-ca.timer p0-ca.service p0-appliance.service)
[[ -z $jobs && ! -e /run/p0-ca.json && ! -L /run/p0-ca.json && -s /run/p0-rtc-edge/root.pem ]]
cmp -s /run/p0-ca-first-boot /var/lib/p0/site-id
cmp -s "$CREDENTIALS_DIRECTORY/p0-commission-v1" /var/lib/p0/commission.policy
[[ $(blockdev --getro /dev/vdc) == 1 && $(blockdev --getsize64 /dev/vdc) == "$7" ]]
mkdir -m0700 /run/p0-ca-caddy
head -c "$6" /dev/vdc >/run/p0-ca-caddy/issuer.crl
chmod 0400 /run/p0-ca-caddy/issuer.crl
[[ $(sha256sum </run/p0-ca-caddy/issuer.crl) == "$8  -" ]]
python3 -IB - <<'PY'
from pathlib import Path
import json,subprocess as sp
nic,=[p for p in Path('/sys/class/net').iterdir() if (p/'device').exists()]
assert (nic/'address').read_text().strip()=='52:54:00:70:00:01'
for family in ('-4','-6'):
    assert not sp.check_output(['ip',family,'route','show','table','all','default'])
assert len(json.loads(Path('/usr/share/p0/assurance.json').read_bytes())['functional'])==43
PY
echo "P0_COORD start $3 edge"
end=$((SECONDS+180))
# DOMAIN1 and LOADED advance the host's provisioning clock independently.
# A fixed local clock from start would expire even after a late valid LOADED.
if [[ ${P0_ACTIVITY_FD:-} == 1 ]]; then
    python3 -IB - <<'PY'
import sys
sys.path.insert(0,'/opt/ca/qualification/journey_core')
import provider_guard
if provider_guard.bound(180) is not None:raise RuntimeError('missing edge guard')
PY
    end=0
fi
until systemctl is-active --quiet p0-domain-edge.service && python3 -IB - <<'PY'
import socket
with socket.create_connection(('10.0.2.15',8443),timeout=2):pass
PY
do (( end == 0 || SECONDS < end )); sleep 2; done
systemctl start p0-ca.service
python3 -IB - <<'PY'
from pathlib import Path
import json,hashlib,os
plan=hashlib.sha256(Path('/usr/share/p0/assurance.json').read_bytes()).hexdigest()
r=json.loads(Path('/run/p0-ca.json').read_bytes())
assert r['planSha256']==plan and r['checks']['provider.caddy']=='blocked' and r['checks']['availability.p0-domain-edge']=='passed'
auth=dict(journey='provider.caddy',planSha256=plan,site=Path('/var/lib/p0/site-id').read_text().strip(),
          boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),operation='reload-once')
with os.fdopen(os.open('/run/p0-ca-caddy/authorization.json',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o400),'w') as f:
    json.dump(auth,f)
PY
echo 'P0_COORD authorized'
python3 -IB /opt/ca/qualification/journey_core/fresh.py --controlled provider.caddy reload 2>/dev/null
python3 -IB - "$5" "$9" <<'PY'
from pathlib import Path
import json,os,sys
claim=Path('/run/p0-ca-caddy/completed')
assert not os.path.lexists(claim.parent/'inflight') and not os.path.lexists(claim.parent/'authorization.json')
assert json.loads((claim/'report.json').read_bytes())==dict(mode='controlled',planSha256=sys.argv[1],
    chainSha256=sys.argv[2],checks={'provider.caddy':'passed'})
PY
echo "P0_COORD done $3 edge"
