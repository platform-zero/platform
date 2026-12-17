# Fragment embedded only in the new, one-shot private VM observer. Never source
# this from an installed service. FD 3 belongs to the disposable VM controller.
[[ $site == /var/lib/p0 && $(systemd-detect-virt --vm) == kvm ]]
[[ $(/usr/libexec/p0/site-commission profile "$site" /usr/share/p0/site-policy.list) == operator-only-sso-v1 ]]
request() { local op; IFS= read -r -t 540 op <&3; [[ $op == "$1" ]]; }
request DOCTOR-BEGIN
lab=$(mktemp -d /run/doctor.XXXXXXXX)
chmod 0700 "$lab"
@SOURCES@
sample() {
    local data
    data=$(timeout 25 python3 -EBs "$lab/grafana.py")
    printf 'DOCTOR %s %s\n' "$1" "$data" >&3
}
# Only on this disposable site. Prove the packaged service and console, not
# a second copy of the collector carried inside a diagnostic handoff.
console() { python3 -IB /usr/libexec/p0/doctor/console.py "$@"; }
[[ ! -e /var/lib/p0/doctor-history && ! -e /run/p0-metrics/doctor-services.prom ]]
systemctl start p0-doctor.timer
for i in {1..50}; do
    [[ ! -s /run/p0-metrics/doctor-services.prom ]] || break
    sleep 1
done
[[ -s /run/p0-metrics/doctor-services.prom ]]
console health | python3 -IBc 'import json,sys; r=json.load(sys.stdin);assert r["availability"] in ("partial","observed")'
console collect | python3 -IBc 'import json,sys;print("SWEEP",json.dumps(json.load(sys.stdin)["latest"],separators=(",",":")))' >&3
sample baseline
request BLOCK-TEST-DATABASE
pid=$(podman inspect --type container --format '{{.State.Pid}}' p0v3-vm-grafana)
ip=$(podman inspect --type container --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-grafana-pg"}}{{.IPAddress}}{{end}}' p0v3-vm-postgres)
[[ $pid =~ ^[1-9][0-9]+$ && $ip =~ ^10\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
# Pin the disposable Grafana network namespace, not the guest or host network.
exec 8<"/proc/$pid/ns/net"
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/$$/fd/8)" ]]
[[ $(podman inspect --type container --format '{{.State.Pid}}' p0v3-vm-grafana) == "$pid" ]]
fault() { nsenter --net=/proc/$$/fd/8 nft "$@"; }
fault create table ip p0doctor
trap 'fault delete table ip p0doctor' EXIT
fault 'add chain ip p0doctor output { type filter hook output priority 0; policy accept; }'
fault "add rule ip p0doctor output ip daddr $ip tcp dport 5432 reject with tcp reset"
sample immediate
sleep 8
sample outage
fault delete table ip p0doctor
trap - EXIT
exec 8<&-
sleep 3
sample restored
request PRESSURE
systemd-run --wait --quiet --collect -p CPUQuota=10% -p RuntimeMaxSec=12s /usr/bin/python3 -IBc '
from pathlib import Path
import sys,time
p=Path("/sys/fs/cgroup")/Path("/proc/self/cgroup").read_text().strip().split("::")[1].lstrip("/")/"cpu.stat"
def count():return int(dict(l.split() for l in p.read_text().splitlines())["nr_throttled"])
before=count();end=time.monotonic()+2
while time.monotonic()<end:pass
Path(sys.argv[1]).write_text(str(count()-before))' "$lab/events"
pressure=$(<"$lab/events")
[[ $pressure =~ ^[1-9][0-9]{0,7}$ ]]
printf 'CPU %s\n' "$pressure" >&3
sample afterpressure
request OWNER-TEST
proxy() {
    local address
    address=$(podman inspect --format "{{with index .NetworkSettings.Networks \"p0v3-vm-net-$1\"}}{{.IPAddress}}{{end}}" "p0v3-vm-$2")
    [[ $address =~ ^10\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
    systemd-run --quiet --unit="pw-$2" /usr/bin/systemd-socket-activate -l "10.0.2.15:$3" /usr/lib/systemd/systemd-socket-proxyd "$address:$3"
}
proxy identity-mail mail 2993
proxy identity-web caddy 443
python3 -IB -c 'import hashlib,uuid,pathlib
raw=pathlib.Path("/var/lib/p0/site-render/slots/site-owner-sub").read_bytes()
assert len(raw)==32
print("SUBJECT",hashlib.sha256(str(uuid.UUID(bytes=raw[:16],version=4)).encode()).hexdigest())' >&3
/usr/libexec/p0/owner-access keycloak "$lab/owner-issuer" >/dev/null 2>&1
/usr/libexec/p0/owner-access mail "$lab/owner-mailbox" >/dev/null 2>&1
for item in owner-issuer owner-mailbox mail-ca.pem edge-ca.pem; do
    file=$lab/$item
    if [[ $item == mail-ca.pem ]]; then file=$site/inputs/mail-ca.pem; fi
    if [[ $item == edge-ca.pem ]]; then file=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt; fi
    printf 'ITEM %s ' "$item" >&3
    base64 -w0 "$file" >&3
    printf '\n' >&3
done
rm -- "$lab/owner-issuer" "$lab/owner-mailbox"
printf 'OWNER-READY\n' >&3
request SSO
sample signin
request VERIFIED
sample final
systemctl stop p0-doctor.timer
if systemctl is-active --quiet p0-doctor.timer; then exit 1; fi
systemctl stop p0-doctor.service
# The host observes a responding guest and a stalled timer separately.
beat() {
    console collect | python3 -IBc 'import json,sys;print("HEARTBEAT",json.load(sys.stdin)["latest"]["tick"])' >&3
}
for i in {1..11}; do beat; sleep 15; done
console health | python3 -IBc 'import json,sys; assert json.load(sys.stdin)["availability"]=="stale"'
systemctl start p0-doctor.timer
sleep 20
beat
console health | python3 -IBc 'import json,sys; assert json.load(sys.stdin)["availability"] in ("partial","observed")'
systemctl stop p0-doctor.timer
if systemctl is-active --quiet p0-doctor.timer; then exit 1; fi
sample disabled
# Bounded, private service-observation soak only. The host chooses once; no
# client session survives and no account action is replayed during this phase.
IFS= read -r -t 60 mode <&3
case $mode in
    FINISH) ;;
    SOAK-72H)
        systemctl start p0-doctor.timer
        sleep 20
        for ((round=0; round<=4400; round++)); do
            IFS= read -r -t 95 request <&3
            if [[ $request == SOAK-END ]]; then break; fi
            [[ $request == SOAK-SAMPLE ]]
            console collect | python3 -IBc '
import json,os,sys
latest=json.load(sys.stdin)["latest"]
used=sum(p.stat(follow_symlinks=False).st_blocks*512 for p in os.scandir("/var/lib/p0/doctor-history"))
print("SOAK",used,json.dumps(latest,separators=(",",":")))' >&3
        done
        [[ $request == SOAK-END ]]
        systemctl stop p0-doctor.timer
        if systemctl is-active --quiet p0-doctor.timer; then exit 1; fi
        sample postsoak;;
    *) exit 1;;
esac
rm -- "$lab/"{events,grafana_probe.py,grafana.py}
rmdir "$lab"
printf 'DOCTOR-END\n' >&3
