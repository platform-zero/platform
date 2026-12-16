#!/bin/bash
# Only on the empty component disk created by test-recorder-ovmf.py. No NIC,
# real issuer, original site or host credential. Nothing but fixed UART labels.
set -Eeuo pipefail
umask 077
exec 3>&1 >/dev/null 2>&1
trap 'printf "RECORDER RESULT FAIL %d\n" "$LINENO" >&3' ERR
phase=$1 profile=$2
step() { printf 'RECORDER STEP %s\n' "$1" >&3; }
[[ $phase == install || $phase == return ]]
[[ $profile == native || $profile == oidc ]]
site=/var/lib/p0
root=$site/recorder-test
base=/usr/share/p0
config=$root/config
proof=/run/recorder-test
mountpoint -q "$site"
[[ ! -e $site/site-id && ! -e $site/volumes ]]
for ((i=0;i<60;i++));do
    [[ $(systemctl show -P ActiveState p0-site-prepare.service) == activating ]] && break
    sleep 1
done
[[ $i -lt 60 && $(systemctl show -P ExecStart p0-site-prepare.service) == *'argv[]=/usr/bin/sleep 3600 ;'* ]]
for unit in postgres homeassistant homeassistant-config-init;do
    [[ $(systemctl show -P ActiveState "p0v3-vm-$unit.service") == inactive ]]
done
mkdir -m700 "$proof"
if [[ $phase == install ]];then
    [[ -z $(find "$site" -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit) ]]
    mkdir -m700 "$root"
    install -d -m700 -o 999 -g 999 "$root/postgres" "$root/server"
    install -d -m700 -o 1000 -g 1000 "$config" "$root/inputs"
    printf '%s\n' "$profile" >"$root/profile"
else
    [[ $(realpath -e "$root") == "$root" && $(<"$root/profile") == "$profile" && -s $root/history ]]
fi
# Re-import both immutable images into a fresh volatile engine on each boot.
# The application may depend only on the synthetic disk, never a leftover
# container, mount, copied image layer or pod network from the install boot.
step images
store=$proof/engine
mkdir -m0700 "$store"
mount -t tmpfs -o size=4608m,nodev,nosuid,mode=0700 tmpfs "$store"
export CONTAINERS_STORAGE_CONF=$store/storage.conf
printf '[storage]\ndriver="overlay"\nrunroot="%s/run"\ngraphroot="%s/graph"\n' "$store" "$store" > "$CONTAINERS_STORAGE_CONF"
[[ $(podman info --format '{{.Store.GraphRoot}} {{.Store.RunRoot}}') == "$store/graph $store/run" ]]
for name in postgres-timescale homeassistant;do
    id=$(awk -F '\t' -v name="$name.oci" '$1==name{print $2}' "$base/images.tsv")
    [[ $id =~ ^[a-f0-9]{64}$ ]]
    timeout -k 5 180 podman pull -q "oci-archive:$base/images/$name.oci"
    podman image exists "$id"
    if [[ $name == homeassistant ]];then ha_image=$id;else pg_image=$id;fi
done
[[ -z $(podman ps -aq) && $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) -gt $((3 * 1024 * 1024)) ]]
if [[ $phase == install ]];then
    step provision
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$root/server/key" -out "$root/server/cert" \
        -days 1 -subj '/CN=postgres' -addext 'subjectAltName=DNS:postgres'
    openssl rand -hex 32 >"$root/server/admin"
    openssl rand -hex 32 >"$root/server/client"
    install -m0400 "$base/site-templates/recorder-db-setup.sql" "$root/server/setup.sql"
    chown 999:999 "$root"/server/*
    install -m0400 -o 1000 -g 1000 "$root/server/cert" "$root/inputs/postgres-ca.pem"
    install -m0400 -o 1000 -g 1000 "$base/release-inputs/homeassistant-recovery-guard.py" "$root/inputs/recovery-guard.py"
    # Only the synthetic owner UUID and the scoped database secret go into app.env.
    python3 -IB - "$root" "$profile" <<'PY'
from pathlib import Path
import json, secrets, sys, uuid
root, profile = Path(sys.argv[1]), sys.argv[2]
base = Path('/usr/share/p0/site-templates')
subject = 'native'
if profile == 'oidc':
    roster = {name: str(uuid.uuid4()) for name in ['owner', 'web-resident', 'web-observer', 'phone-resident', 'phone-observer']}
    subject = roster['owner']
    (root/'subjects.json').write_text(json.dumps(roster))
    config = (base/'homeassistant-configuration.yaml').read_text().replace('{{p0:hex:oidc-homeassistant-web}}', secrets.token_hex(32))
    assert '{{p0:' not in config
    (root/'configuration.yaml').write_text(config)
else:
    # Reduced native fixture in the same pinned Core image, not a native release image.
    (root/'config/configuration.yaml').write_text('homeassistant:\nfrontend:\napi:\nconfig:\nhistory:\nrecorder:\n  db_url: !env_var P0_RECORDER_URL\n')
env = (base/'recorder-db.env').read_text().replace('{{p0:uuid:site-owner-sub}}', subject)
env = env.replace('{{p0:hex:postgres-recorder}}', (root/'server/client').read_text().strip())
assert '{{p0:' not in env and f'P0_HOME_OWNER={subject}\n' in env
(root/'app.env').write_text(env)
PY
fi
printf '%s\n' "$phase" >"$proof/phase"
# Sharing a netns does not share Podman's per-container hosts file. Give
# Core the synthetic loopback address, retaining the real TLS name check.
printf '127.0.0.1 localhost postgres\n' >"$proof/hosts"
chmod 0444 "$proof/phase" "$proof/hosts"
common=(--read-only --pull=never --cap-drop=all --security-opt=no-new-privileges --image-volume=ignore --pids-limit=512)
app=("${common[@]}" --user 1000:1000 --memory=2048m --tmpfs '/tmp:rw,nosuid,nodev,mode=1777,size=128m' --entrypoint /usr/local/bin/python3)
if [[ $phase == install ]];then
    if [[ $profile == oidc ]];then
        chown 1000:1000 "$root/subjects.json" "$root/configuration.yaml"
        podman run --rm --network=none "${app[@]}" -e HOME=/config -v "$config:/config:rw,rprivate" \
            -v "$root/subjects.json:/run/secrets/subjects.json:ro,rprivate" \
            -v "$root/configuration.yaml:/run/secrets/configuration.yaml:ro,rprivate" \
            -v "$base/release-inputs/homeassistant-oidc-init.py:/run/init.py:ro,rprivate" "$ha_image" -IB /run/init.py
    else
        chown 1000:1000 "$config/configuration.yaml"
    fi
fi
start_db() {
    pg=$(podman run -d --network=none "${common[@]}" --user 999:999 --memory=1024m \
         --tmpfs /var/run/postgresql:rw,nosuid,nodev,mode=1777,size=32m --stop-signal=SIGINT \
         -v "$root/server:/proof:ro,rprivate" -v "$1:/pg:rw,rprivate" --entrypoint /bin/sh "$pg_image" -ec '
         if [ "$1" = install ]; then initdb -D /pg -U postgres --pwfile=/proof/admin --auth-local=trust --auth-host=scram-sha-256; fi
         exec postgres -D /pg -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file=/proof/cert -c ssl_key_file=/proof/key' sh "$phase")
    [[ $pg =~ ^[a-f0-9]{64}$ ]]
    for ((i=0;i<90;i++));do
        if podman exec "$pg" pg_isready -q -U postgres;then break;fi
        sleep 1
    done
    [[ $i -lt 90 ]]
}
stop() {
    podman stop -t 60 "$1"
    [[ $(podman inspect -f '{{.State.Running}} {{.State.ExitCode}}' "$1") == 'false 0' ]]
    podman rm "$1"
}
sql() { podman exec "$pg" psql -XAtq -v ON_ERROR_STOP=1 -U postgres -d recorder -c "$1"; }
core() {
    local mode=rw
    if [[ $2 == --rm ]];then mode=ro;fi
    timeout -k 5 45 podman run "$2" --network="container:$pg" "${app[@]}" --stop-signal=SIGTERM --env-file="$root/app.env" \
        -v "$1:/config:$mode,rprivate" -v "$root/inputs/recovery-guard.py:/run/secrets/recovery-guard.py:ro,rprivate" \
        -v "$proof/hosts:/etc/hosts:ro,rprivate" -v "$proof/phase:/run/secrets/recorder-boot:ro,rprivate" \
        -v "$root/inputs/postgres-ca.pem:/run/secrets/postgres-ca.pem:ro,rprivate" \
        -v "$root/inputs/postgres-ca.pem:/run/secrets/identity-ca.pem:ro,rprivate" \
        "$ha_image" -IB /run/secrets/recovery-guard.py
}
refuse() {
    local rc=0
    core "$1" --rm >"$proof/refusal" 2>&1 || rc=$?
    [[ $rc == 1 ]]
    grep -Fxq 'Restored Home Assistant admission refused; original state retained' "$proof/refusal"
}
if [[ $phase == return ]];then
    step negative-schema
    # Alter only a newly made, independent copy of this test's closed cluster.
    cp -a --reflink=never "$root/postgres" "$root/negative"
    [[ ! $root/postgres/PG_VERSION -ef $root/negative/PG_VERSION ]]
    start_db "$root/negative"
    sql 'ALTER TABLE public.states RENAME TO missing_states'
    refuse "$config"
    [[ $(sql "SELECT to_regclass('public.states') IS NULL") == t ]]
    stop "$pg"
fi
step database
start_db "$root/postgres"
if [[ $phase == install ]];then
    podman exec "$pg" /bin/sh -ec 'P0_DB_PASSWORD=$(cat /proof/client); export P0_DB_PASSWORD; exec psql -Xq -v ON_ERROR_STOP=1 -U postgres -d postgres -f /proof/setup.sql'
else
    step negative-config
    cp -a --reflink=never "$config" "$root/changed"
    [[ ! $config/configuration.yaml -ef $root/changed/configuration.yaml ]]
    mv "$root/changed/configuration.yaml" "$root/missing"
    refuse "$root/changed"
    [[ ! -e $root/changed/configuration.yaml ]]
    mv "$root/missing" "$root/changed/configuration.yaml"
    step negative-owner
    cp -a --reflink=never "$config" "$root/owner"
    [[ ! $config/.storage/auth -ef $root/owner/.storage/auth ]]
    python3 -IB - "$root/owner/.storage/auth" <<'PY'
from pathlib import Path
import json,sys
p=Path(sys.argv[1]); data=json.loads(p.read_bytes())
owner,=[u for u in data['data']['users'] if u['is_owner']]
owner['is_active']=False
p.write_text(json.dumps(data))
PY
    refuse "$root/owner"
    if [[ $profile == oidc ]];then
        step negative-subject
        cp -a --reflink=never "$config" "$root/relinked"
        [[ ! $config/.storage/auth -ef $root/relinked/.storage/auth ]]
        python3 -IB - "$root/relinked/.storage/auth" <<'PY'
from pathlib import Path
import json,sys
p=Path(sys.argv[1]); data=json.loads(p.read_bytes())
owner,=[u for u in data['data']['users'] if u['is_owner']]
cred,=[c for c in data['data']['credentials'] if c['user_id']==owner['id'] and c['auth_provider_type']=='auth_oidc']
cred['data']['sub']='0'*64
p.write_text(json.dumps(data))
PY
        refuse "$root/relinked"
    fi
fi
step launch
ha=$(core "$config" -d)
[[ $ha =~ ^[a-f0-9]{64}$ ]]
step resolver
podman exec "$ha" python3 -IB -c 'import socket; assert socket.gethostbyname_ex("postgres")[2] == ["127.0.0.1"]'
step frontend
for ((i=0;i<90;i++));do
    [[ $(podman inspect -f '{{.State.Running}}' "$ha") == true ]]
    if podman exec "$ha" python3 -IB -c 'from urllib.request import urlopen; assert urlopen("http://127.0.0.1:8123/manifest.json",timeout=3).status==200';then break;fi
    sleep 1
done
[[ $i -lt 90 ]]
if [[ $profile == native && $phase == install ]];then
    step register
    # Exactly one owner POST to this new, private Core. No login or token export.
    podman exec -i "$ha" python3 -IB - <<'PY'
import http.client, json, secrets
c=http.client.HTTPConnection('127.0.0.1',8123,timeout=15)
c.request('GET','/api/onboarding');r=c.getresponse();assert r.status==200
user,=[x for x in json.loads(r.read()) if x['step']=='user'];assert user['done'] is False
body=dict(name='House owner',username='houseowner',language='en',password=secrets.token_hex(24),client_id='http://127.0.0.1:8123/')
c.request('POST','/api/onboarding/users',json.dumps(body),{'Content-Type':'application/json'})
r=c.getresponse();assert r.status in (200,201) and json.loads(r.read())['auth_code'];c.close()
PY
fi
step readback
for ((i=0;i<60;i++));do
    if [[ $(sql "SELECT count(*)>0 FROM pg_stat_activity JOIN pg_stat_ssl USING(pid) WHERE usename='recorder' AND datname='recorder' AND ssl") == t ]] &&
       [[ $(sql 'SELECT count(*) FROM public.recorder_runs') -gt 0 ]];then break;fi
    sleep 1
done
[[ $i -lt 60 ]]
# Core starts HTTP and Recorder before async_run registers SIGTERM. PID 1
# ignores the default disposition. Never send a premature stop or resend it.
step signal-ready
timeout -k 5 135 podman exec -i "$ha" python3 -IB - <<'PY'
from pathlib import Path
import signal, time
until=time.monotonic()+120
while time.monotonic()<until:
    mask,=[int(x.split()[1],16) for x in Path('/proc/1/status').read_text().splitlines() if x.startswith('SigCgt:')]
    if mask & (1 << (signal.SIGTERM-1)):
        break
    time.sleep(.25)
else:
    raise SystemExit(1)
PY
step stop-core
stop "$ha"
[[ $(sql 'SELECT bool_and("end" IS NOT NULL AND closed_incorrect IS FALSE) FROM public.recorder_runs') == t ]]
[[ ! -e $config/home-assistant_v2.db && ! -L $config/home-assistant_v2.db ]]
# The earliest acknowledged run and active owner must be retained on return.
sql 'SELECT min(run_id) FROM public.recorder_runs' >"$proof/readback"
python3 -IB - "$config" >>"$proof/readback" <<'PY'
from pathlib import Path
import hashlib, json,sys
p=Path(sys.argv[1])/'.storage'
assert 'user' in json.loads((p/'onboarding').read_bytes())['data']['done']
owner,=[u for u in json.loads((p/'auth').read_bytes())['data']['users'] if u['is_owner']];assert owner['is_active']
print(hashlib.sha256(owner['id'].encode()).hexdigest())
PY
if [[ $phase == install ]];then
    [[ $(sql 'SELECT count(*) FROM public.recorder_runs') == 1 ]]
    cp "$proof/readback" "$root/history"
else
    cmp "$proof/readback" "$root/history"
    [[ $(sql 'SELECT count(*) FROM public.recorder_runs') == 2 ]]
fi
step stop-database
stop "$pg"
[[ -z $(podman ps -aq) && $(awk '/^oom_kill / {print $2}' /proc/vmstat) == 0 ]]
[[ $(awk '/^Swap(Total|Free):/ {print $2}' /proc/meminfo |sort -u) == 0 ]]
printf 'RECORDER RESULT OK %s\n' "$phase" >&3
