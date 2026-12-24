#!/bin/bash
# Component tests only. Hold the normal graph on an empty synthetic P0SITE.
set -Eeuo pipefail
shopt -s inherit_errexit
umask 077
exec 3<>/dev/ttyS1
stty -F /dev/ttyS1 raw -echo
printf '\nCUT-START\n' >&3
trap 'printf "CUT-FAIL %d\n" "$LINENO" >&3' ERR
[[ $# == 1 && $1 =~ ^(aof|office)-(interrupt|recover)$ ]]
component=${1%-*}
action=${1#*-}
site=/var/lib/p0
mountpoint -q "$site"
[[ ! -e $site/site-id && ! -L $site/site-id && ! -e $site/volumes && ! -L $site/volumes ]]
for ((n=0;n<60;n++)); do
    [[ $(systemctl show --value -p ActiveState p0-site-prepare.service) == activating ]] && break
    sleep 1
done
[[ $(systemctl show --value -p ExecStart p0-site-prepare.service) == *'argv[]=/usr/bin/sleep 3600 ;'* ]]
pid=$(systemctl show --value -p MainPID p0-site-prepare.service)
[[ $pid =~ ^[1-9][0-9]*$ && $(readlink -e "/proc/$pid/exe") == /usr/bin/sleep ]]
for unit in valkey mariadb seafile-backend;do
    [[ $(systemctl show --value -p ActiveState "p0v3-vm-$unit.service") == inactive ]]
done
root=$site/disposable-$component
data=$root/data
if [[ $action == interrupt ]]; then
    [[ -z $(find "$site" -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit) ]]
    mkdir -m 700 "$root" "$data"
    chown 999:999 "$data"
else
    [[ $(realpath -e "$data") == "$data" && $(stat -c %u:%g "$data") == 999:999 ]]
fi
# New container state on each boot. Never reuse the appliance engine store.
store=/run/p0-component
mkdir -m 700 "$store"
mount -t tmpfs -o size=3584m,nodev,nosuid,mode=0700 tmpfs "$store"
export CONTAINERS_STORAGE_CONF=$store/storage.conf
printf '[storage]\ndriver="overlay"\nrunroot="%s/run"\ngraphroot="%s/graph"\n' "$store" "$store" >"$CONTAINERS_STORAGE_CONF"
[[ $(timeout -k 5 20 podman info --format '{{.Store.GraphRoot}} {{.Store.RunRoot}}') == "$store/graph $store/run" ]]
base=/usr/share/p0
common=(--pull=never --read-only --cap-drop=ALL --image-volume=ignore --security-opt=no-new-privileges --pids-limit=512)
load() {
    local id
    id=$(awk -F= '$1=="Image"{print $2}' "/etc/containers/systemd/p0v3-vm-$1.container")
    [[ $id =~ ^[0-9a-f]{64}$ ]]
    timeout -k 5 100 podman pull --quiet "oci-archive:$base/images/$2.oci" >/dev/null
    timeout -k 5 10 podman image exists "$id"
    printf '%s' "$id"
}
interrupt() {
    local digest
    IFS= read -r digest
    [[ $digest =~ ^[a-f0-9]{64}$ ]]
    printf 'CUT-%s-ACK %s\n' "${component^^}" "$digest" >&3
    sleep 90
    exit 1
}
cli() { timeout -k 3 10 podman exec -i "$container" valkey-cli --raw "$@"; }
rows() { for ((i=1;i<=64;i++)); do printf 'record-%d\n' "$i";done; }
if [[ $component == aof ]];then
    [[ $action == interrupt || -s $data/appendonlydir/appendonly.aof.manifest ]]
    image=$(load valkey valkey)
    printf '%s\n' 'user default reset on nopass ~fixture:* -@all +ping +set +get +config|get' >"$store/users.acl"
    chmod 0444 "$store/users.acl"
    container=$(timeout -k 5 45 podman run -d "${common[@]}" --network=none --user 999:999 --memory=256m \
        -v /usr/share/p0/site-templates/valkey.conf:/etc/valkey/valkey.conf:ro,rprivate \
        -v "$store/users.acl:/etc/valkey/users.acl:ro,rprivate" -v "$data:/data:rw,rprivate" \
        --entrypoint /usr/local/bin/valkey-server "$image" /etc/valkey/valkey.conf)
    [[ $container =~ ^[0-9a-f]{64}$ ]]
    for ((n=0;n<20;n++));do
        [[ $(cli PING) == PONG ]] && break
        sleep 1
    done
    [[ $n -lt 20 ]]
    for pair in 'appendonly yes' 'appendfsync always' 'no-appendfsync-on-rewrite no' 'aof-load-truncated no';do
        [[ $(cli CONFIG GET "${pair% *}") == "${pair% *}"$'\n'"${pair#* }" ]]
    done
    pin=$(rows | sha256sum); pin=${pin%% *}
    if [[ $action == interrupt ]];then
        for ((i=1;i<=64;i++)); do printf 'SET fixture:%d record-%d\n' "$i" "$i";done | cli >"$store/replies"
        [[ $(wc -l <"$store/replies") == 64 && $(grep -Fxc OK "$store/replies") == 64 ]]
        interrupt <<<"$pin"
    else
        for ((i=1;i<=64;i++)); do printf 'GET fixture:%d\n' "$i";done | cli >"$store/recovered"
        rows | cmp - "$store/recovered"
    fi
else
    image=$(load mariadb mariadb)
    app=$(load seafile-backend seafile)
    server=("${common[@]}" --network=none --user 999:999 --memory=1024m -v "$data:/var/lib/mysql:rw,rprivate"
            --tmpfs '/tmp:rw,nosuid,nodev,mode=1777,size=128m')
    if [[ $action == interrupt ]];then
        # Disposable credentials only. No site PKI, production grant or live callback.
        openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout "$root/key" -out "$root/ca" \
            -subj /CN=mariadb -addext 'subjectAltName=DNS:mariadb' >/dev/null 2>&1
        chown 999:999 "$root/key";chmod 0400 "$root/key";chmod 0444 "$root/ca"
        printf 'SEAFILE_MYSQL_DB_PASSWORD=%s\n' "$(openssl rand -hex 32)" >"$root/app.env"
        python3 -IB - "$root" "$base/release-inputs/seafile-schema.py" >"$store/bootstrap" <<'BOOTSTRAP'
import ast,re,sys
from pathlib import Path
pwd=re.fullmatch(r'SEAFILE_MYSQL_DB_PASSWORD=([a-f0-9]{64})\n', (Path(sys.argv[1])/'app.env').read_text())[1]
stmt,=[s.value for s in ast.walk(ast.parse(Path(sys.argv[2]).read_text())) if isinstance(s,ast.Constant)
       and isinstance(s.value,str) and s.value.startswith('CREATE TABLE p0_office_callbacks')]
assert stmt.endswith('ENGINE=InnoDB') and ';' not in stmt
print('FLUSH PRIVILEGES;\nCREATE DATABASE seahub_db;\nUSE seahub_db;\n'+stmt+';')
print("CREATE USER 'seafile_runtime'@'127.0.0.1' IDENTIFIED BY '"+pwd+"' REQUIRE SSL;")
print("GRANT SELECT, INSERT, UPDATE ON seahub_db.p0_office_callbacks TO 'seafile_runtime'@'127.0.0.1';")
BOOTSTRAP
        timeout -k 5 60 podman run --rm -i "${server[@]}" --entrypoint /bin/sh "$image" -ec '
            mariadb-install-db --no-defaults --datadir=/var/lib/mysql --skip-test-db </dev/null
            exec mariadbd --no-defaults --datadir=/var/lib/mysql --bootstrap --skip-networking
        ' <"$store/bootstrap" >/dev/null
    fi
    [[ -s $data/ibdata1 && -s $data/seahub_db/p0_office_callbacks.ibd && -s $root/key && -s $root/ca && -s $root/app.env ]]
    container=$(timeout -k 5 45 podman run -d "${server[@]}" -v "$root/key:/run/secrets/key:ro,rprivate" \
        -v "$root/ca:/run/secrets/ca:ro,rprivate" --entrypoint /usr/sbin/mariadbd "$image" --no-defaults \
        --datadir=/var/lib/mysql --socket=/tmp/mysql.sock --pid-file=/tmp/mysql.pid --bind-address=127.0.0.1 \
        --skip-name-resolve --max-connections=64 --innodb-buffer-pool-size=128M --require-secure-transport=ON \
        --ssl-ca=/run/secrets/ca --ssl-cert=/run/secrets/ca --ssl-key=/run/secrets/key)
    [[ $container =~ ^[0-9a-f]{64}$ ]]
    for ((n=0;n<45;n++));do
        if timeout -k 2 5 podman exec "$container" /bin/sh -ec 'test -s /tmp/mysql.pid && test -S /tmp/mysql.sock';then break;fi
        sleep 1
    done
    [[ $n -lt 45 ]]
    printf '127.0.0.1 localhost mariadb\n' >"$store/hosts";chmod 0444 "$store/hosts"
    # Stabilize only the bootstrap. No sync, stop or SQL readback after writes.
    if [[ $action == interrupt ]];then sync -f "$site";fi
    # Pipe the final commit acknowledgment straight to the UART reader;
    # do not wait for the application container to exit or be removed.
    result() {
        if [[ $action == interrupt ]];then interrupt;else cat >"$store/result";fi
    }
    timeout -k 5 120 podman run --rm -i "${common[@]}" --network="container:$container" --user 1000:1000 --memory=512m \
        -v "$store/hosts:/etc/hosts:ro,rprivate" -v "$root/ca:/run/secrets/mariadb-ca.pem:ro,rprivate" \
        -v "$base/release-inputs/seafile-office-callback-guard.py:/run/secrets/office_callback_guard.py:ro,rprivate" \
        --env-file="$root/app.env" --entrypoint /usr/bin/python3 "$app" -IB - "$action" <<'LEDGER' | result
from contextlib import closing
import hashlib,runpy,sys
ledger=runpy.run_path('/run/secrets/office_callback_guard.py')['CallbackLedger']()
rows=[]
for i in range(1,65):
    key='office-callback-v2:'+hashlib.sha256(f'operation-{i}'.encode()).hexdigest()
    rows.append((key,1800000000+i,'done' if i%2 else 'pending'))
def pin(records):
    return hashlib.sha256(''.join(f'{k}|{e}|{s}\n' for k,e,s in records).encode('ascii')).hexdigest()
with closing(ledger.connect()) as db, db.cursor() as cur:
    cur.execute('START TRANSACTION READ ONLY')
    cur.execute("SHOW SESSION STATUS LIKE 'Ssl_cipher'")
    assert cur.fetchone()[1]
    cur.execute("SELECT CURRENT_USER(),DATABASE(),@@global.innodb_flush_log_at_trx_commit,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='p0_office_callbacks'")
    deployed=sys.argv[1] in ('ca-seed','ca-verify')
    account='seafile_runtime@%' if deployed else 'seafile_runtime@127.0.0.1'
    assert cur.fetchall()==((account,'seahub_db',1,'InnoDB'),)
    if deployed:
        from pymysql.err import OperationalError
        try:cur.execute('SELECT 1 FROM mysql.global_priv LIMIT 0')
        except OperationalError as error:assert error.args[0]==1142
        else:raise RuntimeError('cross-schema read admitted')
    cur.execute('SELECT operation_key,expires,state FROM p0_office_callbacks ORDER BY operation_key LIMIT 65')
    actual=list(cur.fetchall())
if sys.argv[1] in ('interrupt','ca-seed'):
    assert not actual
    digest=pin(sorted(rows))
    if deployed:
        with closing(ledger.connect()) as db, db.cursor() as cur:
            cur.execute('INSERT INTO p0_office_callbacks(operation_key,expires,state) VALUES (%s,%s,%s)',rows[0])
            cur.execute('SELECT operation_key,expires,state FROM p0_office_callbacks')
            assert cur.fetchall()==(rows[0],)
            db.rollback()
        with closing(ledger.connect()) as db, db.cursor() as cur:
            cur.execute('SELECT COUNT(*) FROM p0_office_callbacks')
            assert cur.fetchone()==(0,)
    for key,expires,state in rows:
        assert ledger.reserve(key,expires)=='new'
        if state=='done':ledger.complete(key)
else:
    assert sys.argv[1] in ('recover','ca-verify') and actual==sorted(rows)
    for key,_,state in rows:
        observed=ledger.observe_readonly(key)
        assert observed==dict(schemaVersion=1,completedCount=32,operationKey=key,state=state,replayAdmission='deny')
    digest=pin(actual)
print(digest,flush=True)
if sys.argv[1]=='interrupt':
    import time
    time.sleep(90)
    raise SystemExit(1)
LEDGER
    pin=$(<"$store/result")
fi
[[ $action == recover && $pin =~ ^[a-f0-9]{64}$ ]]
timeout -k 5 50 podman stop -t 30 "$container" >/dev/null
[[ $(timeout -k 5 10 podman inspect --format '{{.State.Running}} {{.State.ExitCode}}' "$container") == 'false 0' ]]
printf 'CUT-%s-VERIFIED %s\n' "${component^^}" "$pin" >&3
IFS= read -r -t 10 -N 1 receipt <&3
[[ $receipt == + ]]
