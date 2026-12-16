#!/bin/bash
# In the isolated Services guest only, never invoked as part of normal boot.
set -Eeuo pipefail
umask 077
exec 3<>/dev/ttyS1
stty -F /dev/ttyS1 raw -echo
printf '\nCUT-START\n' >&3
trap 'printf "CUT-FAIL %d\n" "$LINENO" >&3' ERR
# Fail closed even if a native tool exits without a shell ERR trap. Never
# forward native logs, server errors, container names or environment values.
container=
finished=no
cleanup() {
    trap - ERR
    if [[ $finished != yes ]]; then printf 'CUT-FAIL 900\n' >&3; fi
    if [[ $container =~ ^[a-f0-9]{64}$ ]]; then timeout -k 5 75 podman stop -t 60 "$container" >/dev/null; fi
}
trap cleanup EXIT
mountpoint -q /var/lib/p0
grep -Fxq workplace-roster /usr/share/p0/site-policy.list
[[ $(/usr/libexec/p0/site-commission value /var/lib/p0 workplace-roster) == enrolled ]]
# Hold the entire appliance graph pending. Only run the already imported
# PostgreSQL engine on its existing data directory, with a local socket only.
for ((n=0;n<90;n++)); do
    [[ $(systemctl show --value -p ActiveState p0-site-prepare.service) == activating ]] && break
    sleep 1
done
[[ $(systemctl show --value -p ExecStart p0-site-prepare.service) == *'argv[]=/usr/bin/sleep 3600 ;'* ]]
pid=$(systemctl show --value -p MainPID p0-site-prepare.service)
[[ $pid =~ ^[1-9][0-9]*$ && $(readlink -e "/proc/$pid/exe") == /usr/bin/sleep ]]
for unit in donetick postgres; do
    [[ $(systemctl show --value -p ActiveState "p0v3-vm-$unit.service") == inactive ]]
done
systemctl is-active -q p0-full-memory-agent.service
pg=/var/lib/p0/volumes/postgres
hba=/var/lib/p0/inputs/postgres-hba.conf
[[ $(realpath -e "$pg") == "$pg" && $(realpath -e "$hba") == "$hba" && -f $hba ]]
[[ -f $pg/PG_VERSION && ! -L $pg/PG_VERSION && $(<"$pg/PG_VERSION") == 17 && -s $pg/global/pg_control ]]
image=$(awk -F= '$1=="Image"{print $2}' /etc/containers/systemd/p0v3-vm-postgres.container)
printf 'CUT-PG storage\n' >&3
active=$(timeout -k 5 45 podman ps -q)
[[ $image =~ ^[0-9a-f]{64}$ && -z $active ]]
# Never persist a maintenance container, its locks or --rm cleanup state
# in the application's Podman store across a deliberately crashed guest.
# Only the cluster and its WAL should have to recover from that interruption.
store=/run/p0-maintenance
mkdir -m0700 "$store"
mount -t tmpfs -o size=1536m,nodev,nosuid,mode=0700 tmpfs "$store"
export CONTAINERS_STORAGE_CONF=$store/storage.conf
printf '[storage]\ndriver="overlay"\nrunroot="%s/run"\ngraphroot="%s/graph"\n' "$store" "$store" > "$CONTAINERS_STORAGE_CONF"
[[ $(timeout -k 5 20 podman info --format '{{.Store.GraphRoot}} {{.Store.RunRoot}}') == "$store/graph $store/run" ]]
archive=/usr/share/p0/images/postgres-timescale.oci
[[ -f $archive && ! -L $archive ]]
timeout -k 5 90 podman pull --quiet "oci-archive:$archive" >/dev/null
timeout -k 5 10 podman image exists "$image"
printf 'CUT-PG isolated\n' >&3
container=$(timeout -k 5 60 podman run --pull=never --network=none --stop-signal=SIGINT -d --user 999:999 --cap-drop=ALL \
    --log-driver=k8s-file --log-opt=path=/run/p0-schema.log \
    --read-only --security-opt=no-new-privileges --image-volume=ignore --memory=2048m --pids-limit=512 \
    --tmpfs /var/run/postgresql:rw,nosuid,nodev,mode=1777,size=128m \
    -v "$pg:/var/lib/postgresql/data:rw,rprivate" -v "$hba:/run/secrets/pg_hba.conf:ro,rprivate" \
    --entrypoint /usr/lib/postgresql/17/bin/postgres "$image" -D /var/lib/postgresql/data \
    -c listen_addresses= -c hba_file=/run/secrets/pg_hba.conf -c shared_preload_libraries=timescaledb \
    -c max_worker_processes=16 -c timescaledb.max_background_workers=8)
[[ $container =~ ^[0-9a-f]{64}$ ]]
printf 'CUT-PG started\n' >&3
for ((n=0;n<90;n++)); do
    if timeout -k 2 5 podman exec "$container" pg_isready -q -U postgres -d donetick; then break; fi
    [[ $(timeout -k 2 5 podman inspect --format '{{.State.Running}}' "$container") == true ]] || break
    sleep 1
done
if (( n == 90 )) || [[ $(timeout -k 2 5 podman inspect --format '{{.State.Running}}' "$container") != true ]]; then
    log=$(tail -80 /run/p0-schema.log 2>/dev/null || :)
    case $log in
        *postmaster.pid*) category=lock;;
        *'Permission denied'*) category=permission;;
        *'No space left'*) category=disk;;
        *'invalid checkpoint'*|*'valid checkpoint'*) category=checkpoint;;
        *'WAL'*|*'redo'*) category=wal;;
        *) category=unknown;;
    esac
    printf 'CUT-PG %s\n' "$category" >&3
    exit 1
fi
printf 'CUT-PG ready\n' >&3
# Hold back success until a clean database stop. An interrupt marker is
# deliberately sent while the server is still running.
python3 -IB - "$1" "$container" >/run/p0-schema-result <<'PY'
import subprocess,sys,time
# Emit only the Python line (1000+) on failure, never exception contents.
def fail(kind,error,tb):
    while tb.tb_next:tb=tb.tb_next
    print('CUT-FAIL',1000+tb.tb_lineno,flush=True,file=wire)
sys.excepthook=fail
phase=sys.argv[1]
assert phase in ('db-check','db-interrupt','db-reverse','db-up','db-verify')
wire=open(3,'w',closefd=False)
client=['podman','exec','-i',sys.argv[2],'psql']
def sql(text,fault=False):
    # Separate clients prove committed visibility; the injected error terminates
    # its own transaction without ever committing the second migration step.
    result=subprocess.run([*client,'-XqAt','-v','ON_ERROR_STOP=1','-v','VERBOSITY=verbose',
                           '-U','postgres','-d','donetick'],input="SET statement_timeout='15s';\n"+text+';\n',
                          text=True,capture_output=True,timeout=25)
    if fault:
        assert result.returncode==3 and '42703:' in result.stderr and 'p0_absent_column' in result.stderr
    else:assert result.returncode==0
    return result.stdout.splitlines()
assert sql('SHOW fsync; SHOW synchronous_commit; SHOW full_page_writes; SELECT pg_is_in_recovery()')==['on','on','on','f']
index='p0_trial_completion_v2'
def change(ddl):
    return 'BEGIN; SET LOCAL ROLE donetick; LOCK TABLE public.chore_histories IN ACCESS EXCLUSIVE MODE; '+ddl+'; COMMIT'
def version(new):
    objects=sql("""SELECT pg_get_indexdef(i.indexrelid),i.indisvalid,i.indisready FROM pg_index i
        JOIN pg_class c ON i.indexrelid=c.oid WHERE c.relnamespace='public'::regnamespace
        AND c.relname IN ('p0_trial_completion_v2','p0_trial_invalid')""")
    assert objects==([f'CREATE INDEX {index} ON public.chore_histories USING btree (chore_id, completed_by, id)|t|t'] if new else [])
raise SystemExit(1)  # @COMPLETION@
version(phase in ('db-reverse','db-verify'))
receipt=acknowledged(sql)
if phase in ('db-interrupt','db-up'):
    sql(change(f'CREATE INDEX {index} ON public.chore_histories(chore_id, completed_by, id)'))
    version(True)
    if phase=='db-interrupt':
        sql(change('CREATE INDEX p0_trial_invalid ON public.chore_histories(p0_absent_column)'),fault=True)
        assert acknowledged(sql)==receipt
        print('CUT-PARTIAL',*receipt,flush=True,file=wire)
        time.sleep(90)
        raise RuntimeError('power loss not injected')
elif phase=='db-reverse':
    sql(change('DROP INDEX public.'+index))
    version(False)
assert acknowledged(sql)==receipt
print('CUT-SCHEMA',*receipt,flush=True)
PY
printf 'CUT-PG checked\n' >&3
stopping=$container
container=
timeout -k 5 75 podman stop -t 60 "$stopping" >/dev/null
printf 'CUT-PG stopped\n' >&3
[[ $(timeout -k 5 10 podman inspect --format '{{.State.Running}} {{.State.ExitCode}}' "$stopping") == 'false 0' ]]
printf 'CUT-PG exited\n' >&3
# A successful stop command alone can also mean a forced kill. Require an
# independent read-only check of the actual PostgreSQL control file.
control=$(timeout -k 5 30 podman run --pull=never --network=none --user 999:999 --cap-drop=ALL \
    --read-only --security-opt=no-new-privileges --image-volume=ignore --env LC_ALL=C \
    -v "$pg:/var/lib/postgresql/data:ro,rprivate" --entrypoint /usr/lib/postgresql/17/bin/pg_controldata \
    "$image" /var/lib/postgresql/data)
grep -Eq '^Database cluster state:[[:space:]]+shut down$' <<< "$control"
printf 'CUT-PG closed\n' >&3
# Do not close the last UART handle immediately after enqueuing the two
# digests. Drain it and keep it open until the host has received a complete
# frame. The one-byte receipt cannot select or execute a guest operation.
printf '%s\n' "$(</run/p0-schema-result)" >&3
python3 -IB -c 'import termios; termios.tcdrain(3)'
IFS= read -r -t 10 -N 1 receipt <&3
[[ $receipt == + ]]
finished=yes
