#!/bin/bash
# Disposable Services only.
set -euEo pipefail
trap 'echo "Canonical observer failed at line $LINENO" >&2' ERR
[[ $1 == services && -r ${CREDENTIALS_DIRECTORY:?}/p0-cold-script ]]
for nic in /sys/class/net/*; do [[ ! -e $nic/device ]] || exit 1; done
[[ $(systemd-detect-virt --vm) == kvm ]]
# No Requires=p0-appliance: stopping a required unit would kill this observer.
# The full graph has serial site import and ERP bootstrap phases. Count
# readiness separately from the application budget on the host.
limit=600
if [[ ${3:-} == opensearch || ${2:-} == cold-providers ]]; then limit=8100; fi
if [[ ${2:-} == journey ]]; then
    limit=1900
    case $(<"$CREDENTIALS_DIRECTORY/p0-ca-journey") in integrated|returning-metrics|returning-services|returning-dashboard|returning-workers|returning-editors|returning-home|returning-playback|returning-household|returning-backup|returning-terminal|returning-draft|provider.memcached|provider.valkey|provider.mastodon-rss-publisher) limit=8100;; esac
fi
# The host selected this boot's owner before systemd queued any jobs.
# Reject a missing timer, previous run or queued start; never kill a worker.
exclusive=no
if [[ ${2:-} == journey && ${3:-} != scheduled && ${3:-} != hourly ]]; then
    case $(<"$CREDENTIALS_DIRECTORY/p0-ca-journey") in
        returning-assignment|returning-issue|returning-decisions) ;;
        *) exclusive=yes;;
    esac
fi
if [[ ${3:-} == opensearch || ${2:-} == cold-providers ]]; then exclusive=yes; fi
check_owner() {
    local jobs
    [[ $(systemctl show -P LoadState p0-ca.timer) == loaded ]]
    [[ $(systemctl show -P LoadState p0-ca.service) == loaded ]]
    [[ $(systemctl show -P ActiveState p0-ca.timer) == inactive ]]
    [[ $(systemctl show -P ActiveState p0-ca.service) == inactive ]]
    jobs=$(systemctl list-jobs --no-legend --no-pager p0-ca.timer p0-ca.service)
    [[ -z $jobs && ! -e /run/p0-ca.json && ! -L /run/p0-ca.json ]]
}
if [[ $exclusive == yes ]]; then check_owner; fi
coordinated=no
if [[ ${3:-} == coordinated || ${2:-} == cold-providers ]]; then
    [[ $# == 6 && $4 =~ ^[0-9a-f]{64}$ && $5 =~ ^[0-9a-f]{64}$ && $6 =~ ^[0-9a-f]{64}$ ]]
    [[ $(<"$CREDENTIALS_DIRECTORY/p0-regression") == "$4" && $(</opt/ca/runner.sha256) == "$5" ]]
    [[ $(sha256sum </usr/share/p0/assurance.json) == "$6  -" && $exclusive == yes ]]
    [[ $(wc -l </proc/swaps) == 1 && $(findmnt -no FSTYPE /run) == tmpfs ]]
    if [[ $2 == journey ]]; then
        [[ $3 == coordinated && $(<"$CREDENTIALS_DIRECTORY/p0-ca-journey") == integrated ]]
        for cache in memcached valkey; do
            [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-replace-$cache") == "provider.$cache" ]]
        done
    else
        [[ $2 == cold-providers && ( $3 == initial || $3 == returning ) ]]
        [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-disruptive") == "provider.openbao:synthetic:$3" ]]
        [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-db-cut") == "$3:provider.postgres:provider.mariadb:provider.opensearch" ]]
    fi
    coordinated=yes
    echo "P0_COORD reserved $4 $3"
fi
# The isolated campaign has an independent host inactivity guard. Report
# actual completed activations, never recurring probes or journal traffic.
declare -A activated=()
last_import=0
end=$((SECONDS+limit))
if [[ ${P0_ACTIVITY_FD:-} == 1 ]]; then end=$((SECONDS+600)); fi
for ((i=0; SECONDS<end; i++)); do
    if systemctl is-active --quiet p0-appliance.service; then break; fi
    if [[ ${P0_ACTIVITY_FD:-} == 1 ]] && (( i%5 == 0 )); then
        if [[ -f /run/p0-import-count ]]; then
            imported=$(</run/p0-import-count)
            [[ $imported =~ ^[1-9][0-9]{0,2}$ ]]
            if (( imported > last_import )); then
                last_import=$imported
                echo "P0_ACTIVITY imported $imported"
                end=$((SECONDS+600))
            fi
        fi
        active=$(systemctl list-units --state=active --plain --no-legend --no-pager 'p0*.service')
        while read -r unit load state rest; do
            [[ $unit =~ ^(p0-site-prepare|p0v3-vm-[a-z0-9-]+)\.service$ && $load == loaded && $state == active ]] || continue
            [[ ! ${activated[$unit]+yes} ]] || continue
            activated[$unit]=1
            echo "P0_ACTIVITY active $unit"
            end=$((SECONDS+600))
        done <<<"$active"
    fi
    failed=$(systemctl list-units --state=failed --plain --no-legend --no-pager 'p0*.service' |
        awk '$1 ~ /^p0[-a-z0-9]+\.service$/ && !seen++ {print $1}')
    if [[ -n $failed ]]; then
        if [[ $failed == p0-site-prepare.service ]]; then
            # Report only fixed categories, never a journal line or argument.
            journalctl -b -u p0-site-prepare.service -o cat --no-pager | awk '
              /command not found|No such file or directory/ {missing=1}
              /p0-commission:/ {policy=1}
              /p0-site:|p0-identity:/ {site=1}
              /p0-render:|p0-pki:/ {inputs=1}
              /[Pp]ermission denied/ {denied=1}
              /[Ss]torage|[Ll]ayer|[Bb]lob|[Oo][Cc][Ii]/ {image=1}
              END {print "P0_CA_PREPARE", (missing?"missing":denied?"permissions":policy?"policy":inputs?"inputs":image?"image":site?"site":"other")}'
        fi
        echo "P0_CA_BOOT failed $failed"
        exit 1
    fi
    if (( i%30 == 0 )); then
        # No headers, addresses or bodies.
        if [[ ${2:-} == returning ]] && [[ $(systemctl show -p SubState --value p0v3-vm-caddy.service) == start-post ]]; then
            rc=0
            status=$(timeout 6 podman exec p0v3-vm-caddy /usr/bin/curl --disable --silent --max-time 3 --noproxy '*' \
                --proto '=https' --cacert /run/secrets/identity-ca.pem -o /dev/null -w '%{http_code}' \
                https://auth.p0.home.arpa/realms/p0v3/.well-known/openid-configuration 2>/dev/null) || rc=$?
            case "$rc:$status" in
                0:200) stage=discovery;; 0:*) stage=http;; 6:*) stage=dns;; 7:*) stage=connect;;
                28:*|124:*) stage=timeout;; 35:*|60:*|77:*) stage=tls;; *) stage='exec';;
            esac
            echo "P0_CA_EDGE $stage"
        fi
        if [[ $coordinated == yes ]]; then
            for unit in p0-site-prepare p0-appliance p0v3-vm-postgres p0v3-vm-bao; do
                state=$(systemctl show -P ActiveState "$unit.service")
                case $state in active|inactive|activating|failed) ;; *) state=other;; esac
                echo "P0_CA_WAIT $unit $state"
            done
        fi
        # Bounded boot diagnostics only. No descriptions, job output or logs.
        systemctl list-jobs --plain --no-legend --no-pager |
            awk '$2 ~ /^p0[-a-z0-9]+\.service$/ && $4 == "running" && ++n <= 4 {print "P0_CA_BOOT waiting " $2}'
    fi
    sleep 2
done
if [[ $coordinated == yes ]] && ! systemctl is-active --quiet p0-appliance.service; then
    # Only a known, commissioned, still-activating graph can time out as
    # an ordinary startup failure. Unknown state is an integrity fence.
    systemctl is-active --quiet p0-site-prepare.service
    [[ $(systemctl show -P ActiveState p0-appliance.service) == activating ]]
    check_owner
    echo "P0_COORD timeout $4 $3"
    exit 1
fi
systemctl is-active --quiet p0-appliance.service
if [[ $exclusive == yes ]]; then
    check_owner
else
    systemctl is-active --quiet p0-ca.timer
fi
sleep 24
if [[ $coordinated == yes ]]; then
    check_owner
    if [[ $3 != returning ]]; then
        cmp -s /run/p0-ca-first-boot /var/lib/p0/site-id
        cmp -s "$CREDENTIALS_DIRECTORY/p0-commission-v1" /var/lib/p0/commission.policy
    fi
    echo "P0_COORD start $4 $3"
    if [[ $2 == cold-providers ]]; then
        umask 077
        ulimit -c 0
        systemctl start p0-ca.service
        mkdir -m0700 /run/p0-reg-db
        install -m0400 "$CREDENTIALS_DIRECTORY/p0-ca-db-cut" /run/p0-reg-db/p0-ca-disruptive
        if [[ $3 == initial ]]; then
            install -m0400 "$CREDENTIALS_DIRECTORY/p0-ca-disposable" "$CREDENTIALS_DIRECTORY/p0-commission-v1" /run/p0-reg-db/
        fi
        CREDENTIALS_DIRECTORY=/run/p0-reg-db python3 -IB - "$3" <<'PY'
import hashlib,json,re,sys
from pathlib import Path
sys.path.insert(0,'/opt/ca/qualification/journey_core')
import fresh,mariadb_restore
checks=json.loads(Path('/run/p0-ca.json').read_bytes())['checks']
assert checks['mariadb.office-isolation']==checks['availability.p0v3-vm-bao']=='passed'
assert all(checks['provider.'+k]=='blocked' for k in ('postgres','mariadb','opensearch','openbao'))
for key,path in [('site','/var/lib/p0/site-id'),('boot','/proc/sys/kernel/random/boot_id')]:
    print('P0_COORD',key,hashlib.sha256(Path(path).read_bytes()).hexdigest(),flush=True)
for key,value in mariadb_restore.database_cut(sys.argv[1]).items():
    assert re.fullmatch('[a-f0-9]{64}',value)
    print('P0_COORD',key,value,flush=True)
PY
        python3 -IB "$CREDENTIALS_DIRECTORY/p0-ca-bao-observer" "$3" 2>/dev/null
        echo "P0_COORD done $4 $3"
        exit 0
    fi
fi
case_id=prometheus.query-window
if [[ ${2:-} == journey ]]; then
    case_id=$(<"$CREDENTIALS_DIRECTORY/p0-ca-journey")
    if [[ ${3:-} == pair ]]; then
        [[ $case_id == integrated && $4 =~ ^[a-f0-9]{64}$ && $(</opt/ca/runner.sha256) == "$4" ]]
    fi
    trigger() { busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/p0_2dca_2etimer org.freedesktop.systemd1.Timer LastTriggerUSecMonotonic; }
    service_start_time() { busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/p0_2dca_2eservice org.freedesktop.systemd1.Service ExecMainStartTimestampMonotonic; }
    if [[ $case_id == rehearsal.openbao ]]; then
        [[ $# == 2 && $(<"$CREDENTIALS_DIRECTORY/p0-ca-disruptive") == rehearsal.openbao ]]
        python3 -IB "$CREDENTIALS_DIRECTORY/p0-ca-bao-observer" 2>/dev/null
        [[ $(systemctl show -p ActiveState --value p0v3-vm-bao.service) == inactive ]]
        echo 'P0_CA_SYNTHETIC raft'
        exit 0
    fi
    if [[ $case_id == rehearsal.caddy ]]; then
        [[ $# == 2 && $2 == journey && $(<"$CREDENTIALS_DIRECTORY/p0-ca-disruptive") == rehearsal.caddy ]]
        python3 -IB - <<'PY'
import sys
sys.path.insert(0,'/opt/ca/qualification/journey_core')
from edge_rehearsal import run
run()
PY
        if podman container exists p0-domain-edge; then exit 1; else [[ $? == 1 ]]; fi
        if podman network exists p0v3-vm-net-domain-link; then exit 1; else [[ $? == 1 ]]; fi
        echo 'P0_CA_SYNTHETIC edge'
        exit 0
    fi
    if [[ $case_id == returning-decisions || $case_id == returning-assignment || $case_id == returning-issue ]]; then
        [[ $# -le 3 && $(<"$CREDENTIALS_DIRECTORY/p0-ca-mode") == direct && $(trigger) == 't 0' ]]
        helper=p0-ca-guard-observer
        if [[ $case_id == returning-assignment || $case_id == returning-issue ]]; then helper=p0-ca-task-observer; fi
        if [[ $case_id == returning-issue ]]; then
            [[ ${3:-} != fence && -s $CREDENTIALS_DIRECTORY/p0-ca-issue-create ]]
        fi
        if [[ -e $CREDENTIALS_DIRECTORY/p0-ca-task-cut ]]; then
            [[ $case_id == returning-assignment && ( $3 == initial || $3 == returning ) ]]
            if [[ $3 == initial ]]; then
                [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-task-cut") == prepare ]]
            else
                [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-task-cut") =~ ^[0-9a-f]{64}(\ [0-9a-f]{64}){3}$ ]]
            fi
            result=$(python3 -IB "$CREDENTIALS_DIRECTORY/$helper" manual) || { [[ $result =~ ^P0_CA_ASSIGNMENT\ [a-z]+$ ]] && echo "$result"; exit 1; }
            [[ $result =~ ^[0-9a-f]{64}(\ [0-9a-f]{64}){3}$ && $(trigger) == 't 0' ]]
            printf 'P0_CA_BOOT_READ %s %s\n' "$3" "$result"
            exit 0
        fi
        if [[ ${3:-} == fence ]]; then
            [[ -s $CREDENTIALS_DIRECTORY/p0-ca-fence-observer && $(<"$CREDENTIALS_DIRECTORY/p0-ca-disruptive") == "$case_id" ]]
            python3 -IB "$CREDENTIALS_DIRECTORY/$helper" manual
            [[ $(trigger) == 't 0' ]]
            python3 -IB "$CREDENTIALS_DIRECTORY/p0-ca-fence-observer"
            [[ $(trigger) == 't 0' ]]
            echo 'P0_CA_FENCE verified'
            exit 0
        fi
        [[ ! -e $CREDENTIALS_DIRECTORY/p0-ca-fence-observer ]]
        python3 -IB "$CREDENTIALS_DIRECTORY/$helper" "${3:-manual}"
        if [[ ${3:-} == scheduled ]]; then
            fired=$(trigger)
            [[ $fired =~ ^t\ ([1-9][0-9]+)$ ]]
            tick=${BASH_REMATCH[1]}
            (( tick >= 900000000 && tick <= 1260000000 ))
            started=$(service_start_time)
            [[ $started =~ ^t\ ([1-9][0-9]+)$ ]]
            (( BASH_REMATCH[1] >= tick ))
        else
            [[ $(trigger) == 't 0' ]]
        fi
        echo 'P0_CA_VERIFIED passed'
        exit 0
    fi
    if [[ $case_id =~ ^returning-(metrics|corpus|services|dashboard|workers|editors|home|playback|household|backup|terminal|draft)$ ]]; then
        [[ ! -e /run/p0-ca-grants && ! -L /run/p0-ca-grants && $(<"$CREDENTIALS_DIRECTORY/p0-ca-mode") == sso ]]
        site_id=$(sha256sum < /var/lib/p0/site-id | cut -c1-64)
        boot_id=$(sha256sum < /proc/sys/kernel/random/boot_id | cut -c1-64)
        schedule=${3:-manual}
        [[ $schedule != hourly || $# == 5 ]]
        if [[ $case_id == returning-terminal ]]; then
            [[ $schedule == manual && $# == 2 && $exclusive == yes ]]
        fi
        if [[ $case_id == returning-backup ]]; then
            [[ $schedule == manual && $exclusive == yes && ! -e /run/p0-kopia-custody && ! -L /run/p0-kopia-custody ]]
            trap 'if [[ -d /run/p0-kopia-custody && ! -L /run/p0-kopia-custody ]]; then rm -f -- /run/p0-kopia-custody/password; rmdir /run/p0-kopia-custody; fi' EXIT
        fi
        [[ $case_id != returning-corpus || ( $# -le 3 && ( $schedule == manual || $schedule == scheduled ) ) ]]
        if [[ ( $schedule == scheduled || $schedule == hourly ) && $# == 5 ]]; then
            [[ $site_id == "$4" && $boot_id != "$5" && ! -e /run/p0-ca-first-boot && ! -L /run/p0-ca-first-boot ]]
            [[ ! -e $CREDENTIALS_DIRECTORY/p0-ca-disposable && ! -e $CREDENTIALS_DIRECTORY/p0-commission-v1 ]]
        else
            /usr/bin/python3 -IB /opt/ca/qualification/journey_core/fresh.py "$case_id"
            if [[ ${3:-} == stage-timer ]]; then
                [[ -d /var/lib/p0/.ca-timer-cut && ! -e /run/p0-ca-grants ]]
                printf 'P0_CA_BOOT_READ initial %s %s\n' "$site_id" "$boot_id"
                exit 0
            fi
        fi
        # Keep the exact initial grants and enrollment files pinned privately
        # in the observer. Link counts and ctimes change during consumption;
        # the same bytes and original inodes must return after every tick.
        reads=(prometheus.query-window node-exporter.scrape-exporter)
        if [[ $case_id == returning-corpus ]]; then reads=(searxng.search-local); fi
        if [[ $case_id == returning-dashboard ]]; then reads=(grafana.save-dashboard); fi
        if [[ $case_id == returning-home ]]; then reads=(homeassistant.toggle-virtual); fi
        if [[ $case_id == returning-terminal ]]; then reads=(qbittorrent.manage-tags); fi
        if [[ $case_id == returning-draft ]]; then reads=(sogo.save-draft); fi
        if [[ $case_id == returning-backup ]]; then reads=(kopia.verify-repository); fi
        if [[ $case_id == returning-playback ]]; then reads=(jellyfin.play-resume); fi
        if [[ $case_id == returning-household ]]; then reads=(homeassistant.toggle-virtual jellyfin.play-resume); fi
        if [[ $case_id == returning-workers || $case_id == returning-editors ]]; then reads=(jupyterhub.isolate-workspace jupyter-notebook.execute-notebook); fi
        if [[ $case_id == returning-editors ]]; then reads+=(grafana.save-dashboard); fi
        if [[ $case_id == returning-services ]]; then reads+=(searxng.search-local keycloak.return-to-consumer provider.mastodon-rss-publisher); fi
        read_authority() {
            local key path
            for key in "${reads[@]}"; do
                for path in "/run/p0-ca-grants/$key.json" "/var/lib/p0/ca-claims/$key.actors"; do
                    [[ -f $path && ! -L $path && $(stat -c %u:%a:%h "$path") == 0:400:1 ]] || return 1
                    stat -c %d:%i "$path" || return 1
                    sha256sum < "$path" || return 1
                done
            done
        }
        start=$(date +%s)
        if [[ $schedule == scheduled || $schedule == hourly ]]; then
            # No manual activation, timer override or fallback. If the first
            # trigger already fired, this site cannot prove scheduled login.
            if [[ $(trigger) != 't 0' || -e /run/p0-ca.json ]]; then
                echo 'P0_CA_RETURN early-trigger'; exit 1
            fi
            if [[ $# == 5 ]]; then
                python3 -IB - "$schedule" "$case_id" <<'PY'
import sys,time
sys.path.insert(0,'/opt/ca/qualification/journey_core')
from commission_reads import transfer, SITE, GRANTS
transfer(SITE/'.ca-timer-cut',GRANTS,(SITE/'site-id').read_text().strip(),int(time.time()),hourly=sys.argv[1]=='hourly',request=sys.argv[2])
PY
            fi
            wait_tick() {
                local previous=$1 limit=$2 fired service_start
                while (( SECONDS < limit )); do
                    fired=$(trigger)
                    [[ $fired =~ ^t\ ([0-9]+)$ ]]
                    tick=${BASH_REMATCH[1]}
                    if (( tick > previous )) && [[ -s /run/p0-ca.json && $(systemctl show -P ActiveState p0-ca.service) == inactive ]]; then
                        service_start=$(service_start_time)
                        [[ $service_start =~ ^t\ ([1-9][0-9]+)$ ]] && (( BASH_REMATCH[1] >= tick )) && return 0
                    fi
                    sleep 5
                done
                return 1
            }
            original_authority=$(read_authority)
            wait_tick 0 3100
            first_tick=$tick
            (( first_tick >= 900000000 && first_tick <= 1260000000 ))
        else
            original_authority=$(read_authority)
            if [[ $case_id == returning-terminal ]]; then
                result=0; /usr/libexec/p0/assurance --manual qbittorrent.manage-tags >/dev/null || result=$?
                [[ $result == 1 ]]
            elif [[ $case_id == returning-backup ]]; then
                prior=$(sha256sum < /run/p0-kopia-op/verified)
                result=0; /usr/libexec/p0/assurance --manual kopia.verify-repository >/dev/null || result=$?
                [[ $result == 1 && $prior != "$(sha256sum < /run/p0-kopia-op/verified)" ]]
            else
                systemctl start p0-ca.service
            fi
        fi
        verify_read() {
            local returned_authority
            returned_authority=$(read_authority)
            [[ $original_authority == "$returned_authority" ]]
            [[ $case_id == returning-backup || $case_id == returning-terminal || $(systemctl show -P ExecMainStatus p0-ca.service) =~ ^[01]$ ]]
            python3 -IB - "$start" "$schedule" "$1" "$case_id" "${2:-}" <<'PY'
import hashlib,json,pathlib,sys,uuid
run = pathlib.Path('/run')
corpus = sys.argv[4]=='returning-corpus'
keys = {'searxng.search-local'} if corpus else {'prometheus.query-window','node-exporter.scrape-exporter'}
publisher='provider.mastodon-rss-publisher'
if sys.argv[4]=='returning-services':keys.update(('searxng.search-local','keycloak.return-to-consumer',publisher))
workers={'jupyterhub.isolate-workspace':['alice','bob'],'jupyter-notebook.execute-notebook':['notelab']}
if sys.argv[4] in ('returning-dashboard','returning-workers','returning-editors'):
    keys=set(workers) if sys.argv[4]!='returning-dashboard' else set()
    if sys.argv[4]!='returning-workers':keys.add('grafana.save-dashboard')
    required=keys.copy()
elif sys.argv[4]=='returning-draft':
    keys={'sogo.save-draft'};required=keys.copy()
elif sys.argv[4] in ('returning-home','returning-playback','returning-household'):
    keys=set()
    if sys.argv[4]!='returning-playback':keys.add('homeassistant.toggle-virtual')
    if sys.argv[4]!='returning-home':keys.add('jellyfin.play-resume')
    required=keys.copy()
else:required = keys|{'provider.keycloak-auth-gateway'}
if sys.argv[4]=='returning-terminal':
    keys={'qbittorrent.manage-tags'};required=keys.copy()
elif sys.argv[4]=='returning-backup':
    keys={'kopia.verify-repository'};required=keys.copy()
elif not corpus:
    required.update(('prometheus.api-window','node-exporter.target'))
    required.update('postgres.binding-'+name for name in ('firefly','forgejo','keycloak','mastodon','planka','wikijs'))
report = json.loads((run/'p0-ca.json').read_bytes())
for key in sorted(required):
    status=report['checks'].get(key)
    if status!='passed':
        assert status in ('blocked','unknown','failed','unavailable',None)
        print('P0_CA_RETURN',key,status or 'absent',flush=True)
for key in sorted(keys):
    if any((base/(key+'.inflight')).exists() for base in (run/'p0-ca-grants',pathlib.Path('/var/lib/p0/ca-claims'))):
        print('P0_CA_RETURN',key,'fenced',flush=True)
    path=run/'p0-ca-fresh'/(key+'.phase')
    if path.exists():
        stage=path.read_text()
        sys.path.insert(0,'/opt/ca/qualification/full_stack')
        from failure_steps import known_step
        assert (stage in ('plan','trust','transport','grant','launch','receipt','cleanup') or known_step((key.split('.')[0],'web'),stage)
                or stage in json.load(open('/opt/ca/qualification/journey_core/gateway-steps.json')))
        print('P0_CA_RETURN',key,stage,flush=True)
assert {p.name for p in (run/'p0-ca-grants').iterdir()}=={key+'.json' for key in keys}
claims=pathlib.Path('/var/lib/p0/ca-claims')
expected={key+ext for key in keys for ext in ('.actors','.reads')}
assert {p.name for p in claims.iterdir()}==expected|{key+'.artifacts' for key in keys if key in workers or key=='sogo.save-draft'}
site_id=pathlib.Path('/var/lib/p0/site-id').read_text().strip()
first_reads=hashlib.sha256();assessments=set()
for key in sorted(keys):
    pin=claims/(key+'.actors')
    meta=pin.lstat()
    assert meta.st_mode==0o100400 and meta.st_uid==0 and meta.st_nlink==1
    grant=json.loads((run/'p0-ca-grants'/(key+'.json')).read_bytes())
    binding=dict(site=site_id,journey=key,planSha256=report['planSha256'])
    if key==publisher:
        share=pathlib.Path('/usr/share/p0')
        rows=(share/'images.tsv').read_text().splitlines()
        for field,name in [('publisher','mastodon-rss-publisher'),('postgres','postgres-timescale')]:
            binding[field],=[line.split('\t')[1] for line in rows if line.startswith(name+'.oci\t')]
        binding['setupSha256']=hashlib.sha256((share/'site-templates/rss-db-setup.sql').read_bytes()).hexdigest()
        assert grant==dict(binding=binding,until=grant['until'])
        assert not any(claims.parent.glob('.ca-rss-*'))
    elif key=='qbittorrent.manage-tags':
        assert grant['operation']=='isolated-tags-once' and grant['boot']==pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        assert not any(pathlib.Path('/sys/class/net').glob('*/device')) and not pathlib.Path('/sys/class/net/ca-sfu').exists()
        users=json.loads((claims.parent/'inputs/identity-realm.json').read_bytes())['users']
        subjects=[]
        for role,user in [('owner','transferoperator'),('outsider','transferdenied')]:
            sub,=[u['id'] for u in users if u['username']==user]
            assert grant[role]['user']==user and grant[role]['subject']==sub
            subjects.append(sub)
        binding.update(subjects=subjects,imagesSha256=hashlib.sha256(pathlib.Path('/usr/share/p0/images.tsv').read_bytes()).hexdigest())
        assert grant['binding']==binding
    elif key=='kopia.verify-repository':
        binding.update(subjects=[grant[r]['subject'] for r in ('owner','outsider')],repositorySha256=grant['binding']['repositorySha256'])
        assert grant['binding']==binding and grant['boot']==pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        assert pathlib.Path('/run/p0-kopia-op/verified').stat().st_mtime>=int(sys.argv[1])
    elif key=='sogo.save-draft':
        subjects=[grant[r]['subject'] for r in ('owner','outsider','nonmember')]
        assert len(set(subjects))==3
        binding.update(subjects=subjects,epoch=grant['binding']['epoch'],seed=grant['binding']['seed'])
        assert binding==grant['binding']
    elif key=='jellyfin.play-resume':
        people=grant['binding']['people'];asset=grant['binding']['asset']
        assert asset['folder']!=asset['item'] and people['viewerNative']!=people['visitorNative']
        links=json.loads((claims.parent/'volumes/jellyfin-config/config/p0-media-links.json').read_bytes())
        assert people['excluded'] not in links
        for role in ('viewer','visitor'):assert str(uuid.UUID(links[people[role]]))==people[role+'Native']
        with (claims.parent/'volumes/jellyfin-media/web-clips/Field Clock.mp4').open('rb') as clip:
            binding.update(people=people,asset=asset,clipSha256=hashlib.file_digest(clip,'sha256').hexdigest())
        assert grant['binding']==binding
    elif key=='homeassistant.toggle-virtual':
        people=grant['binding']['people']
        assert len({people[r]['sub'] for r in ('reader','owner','outsider')})==3
        assert people['reader']['id']!=people['owner']['id'] and 'id' not in people['outsider']
        assert all(grant[r]['subject']==p['sub'] for r,p in people.items())
        root=claims.parent/'volumes/homeassistant-config'
        docs=[json.loads((root/name).read_bytes()) for name in ('automations.yaml','web-controls.json')]
        binding.update(people=people,fixtureSha256=hashlib.sha256((json.dumps(docs,sort_keys=True)+'\n').encode()).hexdigest())
        assert grant['binding']==binding
    elif key in workers:
        roles=['member-a','member-b','outsider'] if len(workers[key])==2 else ['member-a','outsider']
        subjects=[grant[role]['subject'] for role in roles]
        assert len(set(subjects))==len(roles)
        homes={}
        for name in workers[key]:
            home=claims.parent/'volumes'/name
            assert (home/'.p0-hub-state').read_bytes()==b'stopped\n'
            homes[name]=[home.lstat().st_ino,(home/'work').lstat().st_ino]
        binding.update(subjects=subjects,homes=homes)
        assert grant['binding']==binding
    elif key=='grafana.save-dashboard':
        subjects=[grant[role]['subject'] for role in ('owner','reader','outsider')]
        assert len(set(subjects))==3
        asset=grant['binding']
        binding.update(subjects=subjects,**{field:asset[field] for field in ('uid','resource','specSha256','native')})
        assert asset==binding and len(set(asset['native']))==2
    else:
        subjects=[grant[role]['subject'] for role in ('owner','outsider')]
        assert len(set(subjects))==2 and grant['site']==site_id and grant['journey']==key
        binding['subjects']=subjects
    assert json.loads(pin.read_bytes())==binding
    receipt=pin.with_suffix('.reads');meta=receipt.lstat()
    assert meta.st_mode==0o100400 and meta.st_uid==0 and meta.st_nlink==1 and 0<meta.st_size<=65536
    body=json.loads(receipt.read_bytes());rows=body['completions']
    assert body==dict(actorsSha256=hashlib.sha256(pin.read_bytes()).hexdigest(),completions=rows)
    assert len(rows)==(2 if sys.argv[3] else 1)
    first_reads.update((json.dumps(dict(body,completions=rows[:1]),sort_keys=True)+'\n').encode())
    for row in rows:
        assert set(row)=={'boot','assessment','started','completed','intentSha256'}
        assessment=uuid.UUID(row['assessment'])
        assert str(assessment)==row['assessment'] and assessment.version==4 and assessment not in assessments
        assessments.add(assessment)
        assert row['boot']==pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        intent=dict(binding,**{k:row[k] for k in ('started','boot','assessment')})
        assert row['intentSha256']==hashlib.sha256((json.dumps(intent,sort_keys=True)+'\n').encode()).hexdigest()
        assert int(sys.argv[1])<=row['started']<=row['completed']<grant['until']
    assert rows[-1]['started']>=report['timestamp']
    if key=='sogo.save-draft':
        manifest=json.loads((claims/(key+'.artifacts')).read_bytes())
        assert manifest['last']==rows[-1]['intentSha256'] and manifest['drafts'][0]==binding['seed']
        expected_tags=[hashlib.sha256((json.dumps([site_id,key,r['boot'],r['started']])+'\n').encode()).hexdigest()[:12] for r in rows]
        assert [g['tag'] for g in manifest['drafts'][1:]]==expected_tags
        sys.path.insert(0,'/opt/ca/qualification/journeys/sogo')
        import draft_inventory,draft_window
        draft_inventory.writer(lambda box:draft_window.inspect_folder(box,manifest['drafts'],validity=binding['epoch']))
    if key=='homeassistant.toggle-virtual':
        import subprocess
        sql=b"BEGIN READ ONLY; SELECT m.entity_id,s.state FROM public.states s JOIN public.states_meta m USING(metadata_id) WHERE m.entity_id IN ('input_boolean.web_hall_switch','input_boolean.web_porch_lamp') ORDER BY state_id DESC LIMIT 4; COMMIT;"
        actual=subprocess.check_output(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-U','postgres','-d','recorder','-v','ON_ERROR_STOP=1'],input=sql,stderr=subprocess.DEVNULL,timeout=15)
        assert actual.splitlines()==[b'input_boolean.web_'+entity+b'|'+state for state in (b'off',b'on') for entity in (b'porch_lamp',b'hall_switch')]
    if key in workers:
        retained=json.loads((claims/(key+'.artifacts')).read_bytes())
        assert retained['last']==rows[-1]['intentSha256']
        for row in rows:
            token=hashlib.sha256((json.dumps([site_id,key,row['started']])+'\n').encode()).hexdigest()[:12]
            for user in workers[key]:
                path=user+'/work/field-'+token+('.ipynb' if user=='notelab' else '.txt')
                data=(claims.parent/'volumes'/path).read_bytes()
                assert hashlib.sha256(data).hexdigest()==retained['files'][path][-1]
    if key=='grafana.save-dashboard':
        import subprocess,re
        assert re.fullmatch('scrapes-[a-f0-9]{12}',asset['uid'])
        suffix=hashlib.sha256((json.dumps([asset['uid'],rows[-1]['started']])+'\n').encode()).hexdigest()[:12]
        sql=b"BEGIN READ ONLY; SELECT value::jsonb #>> '{spec,title}'=:'title' AND value::jsonb #>> '{metadata,uid}'=:'resource' FROM public.resource WHERE resource='dashboards' AND namespace='default' AND name=:'uid'; ROLLBACK;"
        assert subprocess.check_output(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-U','postgres','-d','grafana','-v','ON_ERROR_STOP=1','-v','uid='+asset['uid'],'-v','resource='+asset['resource'],'-v','title=Scrape readings '+suffix],input=sql,stderr=subprocess.DEVNULL,timeout=15)==b't\n'
    if len(rows)==2:assert rows[0]['completed']<rows[1]['started']
if sys.argv[3]:assert first_reads.hexdigest()==sys.argv[5]
assert not (run/'netns/p0-ca-read').exists()
assert report['timestamp']>=int(sys.argv[1])
assert report['planSha256']==hashlib.sha256(pathlib.Path('/usr/share/p0/assurance.json').read_bytes()).hexdigest()
lines=(run/'p0-ca-history.jsonl').read_bytes().splitlines()
assert report==json.loads(lines[-1])
if sys.argv[2] in ('scheduled','hourly'):
    original=sys.argv[3]
    assert len(lines)==(2 if original else 1)
    if original:
        assert hashlib.sha256(lines[0]).hexdigest()==original
        assert json.loads(lines[0])['timestamp']<report['timestamp']
    site=pathlib.Path('/var/lib/p0')
    boot=hashlib.sha256(pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes()).hexdigest()
    retained=[json.loads(line) for line in (site/'ca-history.jsonl').read_bytes().splitlines()]
    assert [item['report'] for item in retained if item['bootSha256']==boot]==[json.loads(line) for line in lines]
assert all(report['checks'][key]=='passed' for key in required)
if 'searxng.search-local' in keys:
    assert all(report['checks']['availability.p0v3-vm-'+unit]=='passed' for unit in ('searxng','searxng-web','postgres'))
    assert 'workplace.searxng.real-search' not in report['checks']
    assert not pathlib.Path('/usr/libexec/p0/search_link.py').exists()
    assert not (run/'p0-ca-search').exists()
if corpus:
    assert not pathlib.Path('/usr/libexec/p0/vm-metrics').exists()
else:
    metrics = (run/'p0-metrics/assurance.prom').read_text().splitlines()
    for key in required:
        assert metrics.count(f'p0_ca_result{{check="{key}",status="passed"}} 1')==1
PY
        }
        verify_read ''
        if [[ $schedule == hourly ]]; then
            first_report=$(sha256sum < /run/p0-ca.json | cut -c1-64)
            first_reads=$(python3 -IB - <<'PY'
import hashlib,pathlib
claims=pathlib.Path('/var/lib/p0/ca-claims')
print(hashlib.sha256(b''.join(path.read_bytes() for path in sorted(claims.glob('*.reads')))).hexdigest())
PY
            )
            wait_tick "$first_tick" 7100
            (( tick - first_tick >= 3600000000 ))
            verify_read "$first_report" "$first_reads"
        fi
        for key in "${reads[@]}"; do rm "/run/p0-ca-grants/$key.json"; done
        rmdir /run/p0-ca-grants
        if [[ ( $schedule == scheduled || $schedule == hourly ) && $# == 5 ]]; then
            [[ ! -e /var/lib/p0/.ca-timer-cut ]]
            if [[ $schedule == hourly ]]; then
                printf 'P0_CA_CADENCE returning %s %s %s %s\n' "$site_id" "$boot_id" "$first_tick" "$tick"
            else
                printf 'P0_CA_BOOT_READ returning %s %s\n' "$site_id" "$boot_id"
            fi
            exit 0
        fi
        echo 'P0_CA_VERIFIED passed'
        exit 0
    fi
    if [[ $case_id == workplace.* || $case_id == provider.matrix-authentication-service || $case_id == provider.synapse ]]; then
        # Only the independent sibling observer can witness Workplace effects.
        exit 1
    fi
    python3 -IB - "$case_id" "$(<"$CREDENTIALS_DIRECTORY/p0-ca-mode")" <<'PY'
import json, sys
rows = json.load(open('/usr/share/p0/assurance.json'))['functional']
if sys.argv[1]=='provider.keycloak-auth-gateway':
    assert sys.argv[2]=='sso'
    assert any(r['id']=='prometheus.query-window' and r['auth']=='sso' for r in rows)
elif sys.argv[1]=='provider.mastodon-rss-publisher':
    assert sys.argv[2]=='sso' and [r['witnesses'] for r in rows if r['id']==sys.argv[1]]==[
        'publication-disabled publication-gate deduplication checkpoint-recovery uncertain-send-reconciliation'.split()]
elif sys.argv[1]=='provider.valkey':
    assert sys.argv[2] in ('sso','direct')
    assert [r for r in rows if r['id']==sys.argv[1]] == [dict(id=sys.argv[1],client='provider',
        witnesses=['acl-denial','durable-data','queue-lifecycle','persistence-policy'])]
    assert any(r['id'].startswith('seafile.') and r['auth']==sys.argv[2] for r in rows)
elif sys.argv[1]=='provider.memcached':
    assert sys.argv[2] in ('sso','direct')
    assert [r for r in rows if r['id']==sys.argv[1]] == [dict(id=sys.argv[1],client='provider',
        witnesses=['isolation','ephemeral-restart-contract'])]
else:
    selected = [r for r in rows if 'auth' in r and sys.argv[1] in ('integrated',r['id'])]
    assert len(selected)==(32 if sys.argv[1]=='integrated' else 1)
    assert all(row['auth']==sys.argv[2] for row in selected)
PY
fi
# Fault injection stops the target; run clients first.
if [[ ${2:-} == browser || ${2:-} == journey ]]; then
    exercise_cache() {
        local case_id=$1 cache=p0v3-vm-${1#provider.}
        # Keep cache_id available for the direct fixture's postcondition.
        cache_id=$(podman inspect --type container --format '{{.Id}}' "$cache")
        systemctl start p0-ca.service
        python3 -IB - "$case_id" <<'PY'
import json, sys
checks = json.load(open('/run/p0-ca.json'))['checks']
if sys.argv[1]=='provider.valkey':
    assert checks['valkey.health-denial']==checks['valkey.persistence-policy']=='passed'
else:
    assert checks['memcached.isolation']=='passed'
assert checks[sys.argv[1]]=='blocked'
PY
        [[ $cache_id == "$(podman inspect --type container --format '{{.Id}}' "$cache")" ]]
        if [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-mode") == sso ]]; then
            [[ $exclusive == yes ]]
            python3 -IB - "$case_id" "$cache_id" <<'PY'
import json,os,sys,time,subprocess as sp
from pathlib import Path
sys.path.insert(0,'/opt/ca/qualification/journey_core')
import cache_restart as restart,ca_custody as c
key,original=sys.argv[1:]
auth=Path(os.environ['CREDENTIALS_DIRECTORY'])
assert (auth/'p0-ca-disposable').read_bytes()==b'fresh-v1'
if (auth/'p0-ca-journey').read_bytes()==b'integrated':
    assert (auth/('p0-ca-replace-'+key.split('.')[1])).read_bytes()==key.encode()
else:
    assert (auth/'p0-ca-disruptive').read_bytes()==(auth/'p0-ca-journey').read_bytes()==key.encode()
assert Path('/run/p0-ca-first-boot').read_bytes()==(c.SITE/'site-id').read_bytes()
record=restart.scope(key);assert restart.current(key)==original
sp.run([sys.executable,'-IB','/opt/ca/qualification/journey_core/installed.py','--enroll',key],
       check=True,capture_output=True,input=c.encode(record))
c.GRANTS.mkdir(mode=0o700);path=c.GRANTS/(key+'.json');claims=c.SITE/'ca-claims'
start=int(time.time());permit=dict(binding=record,container=original,boot=c.BOOT.read_text().strip(),
                                 action='replace-once',until=start+900)
meta=c.publish(path,permit,0o400)
# Even with a live permit, the timer path must not touch the cache.
sp.run(['systemctl','start','p0-ca.service'],check=True)
report=Path('/run/p0-ca.json')
assert json.loads(report.read_bytes())['checks'][key]=='blocked' and restart.current(key)==original
assert not os.path.lexists(claims/(key+'.reads'))
import provider_guard
result=sp.run(['/usr/libexec/p0/assurance','--disruptive',key],capture_output=True,timeout=provider_guard.bound(600))
assert result.returncode==1  # other application contracts are deliberately blocked
r=json.loads(report.read_bytes());assert r['checks'][key]=='passed' and r['timestamp']>=start
assert r['planSha256']==record['planSha256'] and restart.current(key)!=original
assert c.read_grant(path)[0]==c.encode(permit) and os.path.samestat(meta,path.lstat())
assert c.read_grant(claims/(key+'.actors'))[0]==c.encode(record)
rows,_=c.read_history(claims/(key+'.reads'),record,int(time.time()));row,=rows
assert row['boot']==permit['boot'] and start<=row['started']<=row['completed']<permit['until']
assert not os.path.lexists(claims/(key+'.inflight'))
path.unlink();c.GRANTS.rmdir()
if (auth/'p0-ca-journey').read_bytes()==b'integrated':
    restart.settled_consumers(record['planSha256'])
PY
            [[ -n $cache_id && $cache_id != "$(podman inspect --type container --format '{{.Id}}' "$cache")" ]]
            systemctl is-active --quiet "$cache.service"
        fi
    }
    if [[ $case_id == provider.memcached || $case_id == provider.valkey ]]; then
        cache=p0v3-vm-${case_id#provider.}
        exercise_cache "$case_id"
        if [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-mode") == sso ]]; then
            echo 'P0_CA_VERIFIED passed'
            exit 0
        fi
    fi
    outcome=0
    /usr/bin/python3 -IB /opt/ca/qualification/journey_core/fresh.py "$case_id" || outcome=$?
    # Only a standalone diagnostic may finish with all phones unavailable.
    # It still fails on the host, after checking the report and clean shutdown.
    if (( outcome )); then
        if [[ $coordinated == yes && $outcome == 1 ]]; then
            # A partial execution, missing authority or unknown handoff is
            # not an ordinary negative application result.
            python3 -IB - "$6" <<'PY'
import json,sys
from pathlib import Path
report=json.loads(Path('/run/p0-ca-fresh/report.json').read_bytes())
ids={row['id'] for row in json.loads(Path('/usr/share/p0/assurance.json').read_bytes())['functional'] if 'auth' in row}
ids.add('provider.keycloak-auth-gateway')
assert len(ids)==33 and set(report['checks'])==ids and set(report['checks'].values())=={'passed','failed'}
assert report==dict(mode='fresh',planSha256=sys.argv[1],complete=False,checks=report['checks'])
PY
            echo "P0_COORD failed $4 $3"
            exit 1
        fi
        [[ $outcome == 1 && $case_id == integrated && $# == 2 && $2 == journey ]]
    fi
    if [[ $case_id == provider.memcached || $case_id == provider.valkey ]]; then
        [[ -n $cache_id && $cache_id != "$(podman inspect --type container --format '{{.Id}}' "$cache")" ]]
        systemctl is-active --quiet "$cache.service"
    fi
    python3 -IB - "$case_id" "$outcome" "${3:-}" <<'PY'
import hashlib, json, pathlib, sys
plan = pathlib.Path('/usr/share/p0/assurance.json').read_bytes()
report = json.load(open('/run/p0-ca-fresh/report.json'))
ids = {r['id'] for r in json.loads(plan)['functional'] if r['id']==sys.argv[1] or ('auth' in r and sys.argv[1]=='integrated')}
assert len(ids)==(32 if sys.argv[1]=='integrated' else 1)
gateway = 'provider.keycloak-auth-gateway'
if sys.argv[1] in ('prometheus.query-window','node-exporter.scrape-exporter',gateway,'integrated'):
    assert [r for r in json.loads(plan)['functional'] if r['id']==gateway] == [dict(id=gateway,client='provider',
            witnesses=['callback','cookie-scope','independent-logout'])]
    if sys.argv[1]=='integrated':
        assert {'prometheus.query-window','node-exporter.scrape-exporter'} <= ids
        ids.add(gateway)
    else:
        ids = {gateway,'prometheus.query-window' if sys.argv[1]==gateway else sys.argv[1]}
checks = dict.fromkeys(ids,'passed')
if sys.argv[2]=='1':
    phones={r['id'] for r in json.loads(plan)['functional'] if r['client']=='stock-android'}
    assert sys.argv[1]=='integrated' and len(phones)==6 and phones<ids
    checks.update(dict.fromkeys(phones,'unavailable'))
mode='development' if sys.argv[3]=='development' else 'fresh'
if mode=='development':checks=dict.fromkeys(ids,'observed')
assert report == dict(mode=mode,planSha256=hashlib.sha256(plan).hexdigest(),
                      complete=mode=='fresh' and sys.argv[2]=='0', checks=checks)
PY
    if [[ ${3:-} == development ]]; then
        [[ $# == 3 && ( ( $case_id == *.phone-* && -f $CREDENTIALS_DIRECTORY/p0-ca-dev-driver ) || -f $CREDENTIALS_DIRECTORY/p0-ca-edit ) ]]
        echo 'P0_CA_DEVELOPMENT finished'; exit 0
    fi
    if [[ $coordinated == yes ]]; then
        echo 'P0_CA_RESULT complete'
        systemctl start p0-ca.service
        python3 -IB - <<'PY'
import json,os,subprocess as sp,sys,time
from pathlib import Path
sys.path.insert(0,'/opt/ca/qualification/journey_core')
import ca_custody as c,rss_case as rss
key=rss.KEY;record=rss.scope();report=Path('/run/p0-ca.json')
assert json.loads(report.read_bytes())['checks'][key]=='blocked'
sp.run([sys.executable,'-IB','/opt/ca/qualification/journey_core/installed.py','--enroll',key],check=True,capture_output=True,input=c.encode(record))
c.GRANTS.mkdir(mode=0o700);path=c.GRANTS/(key+'.json');claims=c.SITE/'ca-claims'
start=int(time.time());grant=dict(binding=record,until=start+1200);pin=c.publish(path,grant,0o400)
import provider_guard
sp.run(['systemctl','start','p0-ca.service'],check=True,timeout=provider_guard.bound(900))
r=json.loads(report.read_bytes());assert r['planSha256']==record['planSha256'] and r['checks'][key]=='passed' and r['timestamp']>=start
assert c.read_grant(path)[0]==c.encode(grant) and os.path.samestat(pin,path.lstat())
assert c.read_grant(claims/(key+'.actors'))[0]==c.encode(record) and not os.path.lexists(claims/(key+'.inflight'))
rows,_=c.read_history(claims/(key+'.reads'),record,int(time.time()));row,=rows
assert row['boot']==c.BOOT.read_text().strip() and start<=row['started']<=row['completed']<grant['until']
path.unlink();c.GRANTS.rmdir()
PY
        echo 'P0_COORD provider.mastodon-rss-publisher'
        for provider in provider.memcached provider.valkey; do
            exercise_cache "$provider"
            echo "P0_COORD $provider"
        done
        echo "P0_COORD done $4 $3"
        exit 0
    fi
    if [[ $case_id == integrated && $# == 2 ]]; then
        if (( outcome )); then echo 'P0_CA_RESULT android-unavailable'; else echo 'P0_CA_RESULT complete'; fi
        exit 0
    fi
    if [[ ${3:-} == pair ]]; then
        [[ $case_id == integrated && $4 =~ ^[a-f0-9]{64}$ && $(</opt/ca/runner.sha256) == "$4" ]]
        cmp -s /run/p0-ca-first-boot /var/lib/p0/site-id
        printf 'P0_CA_PAIRED %s %s\n' "$(</var/lib/p0/site-id)" "$4"
        exit 0
    fi
    if [[ $2 == journey ]]; then echo 'P0_CA_VERIFIED passed'; exit 0; fi
fi
systemctl start p0-ca.service
python3 -IB - "${3:-}" <<'PY'
import hashlib, json, pathlib, sys
plan = pathlib.Path('/usr/share/p0/assurance.json').read_bytes()
report = json.load(open('/run/p0-ca.json'))
assert report['planSha256'] == hashlib.sha256(plan).hexdigest()
checks = report['checks']
if sys.argv[1]=='opensearch':
    for key,value in checks.items():
        if key.startswith('availability.') and value!='passed':
            print('P0_CA_BOOT failed',key.split('.',1)[1]+'.service',flush=True)
    assert checks['provider.opensearch']=='blocked' and checks['availability.p0v3-vm-opensearch']=='passed'
    assert all(value=='passed' for key,value in checks.items() if key.startswith('availability.'))
    assert [r['witnesses'] for r in json.loads(plan)['functional'] if r['id']=='provider.opensearch']==[
        ['index-authorization','index-query','restored-index']]
    sys.exit(0)
if sys.argv[1]=='mariadb':
    assert checks['provider.mariadb']=='blocked' and checks['mariadb.office-isolation']=='passed'
    assert all(value=='passed' for key,value in checks.items() if key.startswith('availability.'))
    assert all(checks['availability.p0v3-vm-'+key]=='passed' for key in ('mariadb','seafile-backend'))
    sys.exit(0)
units = 'auth-gateway caddy keycloak mail node-exporter postgres prometheus valkey'.split()
passed = {'availability.p0v3-vm-'+u for u in units} | {
    'prometheus.api-window','node-exporter.target','postgres.temp-transaction','valkey.health-denial',
    'valkey.persistence-policy','postgres.binding-keycloak'}
blocked = {'prometheus.query-window','provider.caddy','provider.keycloak-auth-gateway',
           'provider.postgres','provider.valkey'}
expected = dict.fromkeys(passed, 'passed') | dict.fromkeys(blocked, 'blocked')
for key in sorted(set(expected) | set(checks)):
    assert checks.get(key) == expected.get(key), key
metrics = pathlib.Path('/run/p0-metrics/assurance.prom').read_text().splitlines()
assert sorted(metrics) == sorted([f'p0_ca_timestamp_seconds {report["timestamp"]}',
    *(f'p0_ca_result{{check="{key}",status="{value}"}} 1' for key,value in expected.items())])
PY
if [[ ${2:-} == initial || ${2:-} == returning ]]; then
    python3 -IB - "${@:2}" <<'PY'
import hashlib, json, pathlib, subprocess, sys, uuid
phase = sys.argv[1]
site = pathlib.Path('/var/lib/p0/site-id').read_bytes()
fresh = pathlib.Path('/run/p0-ca-first-boot')
assert site.strip() and not fresh.is_symlink()
if phase=='initial':
    assert fresh.read_bytes()==site
else:
    assert not fresh.exists()
boot = pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes()
assert str(uuid.UUID(boot.decode().strip())).encode()+b'\n'==boot
history = pathlib.Path('/run/p0-ca-history.jsonl').read_bytes().splitlines()
current = json.load(open('/run/p0-ca.json'))
assert json.loads(history[-1])==current
# Re-read the private site history independently. Preserve the exact pre-cut
# line across both boots; a matching current result cannot substitute for it.
archive = pathlib.Path('/var/lib/p0/ca-history.jsonl')
meta = archive.lstat()
assert meta.st_mode==0o100600 and meta.st_uid==0 and meta.st_nlink==1 and 0<meta.st_size<=4<<20
raw = archive.read_bytes()
assert raw.endswith(b'\n') and not archive.with_suffix('.jsonl.pending').exists()
lines = raw.splitlines()
site_hash,boot_hash = [hashlib.sha256(data).hexdigest() for data in (site,boot)]
entries = [json.loads(line) for line in lines]
assert len(entries)<=168 and all(entry['siteSha256']==site_hash for entry in entries)
assert entries[-1]==dict(siteSha256=site_hash,bootSha256=boot_hash,report=current)
prior = [line for line,entry in zip(lines,entries) if entry['bootSha256']!=boot_hash]
assert bool(prior)==(phase=='returning')
cut_record = hashlib.sha256(prior[-1] if prior else lines[-1]).hexdigest()
records = []
if sys.argv[2:]==['component']:
    version,expected = ('v2.11.7','3067cc4e02c091399edbd5d65f85a3ff4d511574aecadb47f280c3761e68852e') if phase=='initial' else (
        'v2.11.9','5813f7eb9b94fac4970f9f576695fe1ed1d53d41586fd3eaa350caf7c4627d9c')
    container='p0v3-vm-caddy'
    def read(*args): return subprocess.check_output(['podman',*args],timeout=10,text=True).strip()
    assert read('inspect','--type','container','--format','{{.Image}}',container)==expected
    assert read('exec',container,'caddy','version').split()[0]==version
    assert not pathlib.Path('/usr/share/p0/.updating-component').exists()
elif len(sys.argv)>2:
    assert sys.argv[2] in ('restore','mariadb','opensearch')
    if sys.argv[2]=='opensearch':
        value = subprocess.check_output(['/usr/bin/python3','-IB','/opt/ca/qualification/journey_core/opensearch_restore.py',phase],
                                        text=True,timeout=100).strip()
    elif sys.argv[2]=='mariadb':
        value = subprocess.check_output(['/usr/bin/python3','-IB','/opt/ca/qualification/journey_core/mariadb_restore.py',phase],
                                        text=True,timeout=260).strip()
        assert value=='e4b467e286947387dc462a5614d770464f6cda52a9fe0796d494106281267535'
    else:
        value = subprocess.check_output(['/usr/bin/python3','-IB','/opt/ca/qualification/journey_core/postgres_restore.py'],
                                        text=True,timeout=35).strip()
    assert len(value)==64 and bytes.fromhex(value)
    assert sys.argv[3:]==([] if phase=='initial' else [value])
    records.append(value)
print('P0_CA_BOOT_READ',phase,site_hash,boot_hash,*records,cut_record)
PY
    exit 0
fi
systemctl stop p0v3-vm-prometheus.service
systemctl start p0-ca.service
python3 -IB - <<'PY'
import json, pathlib
checks = json.load(open('/run/p0-ca.json'))['checks']
assert checks['availability.p0v3-vm-prometheus'] == 'failed'
assert checks['prometheus.api-window'] == checks['node-exporter.target'] == 'blocked'
assert checks['postgres.temp-transaction'] == checks['valkey.health-denial'] == 'passed'
metrics = pathlib.Path('/run/p0-metrics/assurance.prom').read_text()
assert 'p0_ca_result{check="prometheus.api-window",status="passed"}' not in metrics
assert 'p0_ca_result{check="availability.p0v3-vm-prometheus",status="failed"} 1' in metrics
PY
# Only the independent observer restores the injected outage. CA must not do it.
if systemctl is-active --quiet p0v3-vm-prometheus.service; then exit 1; fi
systemctl start p0v3-vm-prometheus.service
sleep 24
systemctl start p0-ca.service
python3 -IB - <<'PY'
import json, pathlib, stat
report = json.load(open('/run/p0-ca.json'))
checks = report['checks']
history = pathlib.Path('/run/p0-ca-history.jsonl')
assert history.lstat().st_mode == stat.S_IFREG | 0o600
records = [json.loads(line) for line in history.read_bytes().splitlines()]
assert 3 <= len(records) <= 168 and records[-1] == report
assert all(row['planSha256'] == report['planSha256'] for row in records)
assert [row['checks']['prometheus.api-window'] for row in records[-3:]] == ['passed','blocked','passed']
assert checks['prometheus.api-window'] == checks['node-exporter.target'] == 'passed'
assert checks['availability.p0v3-vm-prometheus'] == 'passed'
assert checks['prometheus.query-window'] == 'blocked'
PY
echo 'P0_CA_VERIFIED passed'
