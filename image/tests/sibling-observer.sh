#!/bin/bash
# Disposable sibling checks only. No installed application authority.
set -euo pipefail
umask 077
[[ $1 == services && $2 =~ ^[a-f0-9]{64}$ && ${P0_OBSERVER_UART:-} == 1 && $EUID == 0 ]]
native=no
installed=no
case $3 in
    installed-enroll|installed-observe) installed=yes;;
    returning-matrix-restore|donetick|homeassistant|jellyfin|wikijs|jupyterhub|seafile|forgejo|mastodon|firefly-iii|grafana|planka|sogo|stalwart|matrix|matrix-reboot|matrix-restore|private-native|private-cycle|integrated-cycle|searxng) native=yes;;
    disposable|install|restart|mfa|withdraw|revoked|commission|inspect|agent|cleared|cycle) ;;
    *) exit 1;;
esac
stty -F /dev/ttyS1 115200 raw -echo clocal -crtscts
exec 3>/dev/ttyS1
trap 'printf "P0-SIBLING failed line-%s\n" "$LINENO" >&3' ERR
[[ $(blockdev --getro /dev/vdc) == 1 && $(blockdev --getsize64 /dev/vdc) -le 32768 ]]
[[ $(sha256sum </dev/vdc) == "$2  -" ]]
mountpoint -q /var/lib/p0
if [[ $3 == matrix-restore || $3 == returning-matrix-restore ]]; then
    [[ $(systemctl show -P LoadState p0-ca.timer) == loaded ]]
    [[ $(systemctl show -P LoadState p0-ca.service) == loaded ]]
    [[ $(systemctl show -P ActiveState p0-ca.timer) == inactive ]]
    [[ $(systemctl show -P ActiveState p0-ca.service) == inactive ]]
    jobs=$(systemctl list-jobs --no-legend --no-pager p0-ca.timer p0-ca.service)
    [[ -z $jobs && ! -e /run/p0-ca.json && ! -L /run/p0-ca.json ]]
    if [[ $# != 3 ]]; then
        [[ $# == 6 && $3 == returning-matrix-restore && $4 =~ ^[a-f0-9]{64}$ ]]
        [[ $(</opt/ca/runner.sha256) == "$5" && $(sha256sum </usr/share/p0/assurance.json) == "$6  -" ]]
        echo "P0_COORD start $4 sibling" >&3
    fi
fi
if [[ $native == yes || $installed == yes ]]; then
    [[ -s $CREDENTIALS_DIRECTORY/p0-ca-sibling ]]
else
    [[ ! -e /var/lib/p0/site-id && ! -L /var/lib/p0/site-id ]]
fi
# The first client import creates Podman's persistent graphroot on P0SITE.
# A restart must retain that store and the private lane pin, not a blank disk.
store=/var/lib/p0/oci-canonical
[[ ! -L $store ]]
if [[ $3 == restart || $3 == revoked || $3 == inspect || $3 == cleared ]]; then
    [[ -d $store && -O $store && -f /var/lib/p0/sibling-lane ]]
elif [[ $native == no && $installed == no ]]; then
    [[ ! -e $store ]]
fi
systemctl start systemd-logind.service
udevadm settle --timeout=15
python3 -IB - "$3" "$native" "${4:-}" <<'PY' >&3
from pathlib import Path
import json,os,pwd,re,stat,subprocess as sp,sys,tempfile,time
sys.path.insert(0,'/opt/ca/qualification/journey_core')
from fresh import HERE,launch,client_image

def ip(*args):
    sp.run(['ip',*args],check=True,timeout=8,stdout=sp.DEVNULL,stderr=sp.DEVNULL)

def receipt(path,uid):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        meta=os.fstat(f.fileno())
        if meta.st_uid!=uid or meta.st_nlink!=1 or meta.st_mode!=stat.S_IFREG|0o600 or meta.st_size!=36:
            raise PermissionError()
        raw=f.read(37)
        if not re.fullmatch(rb'[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}',raw): raise ValueError()
        return raw

operation=sys.argv[1]
native=sys.argv[2]=='yes'
original=Path('/var/lib/p0/sibling-lane')
def mark(value):
    global stage
    stage=value

stage='network'
try:
    nic,=[p for p in Path('/sys/class/net').iterdir() if (p/'device').exists()]
    if (nic/'address').read_text().strip()!='52:54:00:50:00:03': raise ValueError()
    installed=operation in ('installed-enroll','installed-observe')
    if operation in ('inspect','installed-observe'):
        ip('addr','add','10.77.0.1/30','dev',nic.name)
        ip('link','set',nic.name,'up')
        prefix=[]
    else:
        ip('netns','add','p0-ca')
        ip('link','set',nic.name,'netns','p0-ca')
        interface=nic.name
        if native:
            import sibling_native
            interface=sibling_native.network(interface,operation)
        ip('-n','p0-ca','addr','add','10.77.0.1/30','dev',interface)
        for name in ('lo',interface): ip('-n','p0-ca','link','set',name,'up')
        prefix=['ip','netns','exec','p0-ca']
    if installed:
        stage='site'
        sys.path.insert(0,'/opt/ca/workplace/tests')
        import sibling_inspection
        sibling_inspection.wait(operation)
    if native:
        stage='site'
        proxies=sibling_native.wait_for_site(operation)
    stage='image'
    client_image()
    stage='transport'
    # Poll TCP readiness only. Never repeat SSH authentication or lane operations.
    def ready():
        result=sp.run([*prefix,'python3','-IB','-c',
            'import socket;socket.create_connection(("10.77.0.2",22),2).close()'],stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=5)
        return not result.returncode
    deadline=time.monotonic()+(600 if os.environ.get('P0_ACTIVITY_FD')=='3' else 100)
    while time.monotonic()<deadline:
        if ready(): break
        time.sleep(1)
    else: raise TimeoutError()
    if native:
        import fcntl,hashlib
        with open(os.open('/run/p0-ca.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'r+b') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            editing=sys.argv[3]=='edit'
            if editing and operation not in sibling_native.SIBLING_POLICIES:raise PermissionError()
            if operation in ('private-cycle','integrated-cycle'):
                import sibling_private
                from fresh import PLAN,RUN
                sibling_private.run(mark,ready,proxies,operation)
                stage='witness'
                plan=PLAN.read_bytes()
                keys=[r['id'] for r in json.loads(plan)['functional'] if r['id'].startswith('workplace.')]
                upstream=operation=='integrated-cycle'
                if not upstream:keys.remove('workplace.searxng.real-search')
                if not len(set(keys))==len(keys)==19+int(upstream) or json.loads((RUN/'cycle.json').read_bytes())!=dict(
                        mode='workplace.integrated' if upstream else 'workplace.private',planSha256=hashlib.sha256(plan).hexdigest(),complete=True,
                        siteSha256=hashlib.sha256(Path('/var/lib/p0/site-id').read_bytes()).hexdigest(),
                        bootSha256=hashlib.sha256(Path('/proc/sys/kernel/random/boot_id').read_bytes()).hexdigest(),
                        checks=dict.fromkeys(keys,'passed'),excluded=[] if upstream else ['workplace.searxng.real-search']):
                    raise RuntimeError('incomplete issued cycle')
            else:
                if operation=='returning-matrix-restore':
                    stage='enroll'
                    import mas_case as chat,ca_custody as c
                    from commission_reads import PROFILE_SQL
                    original=chat.preflight()
                    claims=c.SITE/'ca-claims';c.directory(claims)
                    if (editing or os.path.lexists(c.GRANTS) or len(list(claims.iterdir()))!=4 or
                        not all((claims/(k+'.'+suffix)).is_file() for k in ('prometheus.query-window','node-exporter.scrape-exporter') for suffix in ('actors','reads'))):
                        raise PermissionError()
                    sql=b"""BEGIN READ ONLY; SELECT u.id FROM public.user_entity u JOIN public.realm r ON u.realm_id=r.id
                       WHERE r.name='p0v3' AND r.enabled AND u.enabled AND NOT u.email_verified AND u.service_account_client_link IS NULL
                       AND u.username=:'name' AND u.id=:'id' AND (SELECT array_agg(type) FROM public.credential WHERE user_id=u.id)::text='{password}'
                       AND (SELECT array_agg(required_action ORDER BY required_action) FROM public.user_required_action WHERE user_id=u.id)::text='{CONFIGURE_TOTP,UPDATE_PASSWORD}'; ROLLBACK;"""
                    for name,subject in zip(chat.CAST.values(),original['subjects'],strict=True):
                        cmd=['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1','-U','postgres','-d','keycloak','-v','name='+name,'-v','id='+subject]
                        for query in (sql,PROFILE_SQL):
                            raw=sp.run(cmd,input=query,capture_output=True,check=True,timeout=12).stdout
                            if raw not in ((subject.encode()+b'\n',) if query==sql else (b't\n',) if name=='chatalice' else (b'f\n',b't\n')):raise PermissionError()
                    intent=dict(original,boot=c.BOOT.read_text().strip(),operation=operation,started=int(time.time()))
                    pending=claims/(operation+'.inflight');pin=c.publish(pending,intent,0o600)
                device=sibling_native.exercise(operation,mark,editing=editing)
                if operation=='returning-matrix-restore':
                    stage='witness'
                    linked=chat.bind()
                    if linked!=dict(original,mas=linked['mas']):raise PermissionError()
                if operation=='private-native':
                    from fresh import PLAN,RUN
                    from sibling_private import native_report
                    stage='witness'
                    native_report((RUN/'native.json').read_bytes(),PLAN.read_bytes(),operation)
                stage='teardown'
                sp.run(['systemctl','stop',*proxies],check=True,timeout=40)
            if operation in ('matrix-reboot','matrix-restore','returning-matrix-restore'):
                from sibling_device import reboot
                reboot(device,mark,ready,restore=operation!='matrix-reboot')
                if operation=='returning-matrix-restore':
                    stage='witness'
                    if linked!=chat.bind():raise PermissionError()
                    c.check_intent(pending,pin,intent)
                    c.publish(claims/(operation+'.verified'),dict(intent,mas=linked['mas'],deviceSha256=c.digest(device)),0o400)
                    c.check_intent(pending,pin,intent);pending.unlink();c.sync(claims)
                stage='teardown'
            ip('netns','delete','p0-ca')
        print('P0_CA_DEVELOPMENT finished' if editing else 'P0-SIBLING passed',flush=True)
        sys.exit(0)
    stage='handoff'
    if operation=='cycle':
        from lane_admission import cycle
        cycle(mark,ready)
        stage='teardown'
        ip('netns','delete','p0-ca')
        print('P0-SIBLING passed',flush=True)
        sys.exit(0)
    if operation=='installed-observe':
        sibling_inspection.observe(mark)
        print('P0-SIBLING passed',flush=True)
        sys.exit(0)
    pins=original.with_name('sibling-pins')
    if operation=='commission':
        with pins.open('xb') as output:
            sp.run(['tar','-xOf','/dev/vdc','read-pin.json'],stdout=output,check=True,timeout=10)
            output.flush();os.fsync(output.fileno())
    if operation=='inspect':
        from installed import transport
        from lane_read import check_client
        record=json.loads(pins.read_bytes())
        record['lane']=receipt(original,0).decode('ascii')
        data=json.loads(sp.check_output(['tar','-xOf','/dev/vdc','grant.json'],timeout=10))
        if set(data)!={'key','certificate','until'}:raise ValueError()
        data['binding']=record
        with transport(sibling=True),tempfile.TemporaryDirectory(dir='/dev/shm') as directory:
            check_client(Path(directory),data,mark)
        if int(time.time())>=data['until']:raise PermissionError()
        print('P0-SIBLING passed',flush=True)
        sys.exit(0)
    with tempfile.TemporaryDirectory(dir='/dev/shm') as directory:
        files=['known','caowner','capeer','excluded','excluded-cert.pub']
        if operation!='mfa':files+=['caowner-cert.pub','capeer-cert.pub']
        sp.run(['tar','-C',directory,'-xf','/dev/vdc',*files],check=True,timeout=10)
        if operation=='mfa':
            from lane_admission import commission
            commission(Path(directory),mark)
            operation='disposable'
        if installed:operation='commission'
        lane=Path(directory)/'lane.id'
        if operation in ('restart','revoked','cleared'):
            expected=receipt(original,0)
            lane.write_bytes(expected)
        elif os.path.lexists(original): raise PermissionError()
        stage='launch'
        result=launch([sys.executable,'-IB',HERE/'lane_peer.py',operation],env=dict(PW_SITE=directory,HOME=directory),
                      timeout=900,stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        phase=Path(directory)/'phase'
        if phase.is_file() and not phase.is_symlink() and phase.stat().st_size<=12:
            observed=phase.read_text()
            if observed in 'owner peer excluded mismatch shell create start running isolation other desktop reopen replace developer stop delete clean complete withdraw disconnect revoked unaffected parked limits separation issue models renew clear cleared'.split():
                stage=observed
        if result.returncode or stage!='complete': raise RuntimeError()
        if operation!='disposable':
            value=receipt(lane,pwd.getpwnam('p0-ca').pw_uid)
            if installed:
                stage='enroll'
                ip('-n','p0-ca','link','set',nic.name,'netns','1')
                ip('addr','replace','10.77.0.1/30','dev',nic.name)
                ip('link','set',nic.name,'up')
                sibling_inspection.enroll(value.decode('ascii'))
            elif operation in ('install','withdraw','commission','agent'):
                with original.open('xb') as record:
                    record.write(value);record.flush();os.fsync(record.fileno())
            elif value!=expected: raise RuntimeError()
            else: original.unlink()
    stage='teardown'
    ip('netns','delete','p0-ca')
except Exception as failure:
    if stage.startswith('fixture-'):
        # Only an installed code coordinate, never exception text, source,
        # local variables, request data, paths or a guest-supplied label.
        modules=('journey_core/sibling_native','journey_core/fresh','full_stack/shared_vm','full_stack/actions')
        known={'/opt/ca/qualification/'+name+'.py':i for i,name in enumerate(modules,1)}
        frame=failure.__traceback__;suffix=''
        while frame:
            index=known.get(frame.tb_frame.f_code.co_filename)
            if index and 0<frame.tb_lineno<=9999:suffix=f'-{index}-{frame.tb_lineno}'
            frame=frame.tb_next
        stage+=suffix
    print('P0-SIBLING failed '+stage,flush=True)
    sys.exit(1)
print('P0-SIBLING passed',flush=True)
PY
