"""Services-local execution on a new, NIC-free, disposable CA installation only."""
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'full_stack')]
import progress
import provider_guard
from actions import APKS, BOUND, action, client_label, command, exit_step, suites, timed_out_step
from signed_android import BROWSER_APK, IMAGE
from pair import CaseFailure, FixtureConflict
from failure_steps import step_case, issuer_failure
from catalog import CUMULATIVE
from journey_registry import JOURNEYS, TERMINAL, behavior, binding, required_cases
from shared_vm import Session, matches_receipt, observer, observer_credentials
from gateway_grants import ACTORS, CORPUS as CORPUS, IDENTITY

RUN = Path('/run/p0-ca-fresh')
PLAN = Path('/usr/share/p0/assurance.json')
CLIENTS = {'web','stock-android','web-importer','native'}
# Separately provisioned, read-only inputs. Never fetch an SDK or APK at runtime.
ANDROID = Path('/opt/p0-android')
SDK = ANDROID/'sdk'
APKS_DIR = ANDROID/'apks'


def available(case):
    app, client = case
    if app=='livekit' and not rtc_available():
        return False
    if client!='stock-android':
        return True
    if app not in APKS:
        # DoneTick stock needs its commissioned public leaf, not a private CA.
        return False
    return (Path('/dev/kvm').is_char_device() and (SDK/IMAGE/'system.img').is_file() and (SDK/BROWSER_APK).is_file()
            and (APKS_DIR/APKS[app]).is_file() and all(os.access(path,os.X_OK) for path in
                (SDK/'platform-tools/adb', SDK/'emulator/emulator', SDK/'build-tools/36.0.0/apksigner',
                 Path('/usr/bin/podman'),Path('/usr/sbin/ip'))) and CLIENT_ID.is_file())


def rtc_available():
    policy = Path('/run/p0-rtc-media/policy')
    return (policy.is_file() and policy.read_bytes()==b'v1 02:00:00:52:54:02 172.31.251.2/30\n'
            and Path('/sys/class/net/ca-sfu').exists())


def resolve(row, integrated):
    app = row['id'].split('.')[0]
    case = app, 'web' if row['client']=='native' else row['client']
    mode = row['auth']
    spec = binding(case, mode, integrated=integrated)
    if row != dict(behavior(case, mode=='direct', spec), auth=mode):
        raise ValueError('installed journey differs from driver')
    return case, spec


def client_home(env):
    # Only the dedicated unprivileged uid sees this case's tmpfs.
    home = Path(env['PW_SITE'])
    if (home.parent != Path('/dev/shm') or home.is_symlink() or not home.is_dir()
            or not re.fullmatch('[a-zA-Z0-9._-]{4,96}',home.name) or env.get('HOME')!=str(home)):
        raise ValueError('unexpected client directory')
    user = pwd.getpwnam('p0-ca')
    if not user.pw_uid or not user.pw_gid or user.pw_shell!='/usr/sbin/nologin':
        raise PermissionError('untrusted CA user')
    for path in [*home.rglob('*'), home]:
        os.chown(path, user.pw_uid, user.pw_gid, follow_symlinks=False)
    return home


CLIENT_ID = Path('/usr/share/p0/ca-client.id')


def client_image():
    pin = CLIENT_ID.read_text()
    if not re.fullmatch('[a-f0-9]{64}\n',pin):
        raise PermissionError('invalid CA client image')
    image = pin.strip()
    quiet = dict(stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    check = ['podman','image','exists',image]
    status = sp.run(check,timeout=provider_guard.bound(15),**quiet).returncode
    if status==1:
        sp.run(['podman','pull','--quiet','oci-archive:/usr/share/p0/ca-client.oci'],check=True,timeout=provider_guard.bound(180),**quiet)
        sp.run(check,check=True,timeout=provider_guard.bound(15),**quiet)
    elif status:
        raise RuntimeError('CA client store unavailable')
    return image


def chromium_profile(profile):
    # Chromium confines its zygote with chroot inside its own user namespace.
    # Podman's normal privileged/unprivileged split is decided *before* that
    # namespace exists. Keep the kernel capability check and all other filters;
    # the client never has CAP_SYS_CHROOT in the container's parent namespace.
    rules = profile['syscalls']
    split = [r for r in rules if 'chroot' in r['names']]
    if (profile['defaultAction']!='SCMP_ACT_ERRNO' or len(split)!=2 or
            any(r['names']!=['chroot'] or r.get('args') for r in split) or
            not any(r['action']=='SCMP_ACT_ALLOW' and r['includes']=={'caps':['CAP_SYS_CHROOT']} for r in split) or
            not any(r['action']=='SCMP_ACT_ERRNO' and r['excludes']=={'caps':['CAP_SYS_CHROOT']} for r in split)):
        raise PermissionError('unreviewed seccomp policy')
    return dict(profile,syscalls=[r for r in rules if r not in split]+[dict(names=['chroot'],action='SCMP_ACT_ALLOW')])


def browser_filter(stack):
    policy = chromium_profile(json.loads(Path('/usr/share/containers/seccomp.json').read_bytes()))
    temp = stack.enter_context(tempfile.NamedTemporaryFile(dir='/run',prefix='ca-filter-',mode='w'))
    json.dump(policy,temp)
    temp.flush()
    return '--security-opt=seccomp='+temp.name


def launch(cmd, *, env, timeout, returning=False, provision=None, template=None, driver=None, edit=None, **kwargs):
    from android_template import SETUP,TARGET
    home = client_home(env)
    allowed = {'PW_SITE','PW_WEB_PORT','PW_MAIL_PORT','PW_JOURNEY_SITE','PW_CASE_ROSTER',
               'PW_SHARED_ISSUER_LOGOUT','PW_FULL_FAILURE_STEP','PW_DRAFT_WITNESS',
               'PW_FINANCE_CONTROLS','PW_ISSUER_GENERATED','PW_SOGO_DELIVERY','ERP_SUITE','HOME'}
    fields = {k:v for k,v in env.items() if k in allowed or re.fullmatch('PW_[A-Z_]+_MODE',k)}
    namespace = 'p0-ca-read' if returning else 'p0-ca'
    if not returning:
        fields['PW_CA_FRESH'] = '1'
    flags = []
    search=[sys.executable,'-IB',HERE/'sibling_native.py','searxng']
    if cmd in (search,[*search,'integrated-cycle']):
        from search_case import COUNTERS,KEY,approved
        selected=KEY if cmd==search else b'workplace.integrated'
        if (returning or not approved() or not (home/'search-broker').is_socket() or
                (Path(os.environ['CREDENTIALS_DIRECTORY'])/'p0-ca-journey').read_bytes()!=selected):
            raise PermissionError('missing search witness authority')
        flags.append(f'--volume={COUNTERS.parent}:{COUNTERS.parent}:ro,nosuid,nodev,noexec')
    setup=cmd==['/usr/bin/python3','-IB',SETUP]
    bound=len(cmd)>4 and cmd[2]==BOUND
    clone=bound and cmd[4]=='stock-android'
    phone=setup or clone
    if setup!=(provision is not None) or clone!=(template is not None) or (setup and returning):
        raise PermissionError('invalid Android template authority')
    if returning and bound and cmd[3]=='livekit':
        if not rtc_available() or edit or driver:raise PermissionError('missing private RTC')
        namespace='p0-ca-rtc'
        if not clone:
            if (cmd!=[sys.executable,'-B',BOUND,'livekit','web','/tmp',str(APKS_DIR)] or
                    fields.get('PW_CASE_ROSTER')!='call-web' or fields.get('PW_LIVEKIT_MODE')!='sso'):
                raise PermissionError('unexpected RTC client')
            fields['PW_CA_RETURN_CALL']='livekit.peer-call'
    if clone and returning:
        import home_case as household
        import media_case as media
        import social_case as social
        import files_case as files
        import mas_case as chat
        app=cmd[3]
        choices={'jellyfin':('media-phone','PW_JELLYFIN_MODE',media.PHONE,media.admit),
                 'livekit':('call-phone','PW_LIVEKIT_MODE',chat.MOBILE,chat.phone_admit),
                 'element':('chat-phone',None,chat.PHONE,chat.phone_admit),
                 'seafile':('files-phone','PW_FILES_MODE',files.PHONE,files.LIBRARIES[files.PHONE].phone_admit),
                 'mastodon':('social-phone','PW_SOCIAL_MODE',social.PHONE,social.phone_admit),
                 'homeassistant':('home-phone','PW_HA_MODE',household.PHONE,None)}
        if app not in choices:raise PermissionError('unknown installed phone')
        roster,mode,key,verify=choices[app]
        expected=[sys.executable,'-B',BOUND,app,'stock-android','/tmp',str(APKS_DIR)]
        required=dict(PW_SITE=str(home),HOME=str(home),PW_WEB_PORT='443',PW_JOURNEY_SITE='scoped-arpa',
                      PW_CASE_ROSTER=roster,PW_FULL_FAILURE_STEP=app,**({mode:'sso'} if mode else {}))
        if cmd!=expected or env!=required or edit or driver or timeout!=1500:
            raise PermissionError('invalid installed Android request')
        if verify:household.check_phone_grant(home,template,key,verify)
        else:household.check_pairing(home,template)
        fields['PW_CA_RETURN_PHONE']=key
    if edit is not None:
        from development import DEVICE,READS,target
        source,dest=edit
        if (driver or returning or setup or not DEVICE.is_char_device() or source.parent.parent!=RUN or
                source.name!='client.cjs' or source.is_symlink() or source.stat().st_mode & 0o777 != 0o444):
            raise PermissionError('not a scoped development edit')
        if cmd[:3]==[sys.executable,'-IB',HERE/'sibling_native.py'] and len(cmd)==4:
            expected=target(cmd[3],'native',dest.name)
        else:
            folder=Path(os.environ['CREDENTIALS_DIRECTORY'])
            key=(folder/'p0-ca-journey').read_text()
            mode=(folder/'p0-ca-mode').read_text()
            expected=target(key,mode,dest.name)
            if clone and key.split('.')[0]!=cmd[3]:raise PermissionError('wrong Android peer')
            if cmd[:3]==['node',HERE/'gateway-client.cjs','returning']:
                if (mode!='sso' or key not in READS or cmd[3]!=key or
                        (folder/'p0-ca-edit').read_bytes()!=b'warm' or 'PW_MAIL_PORT' in fields):
                    raise PermissionError('not a development read')
                namespace='p0-ca-read'
                del fields['PW_CA_FRESH']
        if dest!=expected:raise PermissionError('unexpected development target')
        flags.append(f'--volume={source}:{dest}:ro,nosuid,nodev,noexec')
    if driver is not None:
        if not clone or driver!=(RUN/'dev-driver.py',JOURNEYS/cmd[3]/'p0_dev_driver.py'):
            raise PermissionError('development requires a scoped clone')
        flags.append(f'--volume={driver[0]}:{driver[1]}:ro,nosuid,nodev,noexec')
        fields['P0_DEV_DRIVER']='1'
    if edit or driver:
        source,dest=edit or driver
        fields['P0_DEV_FILE']=str(dest)
        fields['P0_DEV_SHA256']=hashlib.sha256(source.read_bytes()).hexdigest()
    if phone:
        fields.update(ANDROID_HOME=str(SDK))
        import grp
        flags += ['--group-add='+str(grp.getgrnam('kvm').gr_gid),'--device=/dev/kvm:/dev/kvm:rw',
                  f'--volume={ANDROID}:{ANDROID}:ro,nosuid,nodev']
    if bound:
        if clone:
            if len(cmd)!=7 or cmd[5]!='/tmp' or cmd[6]!=str(APKS_DIR):
                raise PermissionError('unexpected Android command')
            cmd = [*cmd[:5],str(TARGET),cmd[6]]
        cmd = [*cmd[:3],'--ca-'+env.get('P0_CA_AUTH','sso'),*cmd[3:]]
    import uuid
    name = 'p0-ca-'+uuid.uuid4().hex
    account = pwd.getpwnam('p0-ca')
    image = client_image()
    flags += ['--env='+key+'='+value for key,value in fields.items()]
    # Podman rejects --dns with network=none. Keep the setup namespace
    # loopback-only and mask the inherited resolver with an empty file.
    network=['--dns=none','--network=ns:/run/netns/'+namespace]
    if setup:
        resolver=home/'empty-resolver'
        resolver.touch(mode=0o444,exist_ok=False)
        network=['--network=none',f'--volume={resolver}:/etc/resolv.conf:ro,nosuid,nodev,noexec']
    args = ['podman','run','--rm','--pull=never','--name='+name,'--log-driver=none','--http-proxy=false',
            '--image-volume=ignore','--no-hosts',*network,
            '--cap-drop=all','--security-opt=no-new-privileges','--read-only','--umask=0077',
            '--shm-size=512m','--pids-limit=1024','--ulimit=core=0:0',
            f'--user={account.pw_uid}:{account.pw_gid}',f'--volume={home}:{home}:rw,nosuid,nodev,noexec',*flags]
    with ExitStack() as stack:
        if cmd[0]=='node' or phone or (len(cmd)>2 and cmd[2] in (BOUND,HERE/'lane_admission.py',HERE/'sibling_native.py')):
            args.append(browser_filter(stack))
        if phone:
            import shutil
            if shutil.disk_usage('/var/lib/p0').free < (8+18)*1024**3:
                raise RuntimeError('insufficient AVD scratch')
            if setup:
                scratch=provision
                os.chown(scratch,account.pw_uid,account.pw_gid)
            else:
                scratch=stack.enter_context(template.clone(home,account.pw_uid))
            args.append(f'--volume={scratch}:{TARGET}:rw,nosuid,nodev')
        mounts,pipes=stack.enter_context(progress.channels())
        args += [*mounts,image,'/usr/bin/python3','-IB',HERE/'client_entry.py',*cmd]
        try:
            return progress.run(args,pipes,**kwargs)
        except (sp.TimeoutExpired,KeyboardInterrupt,RuntimeError):
            sp.run(['podman','rm','--force','--ignore',name],check=True,timeout=20,
                   stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            raise


class HandoffSteps:
    """Single-use case boundary; no proof credit for diagnostic transitions."""
    def __init__(self,name):
        self.key=int.from_bytes(hashlib.sha256(name.encode('ascii')).digest()[:7],'big')
        self.current=0

    def advance(self,number):
        if self.current<0 or number!=self.current+1 or number>6:
            raise RuntimeError('invalid handoff transition')
        self.current=number
        progress.event(9,self.key,6,number,0,0)

    def fail(self):
        if self.current>=0:
            progress.event(9,self.key,7,self.current,0,0)
            self.current=-1


class Local(Session):
    origin_profile = 'scoped-arpa'
    steps=None

    @contextmanager
    def handoff(self,*args,**kwargs):
        flow=self.steps
        if flow is None:
            with super().handoff(*args,**kwargs) as env:yield env
            return
        try:
            flow.advance(1)
            with super().handoff(*args,**kwargs) as env:
                flow.advance(2)
                yield env
                flow.advance(5)
            flow.advance(6)
        except BaseException:
            flow.fail()
            raise
        finally:self.steps=None

    def provision_phone(self,suite):
        if self.avd.master is not None:return
        try:
            self.avd.provision(suite,launch)
            # Fresh observer event only. The installed protocol permits one
            # exact verification line and does not consume provisioning events.
            print('CA Android template ready',flush=True)
        except sp.CalledProcessError as exc:
            fallback={119:'template-entry',125:'template-runtime'}.get(exc.returncode,'template-start')
            raise CaseFailure('client-exit',getattr(exc,'avd_stage',fallback)) from None
        except sp.TimeoutExpired:
            raise CaseFailure('client-timeout') from None

    def execute_client(self, cmd, *, env, warm=False, **kwargs):
        flow=self.steps
        if flow is not None:flow.advance(3)
        result=self._execute_client(cmd,env=env,warm=warm,**kwargs)
        if flow is not None:flow.advance(4)
        return result

    def _execute_client(self, cmd, *, env, warm=False, **kwargs):
        # Both scoped and cumulative handoffs use the same two-actor driver.
        # A successful Node exit alone cannot certify a gateway witness.
        key = next((key for key in METRICS if cmd[:2]==['node',JOURNEYS/key.split('.')[0]/'web.cjs']),None)
        if warm and (not key or not kwargs.get('edit')):raise PermissionError('no reusable client')
        if key:
            cmd = ['node',HERE/'gateway-client.cjs','development' if warm else 'fresh',key,*cmd[2:]]
            case = (key.split('.')[0],'web')
            def diagnostic(boundary):
                # An untrusted breadcrumb is never a witness or an exit diagnosis.
                step = timed_out_step(env,case) or 'unobserved'
                print('CA gateway boundary:',boundary,step,file=sys.stderr,flush=True)
        forgejo=cmd[:2]==['node',JOURNEYS/'forgejo/web.cjs']
        if forgejo:
            import forgejo_case
            original=forgejo_case.prepare(Path(env['PW_SITE']),env['PW_FORGEJO_MODE'])
        try:
            if len(cmd)>4 and cmd[2]==BOUND and cmd[4]=='stock-android':
                if self.avd.master is None:raise RuntimeError('unprovisioned Android client')
                kwargs['template']=self.avd
            result = launch(cmd,env=env,**kwargs)
        except sp.TimeoutExpired:
            if key:diagnostic('timeout')
            raise
        except sp.CalledProcessError as exc:
            # Optional client breadcrumb only. Never infer an outcome from it.
            issuer=client_label(env,'issuer-failure')
            if issuer_failure(issuer):print('CA issuer boundary:',issuer,file=sys.stderr,flush=True)
            # An OCI runtime exit code is not proof of why the client failed.
            # Keep only a bounded range, never command arguments or output.
            code = exc.returncode
            group = ('generic' if code==1 else 'unit-range' if 200<=code<=255 else
                     'signal-range' if code<0 or 129<=code<=159 else 'other')
            print('CA client exit:',group,file=sys.stderr,flush=True)
            if key:diagnostic('exit')
            raise
        if key:
            try:gateway_receipt(Path(env['PW_SITE']),key)
            except (RuntimeError,OSError):
                diagnostic('invalid-receipt')
                raise
            self.gateway_witnesses.add(key)
        elif forgejo:
            forgejo_case.verify(original)
        elif cmd[:2]==['node',JOURNEYS/'donetick/web.cjs']:
            from task_case import verify
            verify(Path(env['PW_SITE']),self.client_uid())
        return result

    def line(self, until, *, boot=False):
        frame = super().line(provider_guard.bound(until),boot=boot)
        if match:=re.fullmatch(rb'FAILED line ([1-9][0-9]{0,3})',frame):
            print('CA fixture line:',int(match[1]),flush=True)
        return frame

    def client_uid(self):
        # Receipt custody belongs to the isolated browser, not the root observer.
        uid = pwd.getpwnam('p0-ca').pw_uid
        if uid == 0:
            raise PermissionError('invalid browser owner')
        return uid

    def __init__(self, channel):
        super().__init__(channel, '/dev/shm', 443, 2993)
        self.actors = CUMULATIVE
        self.terminal = True
        self.gateway_witnesses = set()
        self.terminal_open = False
        self.rtc = rtc_available()

    @contextmanager
    def terminal_transport(self):
        if self.terminal_open or any(Path('/sys/class/net').glob('*/device')):
            raise PermissionError('terminal isolation required')
        self.terminal_open = True
        if self.rtc:
            sp.run(['ip','link','del','ca-sfu'],check=True)
        links = sp.check_output(['ip','-n','p0-ca','-o','link','show']).splitlines()
        if len(links)!=1 or b': lo: ' not in links[0]:
            raise PermissionError('unexpected terminal network')
        yield
        if any(Path('/sys/class/net').glob('*/device')):
            raise RuntimeError('terminal isolation lost')


@contextmanager
def channel(script, credentials, *, terminal_only=False):
    if terminal_only and (script!=RUN/'operators' or credentials.get('p0-qbt-bridge')!=(HERE/'terminal_local.py').read_bytes()):
        raise PermissionError('terminal-only commissioning requires the fixed local bridge')
    with tempfile.TemporaryDirectory(dir=RUN) as private:
        for name, data in credentials.items():
            (Path(private)/name).write_bytes(data)
        parent, child = socket.socketpair()
        with parent, child:
            env = dict(os.environ, CREDENTIALS_DIRECTORY=private, P0_CA_TRANSPORT='local')
            env.pop('P0_LINKED_OBSERVER',None)
            if provider_guard.bound(1) is None:env['P0_LINKED_OBSERVER']='1'
            # A terminal-only selection skipped every earlier handoff. There
            # is no pw-caddy or pw-mail service from a previous browser case.
            env.pop('P0_CA_QBT_SCOPED',None)
            if terminal_only:env['P0_CA_QBT_SCOPED']='1'
            proc = sp.Popen(['/bin/bash','-c','exec 3<&0; exec /bin/bash "$1" </dev/null','ca',script],
                            stdin=child, stdout=sp.DEVNULL, stderr=sp.DEVNULL,env=env,start_new_session=True)
            child.close()
            try:
                session = Local(parent)
                from android_template import Template
                with ExitStack() as lifetime:
                    session.avd=Template(lifetime,full=script==RUN/'shared')
                    yield session
                if session.line(time.monotonic()+30)!=b'FULL-COMPLETE' or proc.wait(provider_guard.bound(10)):
                    raise RuntimeError('observer incomplete')
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()


def transfer(spec,*,edit=None):
    direct = spec.suite=='qbt-direct'
    if spec.suite not in ('qbt-terminal','qbt-direct'):
        raise ValueError('unknown transfer fixture')
    directory = JOURNEYS/'qbittorrent'
    credentials = {'p0-qbt-bridge':(HERE/'terminal_local.py').read_bytes(),
                   'p0-qbt-browser':(directory/'native-guest.py').read_bytes()}
    script = RUN/'transfer'
    script.write_text('''set -eu
printf 'FULL-CASE 0\\n' >&3
read -r decision <&3
[[ $decision == run ]]
P0_CA_QBT_SCOPED=1 /bin/bash "'''+str(directory/'guest.sh')+'" '+('qbt-direct' if direct else 'qbt-sso')+'''
printf 'FULL-END 0 ok\\nFULL-COMPLETE\\n' >&3
''')
    with channel(script,credentials) as session, session.terminal_transport():
        with session.handoff(0,spec.suite,scoped=True) as env:
            env['PW_JOURNEY_SITE'] = session.origin_profile
            cmd = [sys.executable,'-IB',directory/spec.script] if direct else ['node',directory/spec.script]
            try:
                launch(cmd,env=env,timeout=spec.seconds,check=True,edit=edit,
                       stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            finally:
                session.ack(b'done\n')


RESTARTS = {'provider.memcached':['isolation','ephemeral-restart-contract'],
            'provider.valkey':['acl-denial','durable-data','queue-lifecycle','persistence-policy']}
GATEWAY = 'provider.keycloak-auth-gateway'
METRICS = ('prometheus.query-window','node-exporter.scrape-exporter')


def gateway_cases(inventory, request):
    key = METRICS[0] if request==GATEWAY else request
    consumer, = [row for row in inventory if row['id']==key]
    provider, = [row for row in inventory if row['id']==GATEWAY]
    effects = ['enroll','login','logout'] if key==IDENTITY else ['query']
    if (key not in ACTORS or consumer.get('auth')!='sso' or consumer.get('effects')!=effects or
            provider!=dict(id=GATEWAY,client='provider',witnesses=['callback','cookie-scope','independent-logout'])):
        raise ValueError('not the reviewed gateway and read contracts')
    return consumer, provider


def gateway_receipt(home,key):
    if key not in ACTORS or not matches_receipt(home/'observed',f'{key}\n{GATEWAY}\n'.encode(),
                                                uid=pwd.getpwnam('p0-ca').pw_uid):
        raise RuntimeError('missing query or gateway witness')


def scoped_script(spec):
    script = RUN/'scoped'
    # The media selection uses the Matrix actors; the guest has no separate
    # LiveKit roster. Keep the actual product driver and RTC network unchanged.
    args = {'livekit':'element','livekit-sso':'element','livekit-direct':'element-direct'}.get(spec.suite,spec.suite)
    script.write_text('''set -eu
printf 'FULL-CASE 0\\n' >&3
read -r decision <&3
[[ $decision == run ]]
if /bin/bash "'''+str(HERE/'guest.sh')+'" '+args+'''; then
    printf 'FULL-END 0 ok\\nFULL-COMPLETE\\n' >&3
else
    printf 'FULL-END 0 failed\\n' >&3
    exit 1
fi
''')
    return script


def scoped(row,*,driver=None,edit=None,warm=False):
    case, spec = resolve(row, False)
    if spec.suite=='decisions':
        sp.run(['systemctl','is-active','--quiet','p0v3-vm-guard.service'],check=True)
        from decision_case import exercise
        exercise(spec.seconds)
        return
    if case==TERMINAL:
        return transfer(spec,edit=edit)
    if not (spec.script.endswith('.cjs') or case[1]=='stock-android') or not available(case):
        raise ValueError('specialized transport required')
    script = scoped_script(spec)
    credentials, _ = observer_credentials({case:spec.suite}, False, False)
    with channel(script, credentials) as session:
        if case[1]=='stock-android':session.provision_phone(spec.suite)
        with session.handoff(0,spec.suite,scoped=True) as env:
            env.update(spec.settings)
            env.update(PW_JOURNEY_SITE=session.origin_profile, P0_CA_AUTH=row['auth'])
            if step_case(case):
                env['PW_FULL_FAILURE_STEP'] = case[0]
            cmd = command(case,spec,Path('/tmp'),APKS_DIR)
            try:
                session.execute_client(cmd,env=env,timeout=spec.seconds,check=True,driver=driver,edit=edit,warm=warm,
                                       stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
                if row['id'] in METRICS and row['id'] not in session.gateway_witnesses:
                    raise RuntimeError('gateway driver was not invoked')
                if warm:
                    from development import read_grant,repeat
                    grant=read_grant(Path(env['PW_SITE']),session.client_uid())
            except sp.CalledProcessError as exc:
                raise CaseFailure('client-exit',exit_step(env,case,exc.returncode)) from None
            except sp.TimeoutExpired:
                raise CaseFailure('client-timeout') from None
    if warm:
        # Wait for the complete handoff, including removal of the first home
        # and fixture teardown, before accepting another public procedure.
        repeat(grant,row['id'],spec,RUN,launch,gateway_receipt)


def integrated(rows, record, *, gateway):
    cases = [resolve(row, True)[0] for row in rows]
    if tuple(cases)!=tuple(required_cases(True)):
        raise ValueError('not the complete ordered installation')
    gateway_steps=progress.Sequence(METRICS,lambda *_:None)
    fixtures = suites(True)
    credentials, _ = observer_credentials(fixtures, True, False)
    credentials['p0-qbt-bridge'] = (HERE/'terminal_local.py').read_bytes()
    script = RUN/'shared'
    observer(script, fixtures, **CUMULATIVE)
    with channel(script,credentials) as session:
        session.ready()
        master=None
        for index,(case,row) in enumerate(zip(cases,rows)):
            if not available(case):
                session.advance(index,False)
                record(row,'unavailable')
                continue
            record(row,'running')
            if case[1]=='stock-android':
                # No FULL-CASE acknowledgment has been sent on setup failure.
                # Abort rather than shifting the remaining guest handoffs.
                if master is None:master=session.avd
                if session.avd is not master:raise RuntimeError('replaced Android template')
                before=master.retired
                try:session.provision_phone(fixtures[case])
                except CaseFailure:
                    record(row,'failed')
                    raise
            try:
                if isinstance(session,Local):session.steps=HandoffSteps(row['id'])
                action(session,case,Path('/tmp'),APKS_DIR)
            except FixtureConflict:
                record(row,'blocked')
            except CaseFailure as exc:
                record(row,'failed')
                if not session.usable or exc.args[0] not in ('client-exit','client-timeout'):
                    raise
                print('CA fresh case failed:',*exc.args,file=sys.stderr,flush=True)
            else:
                if case[1]=='stock-android':
                    if session.avd is not master or master.retired!=before+1:
                        raise RuntimeError('missing independent Android clone cleanup')
                    print('CA Android clone retired',flush=True)
                if row['id'] in METRICS:
                    if row['id'] not in session.gateway_witnesses:
                        raise RuntimeError('missing cumulative gateway receipt')
                    # Emit only after the independent, application-specific
                    # receipt was accepted. Two identical gateway lines are
                    # not evidence of two distinct journeys.
                    def key(name):
                        return int.from_bytes(hashlib.sha256(name.encode('ascii')).digest()[:7],'big')
                    # A failed first witness may not be replaced by the second.
                    # Keep collecting the application result, not a substitute receipt.
                    if row['id']==gateway_steps.names[gateway_steps.index]:
                        with gateway_steps.step(row['id']):
                            progress.event(9,key(GATEWAY),5,key(row['id']),0,0)
                            record(gateway,'passed')
                record(row,'passed')


def controlled(args):
    # Both adapters take the ordinary CA lock, check their deployed contract
    # and refuse reuse. Neither is reachable from the hourly service.
    if args==['provider.caddy','reload']:
        import caddy_case
        caddy_case.run()
    elif len(args)==2 and args[0]=='provider.openbao' and args[1] in ('initial','returning'):
        import openbao_restore
        with socket.socket(fileno=3) as owner:
            openbao_restore.run(args[1],owner)
    else:
        raise PermissionError('unknown controlled operation')
    print('CA controlled observation',*args,flush=True)
    return 0


def main():
    os.umask(0o077)
    if sys.argv[1:2]==['--controlled']:
        return controlled(sys.argv[2:])
    with open(os.open('/run/p0-ca.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return run()


def run():
    with ExitStack() as stack:
        return execute(stack)


def execute(stack):
    request = sys.argv[1]
    if request.startswith('workplace.') or request in ('provider.matrix-authentication-service','provider.synapse'):
        raise PermissionError('independent sibling required')
    if (os.getuid()!=0 or any(Path('/sys/class/net').glob('*/device')) or
            Path('/usr/share/p0/domain.json').exists() or
            Path(os.environ['CREDENTIALS_DIRECTORY'],'p0-ca-disposable').read_bytes()!=b'fresh-v1'):
        raise PermissionError('requires controlled fresh boot')
    sp.run(['systemctl','is-active','--quiet','p0-appliance.service'],check=True)
    if Path('/run/p0-ca-first-boot').read_bytes()!=Path('/var/lib/p0/site-id').read_bytes():
        raise PermissionError('not a fresh installation')
    raw = PLAN.read_bytes()
    inventory = json.loads(raw)['functional']
    rows = [row for row in inventory if row['client'] in CLIENTS and 'auth' in row]
    from rss_case import PROVIDER as rss, CONTRACT as rss_contract
    restart = request in RESTARTS
    if request==rss:
        rows = [r for r in inventory if r['id']==rss]
        if rows!=[rss_contract]: raise PermissionError('unselected RSS publisher')
    elif restart:
        selected, = [r for r in inventory if r['id']==request]
        if (selected!=dict(id=request,client='provider',witnesses=RESTARTS[request]) or
                (request=='provider.valkey' and not any(r['id'].startswith('seafile.') and r['auth']=='direct' for r in rows)) or
                Path(os.environ['CREDENTIALS_DIRECTORY'],'p0-ca-disruptive').read_bytes()!=request.encode('ascii')):
            raise PermissionError('unapproved cache restart')
        rows = [selected]
    elif request in (*METRICS,GATEWAY):
        row, provider = gateway_cases(inventory,request)
        rows = [row,provider]
    elif request in ('returning-metrics','returning-corpus','returning-services','returning-dashboard','returning-workers','returning-editors','returning-home','returning-playback','returning-household','returning-backup','returning-terminal','returning-draft'):
        from commission_reads import commission
        RUN.mkdir(mode=0o700)
        (RUN/'claimed').touch(exist_ok=False)
        if not Path('/run/netns/p0-ca').exists():
            sp.run(['/bin/bash',HERE/'ca-lan.sh'],check=True,timeout=30)
        return commission(inventory,request)
    elif request!='integrated':
        row, = [r for r in rows if r['id']==request]
        rows = [row]
    else:
        _, provider = gateway_cases(inventory,GATEWAY)
    RUN.mkdir(mode=0o700)
    (RUN/'claimed').touch(exist_ok=False)
    if any(r['client']=='stock-android' for r in rows):
        from android_media import mounted
        stack.enter_context(mounted())
    dev=Path(os.environ['CREDENTIALS_DIRECTORY'],'p0-ca-dev-driver')
    driver=None
    if dev.exists():
        from android_media import stage_driver
        if len(rows)!=1 or rows[0]['id']!=request or rows[0]['client']!='stock-android':
            raise PermissionError('not a scoped development case')
        driver=stage_driver(request,dev.read_bytes(),RUN)
    edit=dev.with_name('p0-ca-edit')
    patch={}
    if edit.exists():
        from development import READS, request as update
        kind=edit.read_bytes()
        if (driver or kind not in (b'edit',b'warm') or request!=rows[0]['id'] or 'auth' not in rows[0] or
                (kind==b'warm' and (request not in READS or rows[0]['auth']!='sso'))):
            raise PermissionError('invalid development request')
        patch=stack.enter_context(update(request,rows[0]['auth'],RUN))
        patch['warm']=kind==b'warm'
    elif driver:patch=dict(driver=driver)
    report = dict(mode='development' if patch else 'fresh',planSha256=hashlib.sha256(raw).hexdigest(),
                  checks={r['id']:'blocked' for r in rows},complete=False)
    if request=='integrated':
        report['checks'][GATEWAY] = 'blocked'
    def publish():
        tmp = RUN/'pending'
        tmp.write_text(json.dumps(report,sort_keys=True)+'\n')
        tmp.replace(RUN/'report.json')
    def record(row, status):
        report['checks'][row['id']] = status
        publish()
        if request=='integrated':
            if row['id']!=GATEWAY:
                # Stable allowlisted contract ID, independent of plan ordering.
                index=int.from_bytes(hashlib.sha256(row['id'].encode('ascii')).digest()[:7],'big')
                code=('running','passed','failed','blocked','unavailable').index(status)
                progress.event(9,index,code,0,0,0)
            print('P0_CA_CASE',row['id'],status,flush=True)
    publish()
    try:
        if not restart and request!=rss and not Path('/run/netns/p0-ca').exists():
            carrier = ['chore'] if request=='donetick.complete-task' and rows[0]['auth']=='direct' else []
            sp.run(['/bin/bash',HERE/'ca-lan.sh',*carrier],check=True,timeout=provider_guard.bound(30))
        if request==rss:
            from rss_case import exercise
            record(rss_contract,'running')
            exercise()
            record(rss_contract,'passed')
        elif restart:
            if request=='provider.valkey':
                from valkey_case import exercise
            else:
                from cache_case import exercise
            record(selected,'running')
            exercise()
            record(selected,'passed')
        elif request=='integrated':
            integrated(rows,record,gateway=provider)
        elif not available(resolve(row,False)[0]):
            record(row,'unavailable')
        else:
            for item in rows: record(item,'running')
            scoped(row,**patch)
            for item in rows: record(item,'observed' if patch else 'passed')
        report['complete'] = not patch and bool(rows) and set(report['checks'].values())=={'passed'}
    finally:
        for key,status in report['checks'].items():
            if status=='running': report['checks'][key]='failed'
        publish()
    if patch:return int(set(report['checks'].values())!={'observed'})
    return int(not report['complete'])


if __name__=='__main__':
    try:
        sys.exit(main())
    except CaseFailure as exc:
        print('CA fresh case failed:',*exc.args,file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        # Never serialize fixture paths, subprocess output or raw browser failures.
        print('CA fresh execution failed:',type(exc).__name__,file=sys.stderr)
        sys.exit(2)
