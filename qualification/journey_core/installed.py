"""Opt-in installed operations. No user creation, initial password or mailbox access."""
from contextlib import ExitStack, contextmanager
import fcntl
import ipaddress
import json
import os
import re
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from fresh import GATEWAY, PLAN, Local, client_image, gateway_cases, launch, gateway_receipt, matches_receipt, resolve
from disposable_vm import install_site_trust
from gateway_grants import ACTORS, SITE, enroll, grant_for, unique
import decision_case
from decision_case import Console as guard
import assignment_read
import forgejo_read
import lane_read
import rss_case
import dashboard_case as dashboard
import workspace_case as workspace
import cache_restart
import home_case as house
import collaboration
import chore_case as chore
import desk_case as desk
import finance_case as finance
import social_case as social
import delivery_case as delivery
import board_case as board
import mas_case as chat
import handbook_case as handbook
import files_case as files
import media_case as media
import kopia_case as backup
import draft_case as draft
import transfer_case as transfer


DIRECT={assignment_read.KEY:assignment_read,forgejo_read.KEY:forgejo_read}
RESTRICTED={guard.KEY:guard,**DIRECT,**finance.LEDGERS,social.KEY:social,delivery.KEY:delivery,board.KEY:board,**dict.fromkeys(chat.CALLS,chat),chat.KEY:chat,handbook.KEY:handbook,**files.LIBRARIES,lane_read.KEY:lane_read,rss_case.KEY:rss_case,dashboard.KEY:dashboard,
            desk.KEY:desk,chore.KEY:chore,collaboration.KEY:collaboration,house.KEY:house,house.PHONE:house,media.KEY:media,media.PHONE:media,social.PHONE:social,chat.PHONE:chat,backup.KEY:backup,draft.KEY:draft,transfer.KEY:transfer,**dict.fromkeys(workspace.CAST,workspace),**dict.fromkeys(cache_restart.NETWORKS,cache_restart)}


@contextmanager
def operator_lock():
    # Enrollment and reconciliation share the coordinator's nonblocking lock.
    with open(os.open('/run/p0-ca.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield


def address(mail, *, assignment=False, forgejo=False):
    network,container = ('mail-data','mail') if mail else ('identity-web','caddy')
    if assignment: network='donetick-web'
    if forgejo: network='forgejo-web'
    command = ['podman','inspect','--type','container','--format',
               '{{(index .NetworkSettings.Networks "p0v3-vm-net-'+network+'").IPAddress}}','p0v3-vm-'+container]
    ip = ipaddress.IPv4Address(sp.check_output(command,timeout=10,text=True).strip())
    if ip not in ipaddress.IPv4Network('10.0.0.0/8'):
        raise PermissionError('unexpected private edge')
    return ip


@contextmanager
def transport(*, workplace=False, mail=False, assignment=False, fresh=False, sibling=False, forgejo=False, carrier=False, rtc=False):
    if rtc:
        from fresh import rtc_available
        if (any((workplace,mail,assignment,fresh,sibling,forgejo,carrier)) or not rtc_available() or
                any(Path('/sys/class/net').glob('*/device'))):raise PermissionError('isolated RTC required')
        def view(*args):return sp.check_output(['ip','-n','p0-ca-rtc',*args],timeout=4)
        devs=json.loads(view('-j','-4','addr','show'))
        if ({d['ifname']:[ip['local'] for ip in d['addr_info']] for d in devs}!=
            {'lo':['127.0.0.1'],'rtcpeer':['172.31.251.1']} or view('-4','route','show','table','all','default') or
            view('-6','route','show','table','all','default')):raise PermissionError('unexpected RTC network')
        sp.run(['systemctl','is-active','--quiet','p0-rtc-media.service'],check=True,timeout=5)
    if carrier and (workplace or mail or assignment or fresh or sibling or forgejo):
        raise PermissionError('isolated SSO carrier required')
    if forgejo and (sibling or workplace or mail or assignment or fresh):
        raise PermissionError('isolated Forgejo read required')
    if sibling and (workplace or mail or assignment or fresh):
        raise PermissionError('sibling inspection must be isolated')
    # Only the explicitly selected disposable Stalwart client needs mail.
    if mail and not workplace:
        raise PermissionError('no installed mail transport')
    if fresh and not assignment:
        raise PermissionError('not a disposable assignment setup')
    ns = 'p0-ca-peer' if workplace else 'p0-ca' if fresh else 'p0-ca-read'
    host = '10.77.0.1' if workplace else '127.0.0.1'
    if assignment and (mail or workplace):
        raise PermissionError('incompatible assignment transport')
    if sibling:endpoints={2222:lane_read.HOST}
    elif forgejo:endpoints={443:address(False,forgejo=True)}
    else:endpoints={443:address(False,assignment=True) if assignment else address(False)}
    if mail:
        endpoints.update(dict.fromkeys((2465,2993),address(True)))
    if rtc:ns='p0-ca-rtc'
    else:sp.run(['ip','netns','add',ns],check=True,timeout=10)
    try:
        sp.run(['ip','-n',ns,'link','set','lo','up'],check=True,timeout=10)
        if assignment or carrier:
            # A private carrier keeps the native browser out of offline mode.
            for args in (['link','add','private0','type','dummy'],['addr','add','192.0.2.1/32','dev','private0'],
                         ['link','set','private0','up']):
                sp.run(['ip','-n',ns,*args],check=True,timeout=10)
        if workplace:
            from lane_link import configure
            configure(ns,mail=mail)
        with ExitStack() as stack:
            for port,ip in endpoints.items():
                listen = f'{host}:{port}'
                proxy = stack.enter_context(sp.Popen(['ip','netns','exec',ns,'systemd-socket-activate','-l',listen,
                    'nsenter','--net=/proc/1/ns/net','/usr/lib/systemd/systemd-socket-proxyd',f'{ip}:{22 if sibling else port}'],
                    stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL))
                stack.callback(proxy.kill)
                for _ in range(30):
                    if proxy.poll() is not None:
                        raise RuntimeError('client transport exited')
                    if listen in sp.check_output(['ip','netns','exec',ns,'ss','-Hln4t'],text=True,timeout=3):
                        break
                    time.sleep(.1)
                else:
                    raise RuntimeError('client transport not ready')
            yield ns
    finally:
        if not rtc:sp.run(['ip','netns','del',ns],check=True,timeout=10)


def selected(key):
    if os.getuid()!=0 or key not in ACTORS or os.path.lexists('/usr/share/p0/domain.json'):
        raise PermissionError('not a private commissioned read')
    row,_ = gateway_cases(json.loads(PLAN.read_bytes())['functional'],key)
    return resolve(row,False)[1]


def commission(key,stream):
    # Owner-supplied, credential-free pin, never an instruction to create or
    # repair accounts. Serialize with the timer and controlled procedures.
    reader=RESTRICTED.get(key)
    if reader:
        if os.getuid()!=0: raise PermissionError('root enrollment required')
        if reader in (media,chat):reader.scope(key=key)
        elif reader in (workspace,cache_restart,house):reader.scope(key)
        else:reader.scope()
    else:
        selected(key)
    raw=stream.read(1025)
    if len(raw)>1024:
        raise PermissionError('oversized subject record')
    record=json.loads(raw,object_pairs_hook=unique)
    with operator_lock():
        if reader:
            if reader in (workspace,cache_restart,house,media) and record.get('journey')!=key:raise PermissionError('wrong operation')
            reader.enroll(record)
        else:
            enroll(key,record)


def reconcile(stream,key=decision_case.KEY):
    # Manual root invocation only. This is not a timer operation or a new
    # exercise permit. Never let it race the ordinary assessment.
    if os.getuid() or os.path.lexists('/usr/share/p0/domain.json'):
        raise PermissionError('private operator required')
    raw=stream.read(1025)
    if len(raw)>1024:raise PermissionError('oversized reconciliation approval')
    with operator_lock():
        if key==decision_case.KEY:return decision_case.reconcile(raw)
        from ca_custody import finish_read
        if key in RESTRICTED and key!=lane_read.KEY:observe=RESTRICTED[key].observe
        elif key==lane_read.KEY:observe=lane_read.link
        elif key in ACTORS:
            import gateway_grants
            selected(key)
            def observe(binding):gateway_grants.observe(binding,False)
        else:raise PermissionError('not a commissioned read')
        finish_read(key,json.loads(raw,object_pairs_hook=unique),observe)


def diagnostic_enabled(root,key):
    # Disposable restart observers may request a fixed label for just one
    # operation on this boot. This marker grants no enrollment or execution.
    from ca_custody import BOOT,directory,read_private
    request=root/'observe-stage'
    if os.path.lexists(request):
        directory(root)
        raw,_=read_private(request,256)
        return raw==BOOT.read_bytes()+key.encode('ascii')+b'\n'
    return (Path('/run/p0-ca-first-boot').is_file() and
            any((root/name).is_file() for name in ('operators','scoped','decisions','issue-observer')))


def run(key,assessment):
    if (key==decision_case.KEY)!=(assessment is None):
        raise PermissionError('expected a coordinator challenge for reads only')
    if os.getuid()!=0 or key not in (*ACTORS,decision_case.KEY,*RESTRICTED) or os.path.lexists('/usr/share/p0/domain.json'):
        raise PermissionError('not a private commissioned operation')
    # Record fixed phase names, never subprocess output or authentication data.
    from fresh import RUN
    diagnostic=diagnostic_enabled(RUN,key)
    def phase(name):
        if diagnostic:
            with tempfile.NamedTemporaryFile(dir=RUN,delete=False) as pending:
                pending.write(name.encode('ascii'))
            os.replace(pending.name,RUN/(key+'.phase'))
    phase('plan')
    if key==decision_case.KEY:
        decision_case.run(phase)
    elif key in cache_restart.NETWORKS:
        cache_restart.run(key,assessment)
    elif key==rss_case.KEY:
        rss_case.run(assessment)
    else:
        client_image()  # A missing image must not spend a login grant.
        if key in (house.PHONE,media.PHONE,social.PHONE,files.PHONE,chat.PHONE,chat.MOBILE):
            phone_household(phase,assessment,key)
        elif key==lane_read.KEY:
            lane_read.run(phase,assessment=assessment)
        elif key in DIRECT:
            direct_read(DIRECT[key],phase,assessment)
        elif key in RESTRICTED:
            local_receipt=(guard.KEY,chat.KEY,chat.CALL,draft.KEY,delivery.KEY,board.KEY,handbook.KEY,*files.LIBRARIES,chore.KEY)
            if key not in workspace.CAST:
                script_name='web.cjs' if key==chat.KEY else 'installed.cjs'
                if key==guard.KEY:script_name='sso.cjs'
                command=['node',HERE.parent/'journeys'/key.split('.')[0]/script_name,'returning']
                if key==chat.CALL:
                    from fresh import command as bound_command,APKS_DIR
                    command=bound_command(('livekit','web'),None,Path('/tmp'),APKS_DIR)
                if key not in (*local_receipt,collaboration.KEY):operation=RESTRICTED[key].operation(assessment)
            else:
                command=['node',HERE.parent/'journeys/jupyterhub/installed.cjs','returning',key]
                operation=workspace.operation(key,assessment)
            row,=[r for r in json.loads(PLAN.read_bytes())['functional'] if r['id']==key]
            case,spec=resolve(row,True)
            modes=return_modes(spec.settings,key=key,case=case)
            with read_home(phase,identity=True,journey=key,carrier=key==chore.KEY) as home:
                if key==chat.CALL:operation=chat.call_operation(assessment,home,Local.client_uid(None))
                elif key in local_receipt:operation=RESTRICTED[key].operation(assessment,home,Local.client_uid(None))
                if key==collaboration.KEY:operation=collaboration.operation(assessment,home)
                with operation as raw:
                    read_client(home,raw,phase,command,spec.seconds,(),case=case,modes=modes)
                    if key==backup.KEY:
                        file,expected='kopia-receipt-id',backup.audit()[0]
                    else:file,expected='observed',key
                    if not matches_receipt(home/file,(expected+'\n').encode(),uid=Local.client_uid(None)):
                        raise RuntimeError('missing application confirmation')
                    phase('postcondition')
                phase('cleanup')
        else:
            gateway_read(key,phase,assessment)
    if diagnostic: (RUN/(key+'.phase')).unlink()


@contextmanager
def read_home(phase,*,identity=False,browser=True,journey=None,**network):
    """Establish trust and transport before spending a returning grant."""
    phase('trust')
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        home=Path(tmp)
        if identity:shutil.copyfile(SITE/'inputs/identity-ca.pem',home/'identity-ca.pem')
        shutil.copyfile(SITE/'volumes/caddy-data/caddy/pki/authorities/local/root.crt',home/'edge-ca.pem')
        roots=('identity','edge') if identity else ('edge',)
        extras={draft.KEY:('sogo',),delivery.KEY:('sogo',),files.FILES:('seafile',),files.PHONE:('seafile',),
                files.OFFICE:('seafile','onlyoffice-office'),**{key:('finance-ingress',) for key in finance.LEDGERS}}
        for extra in extras.get(journey,()):
            if not (identity and browser):raise PermissionError('expected returning SSO browser')
            shutil.copyfile(SITE/f'inputs/{extra}-ca.pem',home/f'{extra}-ca.pem')
            roots+=(extra,)
        if browser:install_site_trust(home,roots)
        phase('transport')
        if journey in chat.CALLS:network['rtc']=True
        with transport(**network):
            phase('grant')
            yield home


def phone_client(phase,case,cmd,env,template,seconds):
    from actions import exit_step,timed_out_step
    phase('launch')
    try:
        launch(cmd,env=env,returning=True,template=template,check=True,timeout=seconds,
               stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    except (sp.CalledProcessError,sp.TimeoutExpired) as error:
        label=(exit_step(env,case,error.returncode) if isinstance(error,sp.CalledProcessError)
               else timed_out_step(env,case))
        if label:phase(label)
        raise
    phase('receipt')


@contextmanager
def phone_witness(home,record,uid,phase):
    # Verify the original devices before permitting logout; verified_read
    # independently checks zero again after teardown.
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    done=Event();stages=[]
    key=record['journey']
    marker=home/{chat.MOBILE:'chat-paired',chat.PHONE:'chat-paired',media.PHONE:'playback-paired',social.PHONE:'social-paired',files.PHONE:'files-paired'}[key]
    def observe():
        while not done.wait(.25):
            if not os.path.lexists(marker):continue
            if not matches_receipt(marker,(key+'\n').encode(),uid=uid):
                raise PermissionError('invalid device boundary')
            if key==media.PHONE:media.phone_devices(record,paired=True)
            elif key in (chat.PHONE,chat.MOBILE):
                stages.append('chat-paired');pair=chat.paired(record)
                with (home/'phone-device-id').open('xb') as f:
                    f.write(pair[1][3][0].encode('ascii'));os.fchmod(f.fileno(),0o444)
            elif key==files.PHONE:files.devices(True,record,stage=stages.append)
            else:
                token,app=social.phone_tokens(record,paired=True)
                # Public application ID only. Never pass a session or bearer token.
                with (home/'phone-app-id').open('xb') as f:
                    f.write(app.encode('ascii'));os.fchmod(f.fileno(),0o444)
            marker.unlink()
            if key in (chat.PHONE,chat.MOBILE):return pair
            return (token,app) if key==social.PHONE else True
        return False
    with ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(observe)
        try:yield
        finally:
            done.set()
            if future.exception() and stages:phase(stages[-1])
        pair=future.result()
        if not pair:raise PermissionError('no independent pairing witness')
        if key==social.PHONE:social.retired(record,*pair)
        if key in (chat.PHONE,chat.MOBILE):chat.retired(record,pair)


def phone_household(phase,assessment,key):
    import android_media
    from android_template import Template
    from fresh import APKS_DIR,available,command
    adapter,app,roster,mode={house.PHONE:(house,'homeassistant','home-phone','PW_HA_MODE'),
                             files.PHONE:(files.LIBRARIES[files.PHONE],'seafile','files-phone','PW_FILES_MODE'),
                             chat.MOBILE:(chat,'livekit','call-phone','PW_LIVEKIT_MODE'),
                             chat.PHONE:(chat,'element','chat-phone',None),
                             social.PHONE:(social,'mastodon','social-phone','PW_SOCIAL_MODE'),
                             media.PHONE:(media,'jellyfin','media-phone','PW_JELLYFIN_MODE')}[key]
    row,=[r for r in json.loads(PLAN.read_bytes())['functional'] if r['id']==key]
    case,spec=resolve(row,True)
    if (case!=(app,'stock-android') or spec.seconds!=1500 or
            return_modes(spec.settings)!=({mode:'sso'} if mode else {}) or any(Path('/sys/class/net').glob('*/device'))
            or list(SITE.glob('.ca-template-*')) or not android_media.DEVICE.exists()):
        raise PermissionError('not an isolated Android household')
    with ExitStack() as resources:
        phase('media-admission')
        resources.enter_context(android_media.mounted())
        if not android_media.ROOT.is_mount() or not available(case):
            raise PermissionError('missing Android runtime')
        phase('provision')
        template=Template(resources,full=True)
        template.provision(spec.suite,launch)
        home=resources.enter_context(read_home(phase,identity=True,journey=key))
        template.check(home)
        env=dict(HOME=str(home),PW_SITE=str(home),PW_WEB_PORT='443',PW_JOURNEY_SITE='scoped-arpa',
                 PW_CASE_ROSTER=roster,PW_FULL_FAILURE_STEP=app,**({mode:'sso'} if mode else {}))
        with (chat.phone_operation(assessment,key) if adapter is chat else adapter.phone_operation(assessment)) as raw:
            with (home/'grant.json').open('xb') as f:f.write(raw)
            with ExitStack() as witnesses:
                if key in (media.PHONE,social.PHONE,files.PHONE,chat.PHONE,chat.MOBILE):
                    witnesses.enter_context(phone_witness(home,json.loads(raw)['binding'],Local.client_uid(None),phase))
                phone_client(phase,case,command(case,spec,Path('/tmp'),APKS_DIR),env,template,spec.seconds)
            if key==chat.MOBILE and not matches_receipt(home/'call-room',chat.call_receipt(key),uid=Local.client_uid(None)):
                raise PermissionError('wrong phone call')
            if key==chat.PHONE and not matches_receipt(home/'conversation',chat.conversation(key),uid=Local.client_uid(None)):
                raise PermissionError('wrong phone conversation')
            if key==files.PHONE:
                g=json.loads(raw)
                if not matches_receipt(home/'library.id',adapter.verify(g['binding'],g['tag']),uid=Local.client_uid(None)):
                    raise PermissionError('wrong phone library IDs')
            if template.retired!=1 or not matches_receipt(home/'observed',(key+'\n').encode(),uid=Local.client_uid(None)):
                raise RuntimeError('incomplete phone operation')
            phase('cleanup')
            resources.close()  # No completion until the clone, master, mount and transport are gone.
            if android_media.ROOT.is_mount() or os.path.lexists(home) or os.path.lexists(template.master.parent):
                raise RuntimeError('phone resources still present')
            phase('postcondition')


FINANCE={'PW_FINANCE_MODE':'sso','PW_FINANCE_CONTROLS':'1'}
RETURN_SELECTORS={
    guard.KEY:(('crowdsec','web'),{}),
    chat.KEY:(('element','web'),{}),
    chat.CALL:(('livekit','web'),{'PW_LIVEKIT_MODE':'sso'}),
    board.KEY:(('planka','web'),{'PW_BOARD_MODE':'sso'}),
    social.KEY:(('mastodon','web'),{'PW_SOCIAL_MODE':'sso'}),
    'erpnext.create-customer':(('erpnext','web'),{'ERP_SUITE':'erpnext-sso'}),
    'firefly-iii.record-expense':(('firefly-iii','web'),FINANCE),
    'firefly-iii.import-once':(('firefly-iii','web-importer'),FINANCE),
    'mailserver.local-delivery':(('mailserver','web'),{'PW_SOGO_MODE':'sso','PW_SOGO_DELIVERY':'shared'}),
    files.FILES:(('seafile','web'),{'PW_FILES_MODE':'sso'}),
    files.OFFICE:(('onlyoffice','web'),{'PW_FILES_MODE':'sso'}),
    'sogo.save-draft':(('sogo','web'),{'PW_SOGO_MODE':'sso'}),
}


def return_modes(settings,*,key=None,case=None):
    # Preserve the registry's exact SSO resolver mode. Do not forward fresh
    # provisioning flags, mail access, an environment override or a URL.
    modes=dict(settings)
    if key in RETURN_SELECTORS:
        from catalog import case_roster
        from fresh import CUMULATIVE
        if len(modes)!=len(settings) or (case,modes)!=RETURN_SELECTORS[key]:
            raise PermissionError('wrong installed case or selector')
        modes['PW_CASE_ROSTER']=case_roster(case,**CUMULATIVE)
        if case in (('seafile','web'),('sogo','web')):
            modes['PW_SHARED_ISSUER_LOGOUT']='1'
        return modes
    if len(modes)!=len(settings) or any(not re.fullmatch(r'PW_[A-Z_]+_MODE',k) or v!='sso' for k,v in settings):
        raise PermissionError('invalid installed browser mode')
    return modes


def read_client(home,raw,phase,command,timeout,stages,*,case=None,modes=None):
    (home/'grant.json').write_bytes(raw)
    phase('launch')
    env=dict(HOME=str(home),PW_SITE=str(home),PW_WEB_PORT='443',PW_JOURNEY_SITE='scoped-arpa')
    if case:
        env.update(modes or {})
        env['PW_FULL_FAILURE_STEP']=case[0]
    try:
        launch(command,env=env,returning=True,check=True,timeout=timeout,
               stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    except (sp.CalledProcessError,sp.TimeoutExpired) as error:
        if case:
            from actions import timed_out_step
            label=timed_out_step(env,case)
            if label:phase(label)
        elif isinstance(error,sp.CalledProcessError):
            index=error.returncode-40
            if 0<=index<len(stages):phase(stages[index])
        raise
    phase('receipt')


def direct_read(reader,phase,assessment):
    if reader is assignment_read:
        command=['node',HERE/'assignment-client.cjs'];options={'assignment':True}
    elif reader is forgejo_read:
        command=[sys.executable,'-IB',HERE/'forgejo_reader.py'];options={'forgejo':True}
    else:raise PermissionError('unknown restricted reader')
    reader.scope()
    stages=('readeridentity','readerrequest','readerresponse','outsideridentity',
            'outsiderrequest','outsiderresponse') if reader is forgejo_read else ()
    with read_home(phase,browser=reader is assignment_read,**options) as home:
        with reader.grant_for(assessment=assessment) as raw:
            read_client(home,raw,phase,command,240,stages)
            if not matches_receipt(home/'observed',(reader.KEY+'\n').encode(),uid=Local.client_uid(None)):
                raise RuntimeError('missing restricted read receipt')
        phase('cleanup')


def gateway_read(key,phase,assessment):
    spec = selected(key)
    command=['node',HERE/'gateway-client.cjs','returning',key,*spec.args]
    stages=json.loads((HERE/'gateway-steps.json').read_bytes())
    with read_home(phase,identity=True) as home:
        with grant_for(key,assessment=assessment) as raw:
            read_client(home,raw,phase,command,spec.seconds,stages)
            gateway_receipt(home,key)
        phase('cleanup')


if __name__=='__main__':
    os.umask(0o077)
    try:
        if len(sys.argv)==3 and sys.argv[1]=='--enroll':
            commission(sys.argv[2],sys.stdin.buffer)
            print('enrolled',sys.argv[2])
        elif len(sys.argv)==3 and sys.argv[1]=='--finish-committed':
            reconcile(sys.stdin.buffer,sys.argv[2])
            print('finalized',sys.argv[2])
        elif len(sys.argv) in (2,3):
            key = sys.argv[1]
            run(key,sys.argv[2] if len(sys.argv)==3 else None)
            print('verified '+key+(' '+GATEWAY if key in ACTORS else ''))
        else:
            sys.exit(2)
    except Exception:
        sys.exit(1)
