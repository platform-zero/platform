"""Isolated cold AVD clones; only provisioning and legacy standalone runs install trust."""
from contextlib import contextmanager, ExitStack, nullcontext
import fcntl
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess as sp
import sys
import tempfile
import time
import re
import progress
from signed_android import DOCUMENTS, IMAGE, install_browser, verify_runtime
from android_ui import Device, initialize_chrome, matches, tap_node
from journey_routes import DEVICE

# Transport scripts retain the same reviewed on-disk path.
HERE = Path(__file__).resolve().parents[1]/'journeys/seafile'


def install_ca(d, site, pin, name, *, mark=lambda _:None):
    filename = name+'-ca.crt'
    local=site/(name+'-ca.pem'); target='/sdcard/Download/'+filename
    mark('trust-source')
    if not local.is_file(): raise RuntimeError('site CA missing')
    for attempt in range(15):
        # Boot completion can precede emulated external storage and the Downloads directory.
        try:
            mark('trust-storage')
            d.shell('mkdir','-p','/sdcard/Download')
            mark('trust-copy')
            d.cmd('push',str(local),target)
            mark('trust-index')
            d.shell('am','broadcast','-a','android.intent.action.MEDIA_SCANNER_SCAN_FILE','-d','file://'+target)
            break
        except RuntimeError:
            if attempt==14: raise
            time.sleep(1)
    # The API 34 AOSP Settings APK exports its advanced security dashboard.
    # Start that exact activity, not the device-dependent Safety Center tile.
    # The system warning, PIN confirmation and file picker remain mandatory.
    mark('trust-security')
    settings='com.android.settings'
    d.shell('am','force-stop',settings)
    status=d.shell('am','start','-W','-a','com.android.settings.security.SECURITY_ADVANCED_SETTINGS',
                   '-n',settings+'/.Settings$SecurityAdvancedSettings')
    if b'Status: ok' not in status.splitlines():raise RuntimeError('AOSP security dashboard unavailable')
    for control,phase in (('Encryption & credentials','trust-credentials'),('Install a certificate','trust-install'),
                          ('CA certificate','trust-ca'),('INSTALL ANYWAY','trust-confirm')):
        mark(phase)
        tap_node(d,d.find(control,package=settings),settings)
    # Settings can delegate device credential confirmation to SystemUI.
    # Bind the package and full resource ID together across both trees.
    mark('trust-pin')
    fields={'com.android.settings:id/password_entry':settings,
            'com.android.systemui:id/lockPassword':'com.android.systemui'}
    def prompt():
        deadline=progress.horizon(16)
        while True:
            nodes=d.nodes()
            candidates=[n for n in nodes if n.get('resource-id') in fields]
            if candidates:
                if len(candidates)!=1:raise RuntimeError('ambiguous credential prompt')
                return candidates[0]
            if time.monotonic()>=deadline:
                owners={n.get('package') for n in nodes}
                mark('trust-systemui' if 'com.android.systemui' in owners else
                     'trust-settings' if settings in owners else 'trust-picker' if DOCUMENTS in owners else 'trust-other')
                raise RuntimeError('missing credential prompt')
    field=prompt();key=field.get('resource-id')
    mark('trust-field')
    tap_node(d,field,fields[key])
    mark('trust-focus')
    focus=prompt()
    if (focus.get('resource-id')!=key or focus.get('package')!=fields[key] or focus.get('enabled')!='true'
            or focus.get('focused')!='true' or focus.get('password')!='true'):
        raise RuntimeError('unexpected certificate PIN prompt')
    d.type(pin); d.shell('input','keyevent',66)
    mark('trust-documents')
    end=progress.horizon(16)
    while time.monotonic()<end:
        tree=d.nodes()
        roots=matches(tree,DOCUMENTS,'Show roots')
        if not roots:continue
        files=matches(tree,DOCUMENTS,filename)
        if len(roots)!=1 or len(files)>1:raise RuntimeError('ambiguous certificate picker')
        if not files:
            tap_node(d,roots[0],DOCUMENTS)
            tap_node(d,d.find('Downloads',package=DOCUMENTS),DOCUMENTS)
        mark('trust-file')
        tap_node(d,files[0] if files else d.find(filename,package=DOCUMENTS),DOCUMENTS)
        break
    else:raise RuntimeError('missing document picker')
    mark('trust-return')
    d.find('CA certificate',package=settings)
    d.shell('rm',target)


def trusted(d,site,names):
    # Match the actual site subjects in the USER tab after a cold boot. The
    # coordinator separately pins the certificate bytes, not merely these names.
    import ssl
    subjects=set()
    for name in names:
        cert=ssl._ssl._test_decode_cert(str(site/(name+'-ca.pem')))
        cn,=[v for group in cert['subject'] for k,v in group if k=='commonName']
        subjects.add(cn)
    if not subjects or len(subjects)!=len(names):raise RuntimeError('ambiguous site authorities')
    app='com.android.settings'
    status=d.shell('am','start','-W','-a',app+'.TRUSTED_CREDENTIALS_USER','-p',app)
    if b'Status: ok' not in status.splitlines():raise RuntimeError('user trust unavailable')
    deadline=progress.horizon(20)
    while True:
        labels={n.get('text') for n in d.nodes() if n.get('package')==app and
                n.get('resource-id') in (app+':id/trusted_credential_subject_primary',app+':id/trusted_credential_subject_secondary')}
        if subjects<=labels:break
        if time.monotonic()>=deadline:raise RuntimeError('missing installed site authority')
    d.shell('am','force-stop',app)


class EmulatorShutdown:
    """One ADB stop request; never retry on an uncertain acknowledgement."""
    def __init__(self, launcher):
        self.launcher=launcher
        self.sent=False

    def clean(self, device):
        if self.sent:raise RuntimeError('duplicate template stop')
        self.sent=True
        device.cmd('emu','kill',timeout=10)
        if self.launcher.wait(timeout=progress.bound(45))!=0:
            raise RuntimeError('unclean template stop')

    def cleanup(self, device):
        ns=self.launcher
        if ns.poll() is not None:return
        if device is not None and not self.sent:
            self.sent=True
            try:
                device.cmd('emu','kill',timeout=4)
                ns.wait(timeout=15);return
            except (RuntimeError,sp.TimeoutExpired,OSError):pass
        # Emergency disposal of our private session is not a clean cut.
        if ns.poll() is None:
            try:os.killpg(ns.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:ns.wait(timeout=15)
            except sp.TimeoutExpired:
                try:os.killpg(ns.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                ns.wait()


def stop(p):
    if p.poll() is None:
        p.terminate()
        try: p.wait(timeout=10)
        except sp.TimeoutExpired: p.kill();p.wait()


@contextmanager
def emulator_slot():
    # Some emulator builds still allocate host/SDK sockets outside an AVD's
    # network namespace. Serialize our disposable emulators, not host ADB.
    directory=Path.home()/'.local/state/p0-qualification'
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(directory/'android.lock',os.O_CREAT|os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)!=0o600:
            raise RuntimeError('invalid private emulator lock')
        deadline=progress.horizon(900)
        while True:
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
            except BlockingIOError:
                if time.monotonic()>=deadline:raise RuntimeError('disposable emulator slot is busy')
                time.sleep(1)
        yield
    finally:
        os.close(fd)


def prepare_adb_marker(home):
    # A default ACL on scratch can override the launcher's umask. Reserve
    # the empty file with an explicit mode; only the launcher writes its PID.
    (home/'ns.pid').touch(mode=0o600, exist_ok=False)


def wait_adb(home, launcher, deadline):
    # All three launchers publish their own PID after starting private ADB.
    # Never run an adb client against a partially initialized server or use a
    # file-provided process ID as an arbitrary nsenter target.
    while time.monotonic()<deadline and launcher.poll() is None:
        try:
            fd=os.open(home/'ns.pid',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        except FileNotFoundError:
            value=b''
        except OSError as exc:
            raise RuntimeError('unsafe private ADB marker') from exc
        else:
            try:
                meta=os.fstat(fd)
                if (not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.getuid() or meta.st_nlink!=1 or
                        stat.S_IMODE(meta.st_mode)!=0o600 or meta.st_size>32):
                    raise RuntimeError('unsafe private ADB marker')
                value=os.read(fd,32)
            finally:
                os.close(fd)
        if value:
            if value!=f'{launcher.pid}\n'.encode() or launcher.poll() is not None:
                raise RuntimeError('unexpected private ADB launcher')
            return str(launcher.pid)
        time.sleep(.2)
    raise RuntimeError('private ADB launcher not ready')


@contextmanager
def device(*args,**kwargs):
    with _device(*args,**kwargs) as value:
        if value is None:yield None
        else:
            with progress.operation('phone'):yield value


@contextmanager
def _device(env, scratch, apk, suite='seafile', media_env=None, *, boot_timeout=150, stock_host=None, mark=lambda _:None, provision=()):
    if (stock_host is not None) != (suite=='donetick-stock') or (stock_host is not None and not re.fullmatch(r'donetick-native\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',stock_host)):
        raise ValueError('invalid stock fixture hostname')
    if suite not in DEVICE and suite!='donetick-stock': raise ValueError('unknown device fixture')
    site = Path(env['PW_SITE']); sdk = Path(os.environ['ANDROID_HOME']).resolve(strict=True)
    local=env.get('PW_CA_FRESH')=='1'
    if 'PW_CA_RETURN_PHONE' in env:
        binding=(suite,env['PW_CA_RETURN_PHONE'],env.get('PW_CASE_ROSTER'),env.get('PW_HA_MODE'),env.get('PW_JELLYFIN_MODE'),env.get('PW_SOCIAL_MODE'),env.get('PW_FILES_MODE'))
        if env.get('PW_LIVEKIT_MODE')!=('sso' if suite=='livekit' else None):raise PermissionError('wrong call selector')
        if (local or provision or binding not in (('homeassistant-sso','homeassistant.phone-trigger','home-phone','sso',None,None,None),
                                                 ('livekit','livekit.phone-call','call-phone',None,None,None,None),
                                                 ('element','element.phone-reply','chat-phone',None,None,None,None),
                                                 ('mastodon-sso','mastodon.phone-mention','social-phone',None,None,'sso',None),
                                                 ('seafile-sso','seafile.phone-transfer','files-phone',None,None,None,'sso'),
                                                 ('jellyfin','jellyfin.phone-play','media-phone',None,'sso',None,None)) or 'PW_MAIL_PORT' in env
                or env.get('PW_JOURNEY_SITE')!='scoped-arpa' or env.get('PW_WEB_PORT')!='443'):
            raise PermissionError('unexpected installed Android mode')
        local=True
    clone=local and not provision
    if local and (Path(scratch)!=Path('/run/p0-ca-avd') or env.get('PW_REAL_DOMAIN')=='yes' or
                  bool(provision)!=(apk is None)):
        raise PermissionError('unexpected fresh Android mode')
    if provision and not local:raise PermissionError('template requires isolated Services client')
    # Preserve the same in-container absolute paths for emulator disk references.
    directory=nullcontext(str(Path(scratch)/'base')) if local else tempfile.TemporaryDirectory(prefix=suite+'-avd-',dir=scratch)
    with emulator_slot(), directory as s, ExitStack() as stack:
        home=Path(s); avd=home/'.android/avd'
        avd_name='p0-template' if local else 'test' if suite=='livekit' else 'p0-'+home.name.rsplit('-',1)[-1]
        data=avd/(avd_name+'.avd')
        if clone:
            if not (data/'userdata-qemu.img').is_file():raise RuntimeError('missing cold clone')
        else:data.mkdir(parents=True)
        (avd/(avd_name+'.ini')).write_text(f'avd.ini.encoding=UTF-8\npath={data}\ntarget=android-34\n')
        (data/'config.ini').write_text(f'AvdId={avd_name}\n'+'abi.type=x86_64\nhw.cpu.arch=x86_64\nhw.cpu.ncore=4\nhw.ramSize=3072\nhw.lcd.width=720\nhw.lcd.height=1280\nhw.lcd.density=280\nhw.keyboard=yes\nhw.gpu.enabled=yes\ndisk.dataPartition.size=4G\ntag.id=default\nimage.sysdir.1='+IMAGE+'\n')
        ordinary = env.get('PW_ORDINARY_HAIRPIN') == '1'
        if ordinary:
            if (env.get('PW_REAL_DOMAIN')!='yes' or env.get('PW_WEB_PORT')!='443' or env.get('PW_DOMAIN_CRL') or
                    env.get('PW_JOURNEY_SITE')!='disposable' or suite not in ('seafile-sso','mastodon-sso','element','jellyfin','homeassistant-sso','livekit')):
                raise ValueError('ordinary Android requires the disposable public SSO route')
        elif suite=='livekit' and local:
            # Both fresh and explicitly admitted returning calls have the
            # Services listener and the namespace's DNS redirect to 1053.
            if env.get('PW_WEB_PORT')!='443' or env.get('PW_REAL_DOMAIN')=='yes' or not Path('/run/.containerenv').is_file():
                raise PermissionError('private Services RTC namespace required')
            # RTC must share the restricted UDP link. Its existing HTTPS
            # listener already reaches the edge; do not bind it a second time.
            wire='services'
        else:
            wire=site/'android.sock'; host=sp.Popen([sys.executable,HERE/'android_wire.py','host',wire,env['PW_WEB_PORT']]);stack.callback(stop,host)
        childenv={'PATH':os.environ['PATH'],'HOME':s,'ANDROID_HOME':str(sdk),'ANDROID_SDK_ROOT':str(sdk),'ANDROID_EMULATOR_HOME':str(avd.parent),'ANDROID_AVD_HOME':str(avd),'TMPDIR':s,'P0_AVD_NAME':avd_name}
        childenv['PW_JOURNEY_SITE']=env.get('PW_JOURNEY_SITE','disposable')
        if suite in ('element','livekit','donetick-stock') and env.get('PW_REAL_DOMAIN')=='yes' and (crl:=env.get('PW_DOMAIN_CRL')):
            if suite=='donetick-stock' and (stock_host!='donetick-native.datamancy.net' or Path(crl)!=site/'issuer-crl.json'):
                raise ValueError('unexpected direct Android revocation source')
            childenv['P0_ANDROID_CRL']=crl
        if ordinary:
            if suite=='livekit':childenv.update(media_env or {})
            cmd=['sh',HERE/'android-hairpin.sh',suite]
        elif suite=='livekit':
            # The emulator's user-mode NIC reaches the same isolated tap as Chromium.
            # No UDP proxy, backend route, host DNS, or SDP rewriting.
            childenv.update(media_env or {})
            cmd=['sh',HERE.parent/'livekit/android-lan.sh',HERE,wire]
        else:
            cmd=['unshare','-Urn','sh',HERE/'android-namespace.sh',HERE,wire,suite,*([stock_host] if stock_host else [])]
        # Keep launcher diagnostics ephemeral. On boot failure emit a bounded category only.
        observe_boot = suite in ('livekit', 'jellyfin', 'donetick', 'donetick-stock', 'homeassistant', 'homeassistant-sso', 'mastodon-direct', 'mastodon-sso')
        startup=stack.enter_context(tempfile.TemporaryFile()) if observe_boot else sp.DEVNULL
        mark('emulator-adb')
        prepare_adb_marker(home)
        ns=sp.Popen(cmd,env=childenv,stdout=startup,stderr=startup,start_new_session=True)
        d=None
        shutdown=EmulatorShutdown(ns)
        stack.callback(lambda:shutdown.cleanup(d))
        progress.signal_operation('emulator','begin')
        end=progress.horizon(boot_timeout)
        pid=wait_adb(home,ns,end)
        progress.verified('emulator','adb')
        mark('emulator-boot')
        prefix=[] if ordinary or suite=='livekit' else ['nsenter','--preserve-credentials','-t',pid,'-U','-n']
        d=Device([*prefix,'env','-i','PATH='+os.environ['PATH'],'HOME='+s])
        while time.monotonic()<end and ns.poll() is None:
            try:
                if d.shell('getprop','sys.boot_completed').strip()==b'1': break
            except RuntimeError: pass
            time.sleep(1)
        else:
            if ns.poll() is not None:mark('emulator-exited')
            category='no boot completion'
            if observe_boot:
                startup.seek(0); bootlog=startup.read(262144).lower()
                for text in ('multiple emulators with the same avd','another emulator instance','port is already in use','address already in use','not enough disk space','insufficient space','no space left','unknown option','invalid audio','unknown audio','audio backend','permission denied','already in use','cannot be used','unknown camera','invalid camera','panic:','failed to initialize'):
                    if text.encode() in bootlog:category=text;break
                if 'already in use' in category:
                    # Print only a fixed component name, never a socket path or the SDK line.
                    collisions = b'\n'.join(line for line in bootlog.splitlines() if b'already in use' in line)
                    for key, component in ((b'dnsmasq', 'dns'), (b'android_wire.py', 'tls edge'),
                                           (b'8554', 'media controller'), (b'5037', 'adb server'),
                                           (b'5554', 'emulator console'), (b'5555', 'emulator adb')):
                        if key in collisions:
                            category += ': ' + component
                            break
            raise RuntimeError('emulator failed to boot in isolated namespace: '+category)
        progress.verified('emulator','boot')
        mark('emulator-browser')
        if clone:verify_runtime(d)
        else:install_browser(d,sdk,mark=mark)
        progress.verified('emulator','packages')
        mark('emulator-settings')
        d.shell('input','keyevent',82);d.shell('settings','put','system','screen_off_timeout',1800000)
        if not ordinary:d.shell('settings','put','global','private_dns_mode','off')
        d.shell('svc','wifi','enable')
        authorities = {'seafile':('edge','seafile'), 'seafile-direct':('edge','seafile'), 'seafile-sso':('edge','seafile','identity'), 'ntfy':('edge',), 'element':('edge','identity'), 'element-direct':('edge',), 'livekit':('edge','identity'), 'homeassistant':('edge',), 'homeassistant-sso':('edge','identity'), 'jellyfin':('edge',), 'mastodon-direct':('edge',), 'mastodon-sso':('edge','identity'), 'donetick':('edge',), 'donetick-stock':()}
        chain= ('edge',) if suite=='livekit' and env.get('PW_LIVEKIT_MODE')=='direct' else authorities[suite]
        if provision:initialize_chrome(d,mark=mark)
        if clone:
            d.shell('input','keyevent','KEYCODE_WAKEUP')
            d.shell('wm','dismiss-keyguard')
            mark('template-readback')
            trusted(d,site,chain)
        elif env.get('PW_REAL_DOMAIN')!='yes':
            pin=str(100000+secrets.randbelow(900000)); d.shell('locksettings','set-pin',pin)
            mark('emulator-trust')
            for name in provision or chain: install_ca(d,site,pin,name,mark=mark)
            if provision:
                # No PIN or authenticated application state is carried into a journey.
                mark('template-lock')
                if b'Lock credential cleared' not in d.shell('locksettings','clear','--old',pin):
                    raise RuntimeError('template screen lock not cleared')
                mark('template-trust')
                trusted(d,site,provision)
                mark('template-stop')
                d.shell('sync')
                shutdown.clean(d)
                mark('template-clean')
                for child in home.iterdir():
                    if child.name!='.android':
                        import shutil
                        if child.is_dir() and not child.is_symlink():shutil.rmtree(child)
                        else:child.unlink()
                progress.signal_operation('emulator','end')
                yield None
                return
        else:
            # A stock-trust AVD never enters Settings to install a CA. Keep its
            # original swipe lock. Introducing a PIN here can leave the first
            # app launch hidden behind a lock that no trust setup will dismiss.
            d.shell('input','keyevent','KEYCODE_WAKEUP')
            d.shell('wm','dismiss-keyguard')
        mark('emulator-install')
        if b'Success' not in d.cmd('install',str(apk)): raise RuntimeError('stock APK installation failed')
        progress.verified('emulator','installed')
        progress.signal_operation('emulator','end')
        yield d
