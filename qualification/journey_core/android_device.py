"""Isolated, serialized blank AVD and stock certificate picker for disposable clients."""
from contextlib import contextmanager, ExitStack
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
from signed_android import IMAGE
from android_ui import Device
from journey_routes import DEVICE

# Transport scripts retain the same reviewed on-disk path.
HERE = Path(__file__).resolve().parents[1]/'journeys/seafile'


def install_ca(d, site, pin, name):
    filename = name+'-ca.crt'
    local=site/(name+'-ca.pem'); target='/sdcard/Download/'+filename
    if not local.is_file(): raise RuntimeError('site CA missing')
    for attempt in range(15):
        # Boot completion can precede emulated external storage and the Downloads directory.
        try:
            d.shell('mkdir','-p','/sdcard/Download')
            d.cmd('push',str(local),target)
            d.shell('am','broadcast','-a','android.intent.action.MEDIA_SCANNER_SCAN_FILE','-d','file://'+target)
            break
        except RuntimeError:
            if attempt==14: raise
            time.sleep(1)
    d.shell('am','force-stop','com.android.settings')
    d.shell('am','start','-n','com.android.settings/com.google.android.settings.security.SecurityAdvancedSettingsActivity')
    for control in ('Encryption & credentials','Install a certificate','CA certificate','INSTALL ANYWAY','lockPassword'):
        d.tap(control)
    d.type(pin); d.shell('input','keyevent',66)
    d.find('Show roots')
    if not any(n.get('text') == filename for n in d.nodes()):
        d.tap('Show roots'); d.tap('Downloads')
    d.tap(filename); d.find('CA certificate')
    d.shell('rm',target)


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
        deadline=time.monotonic()+900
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
def device(env, scratch, apk, suite='seafile', media_env=None, *, boot_timeout=150, stock_host=None, mark=lambda _:None):
    if (stock_host is not None) != (suite=='donetick-stock') or (stock_host is not None and not re.fullmatch(r'donetick-native\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',stock_host)):
        raise ValueError('invalid stock fixture hostname')
    if suite not in DEVICE and suite!='donetick-stock': raise ValueError('unknown device fixture')
    site = Path(env['PW_SITE']); sdk = Path(os.environ['ANDROID_HOME']).resolve(strict=True)
    with emulator_slot(), tempfile.TemporaryDirectory(prefix=suite+'-avd-',dir=scratch) as s, ExitStack() as stack:
        home=Path(s); avd=home/'.android/avd'
        # Distinguish each disposable AVD even for SDK coordination outside
        # the isolated network namespace. LiveKit's media launcher uses test.
        avd_name='test' if suite=='livekit' else 'p0-'+home.name.rsplit('-',1)[-1]
        data=avd/(avd_name+'.avd'); data.mkdir(parents=True)
        (avd/(avd_name+'.ini')).write_text(f'avd.ini.encoding=UTF-8\npath={data}\ntarget=android-34\n')
        (data/'config.ini').write_text(f'AvdId={avd_name}\n'+'abi.type=x86_64\nhw.cpu.arch=x86_64\nhw.cpu.ncore=4\nhw.ramSize=3072\nhw.lcd.width=720\nhw.lcd.height=1280\nhw.lcd.density=280\nhw.keyboard=yes\nhw.gpu.enabled=yes\ndisk.dataPartition.size=4G\ntag.id=google_apis\nimage.sysdir.1='+IMAGE+'\n')
        ordinary = env.get('PW_ORDINARY_HAIRPIN') == '1'
        if ordinary:
            if (env.get('PW_REAL_DOMAIN')!='yes' or env.get('PW_WEB_PORT')!='443' or env.get('PW_DOMAIN_CRL') or
                    env.get('PW_JOURNEY_SITE')!='disposable' or suite not in ('seafile-sso','mastodon-sso','element','jellyfin','homeassistant-sso','livekit')):
                raise ValueError('ordinary Android requires the disposable public SSO route')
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
        def shutdown():
            if ns.poll() is None:
                if d is not None:
                    try: d.cmd('emu','kill',timeout=4);ns.wait(timeout=15);return
                    except (RuntimeError,sp.TimeoutExpired): pass
                if ns.poll() is None:
                    os.killpg(ns.pid,signal.SIGTERM);ns.wait(timeout=15)
        stack.callback(shutdown)
        end=time.monotonic()+boot_timeout
        pid=wait_adb(home,ns,end)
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
        mark('emulator-settings')
        d.shell('input','keyevent',82);d.shell('settings','put','system','screen_off_timeout',1800000)
        if not ordinary:d.shell('settings','put','global','private_dns_mode','off')
        d.shell('svc','wifi','enable')
        authorities = {'seafile':('edge','seafile'), 'seafile-direct':('edge','seafile'), 'seafile-sso':('edge','seafile','identity'), 'ntfy':('edge',), 'element':('edge','identity'), 'element-direct':('edge',), 'livekit':('edge','identity'), 'homeassistant':('edge',), 'homeassistant-sso':('edge','identity'), 'jellyfin':('edge',), 'mastodon-direct':('edge',), 'mastodon-sso':('edge','identity'), 'donetick':('edge',), 'donetick-stock':()}
        chain= ('edge',) if suite=='livekit' and env.get('PW_LIVEKIT_MODE')=='direct' else authorities[suite]
        if env.get('PW_REAL_DOMAIN')!='yes':
            pin=str(100000+secrets.randbelow(900000)); d.shell('locksettings','set-pin',pin)
            for name in chain: install_ca(d,site,pin,name)
        else:
            # A stock-trust AVD never enters Settings to install a CA. Keep its
            # original swipe lock. Introducing a PIN here can leave the first
            # app launch hidden behind a lock that no trust setup will dismiss.
            d.shell('input','keyevent','KEYCODE_WAKEUP')
            d.shell('wm','dismiss-keyguard')
        mark('emulator-install')
        if b'Success' not in d.cmd('install',str(apk)): raise RuntimeError('stock APK installation failed')
        yield d
