#!/usr/bin/env python3
"""Fresh stock SeaDroid + Chromium paired journey. Uses the same VM fixture as the standalone web test."""
import argparse
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import signal
import stat
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit
import re
from vm import fixture, HERE
from device_ui import Device
from seadroid import install_ca, login, upload, PKG, SERVER

# Digest published in haiwen/seadroid GitHub release v4.0.14, asset seafile_4.0.14.apk.
APK = 'fe3964b19ea4b5539bb82af04f3d763a971c5c6f1f3eeb676d11aecb9999d63c'
SIGNER = '6e89bba340fc15a65e63ed5e03d9f1dc8b0c8bf46b4ee38495964d1012642d28'
IMAGE = 'system-images/android-34/google_apis/x86_64/'


def check_apk(apk,sdk):
    if hashlib.sha256(apk.read_bytes()).hexdigest()!=APK: raise ValueError('unexpected SeaDroid release digest')
    tool = sdk/'build-tools/36.0.0/apksigner'
    sig = sp.check_output([tool,'verify','--print-certs',apk], text=True)
    if re.findall(r'^Signer #\d+ certificate SHA-256 digest: (\w+)$',sig,re.M)!=[SIGNER]: raise ValueError('unexpected APK signer')
    if not (sdk/IMAGE/'system.img').is_file(): raise ValueError('missing compatible Android image')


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


@contextmanager
def device(env, scratch, apk, suite='seafile', media_env=None, *, boot_timeout=150, stock_host=None):
    if (stock_host is not None) != (suite=='donetick-stock') or (stock_host is not None and not re.fullmatch(r'donetick-native\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',stock_host)):
        raise ValueError('invalid stock fixture hostname')
    if suite not in ('seafile','seafile-direct','seafile-sso','ntfy','element','element-direct','livekit','homeassistant','homeassistant-sso','jellyfin','mastodon-direct','mastodon-sso','donetick','donetick-stock'): raise ValueError('unknown device fixture')
    site = Path(env['PW_SITE']); sdk = Path(os.environ['ANDROID_HOME']).resolve(strict=True)
    with emulator_slot(), tempfile.TemporaryDirectory(prefix=suite+'-avd-',dir=scratch) as s, ExitStack() as stack:
        home=Path(s); avd=home/'.android/avd'
        # Distinguish each disposable AVD even for SDK coordination outside
        # the isolated network namespace. LiveKit's media launcher uses test.
        avd_name='test' if suite=='livekit' else 'p0-'+home.name.rsplit('-',1)[-1]
        data=avd/(avd_name+'.avd'); data.mkdir(parents=True)
        (avd/(avd_name+'.ini')).write_text(f'avd.ini.encoding=UTF-8\npath={data}\ntarget=android-34\n')
        (data/'config.ini').write_text(f'AvdId={avd_name}\n'+'abi.type=x86_64\nhw.cpu.arch=x86_64\nhw.cpu.ncore=4\nhw.ramSize=3072\nhw.lcd.width=720\nhw.lcd.height=1280\nhw.lcd.density=280\nhw.keyboard=yes\nhw.gpu.enabled=yes\ndisk.dataPartition.size=4G\ntag.id=google_apis\nimage.sysdir.1='+IMAGE+'\n')
        wire=site/'android.sock'; host=sp.Popen([sys.executable,HERE/'android_wire.py','host',wire,env['PW_WEB_PORT']]);stack.callback(stop,host)
        childenv={'PATH':os.environ['PATH'],'HOME':s,'ANDROID_HOME':str(sdk),'ANDROID_SDK_ROOT':str(sdk),'ANDROID_EMULATOR_HOME':str(avd.parent),'ANDROID_AVD_HOME':str(avd),'TMPDIR':s,'P0_AVD_NAME':avd_name}
        if suite=='livekit':
            # The emulator's user-mode NIC reaches the same isolated tap as Chromium.
            # No UDP proxy, backend route, host DNS, or SDP rewriting.
            childenv.update(media_env or {})
            cmd=['sh',HERE.parent/'livekit/android-lan.sh',HERE,wire]
        else:
            cmd=['unshare','-Urn','sh',HERE/'android-namespace.sh',HERE,wire,suite,*([stock_host] if stock_host else [])]
        # Keep launcher diagnostics ephemeral. On boot failure emit a bounded category only.
        observe_boot = suite in ('livekit', 'jellyfin', 'donetick', 'donetick-stock', 'homeassistant', 'homeassistant-sso', 'mastodon-direct', 'mastodon-sso')
        startup=stack.enter_context(tempfile.TemporaryFile()) if observe_boot else sp.DEVNULL
        ns=sp.Popen(cmd,env=childenv,stdout=startup,stderr=startup,start_new_session=True)
        def shutdown():
            if ns.poll() is None:
                try: d.cmd('emu','kill',timeout=4);ns.wait(timeout=15)
                except (RuntimeError,sp.TimeoutExpired,NameError):
                    os.killpg(ns.pid,signal.SIGTERM);ns.wait(timeout=15)
        stack.callback(shutdown)
        end=time.monotonic()+boot_timeout
        while not (home/'ns.pid').exists() and time.monotonic()<end and ns.poll() is None: time.sleep(.2)
        pid=(home/'ns.pid').read_text().strip()
        prefix=[] if suite=='livekit' else ['nsenter','--preserve-credentials','-t',pid,'-U','-n']
        d=Device([*prefix,'env','-i','PATH='+os.environ['PATH'],'HOME='+s])
        while time.monotonic()<end and ns.poll() is None:
            try:
                if d.shell('getprop','sys.boot_completed').strip()==b'1': break
            except RuntimeError: pass
            time.sleep(1)
        else:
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
        d.shell('input','keyevent',82);d.shell('settings','put','system','screen_off_timeout',1800000)
        d.shell('settings','put','global','private_dns_mode','off'); d.shell('svc','wifi','enable')
        pin=str(100000+secrets.randbelow(900000)); d.shell('locksettings','set-pin',pin)
        authorities = {'seafile':('edge','seafile'), 'seafile-direct':('edge','seafile'), 'seafile-sso':('edge','seafile','identity'), 'ntfy':('edge',), 'element':('edge','identity'), 'element-direct':('edge',), 'livekit':('edge','identity'), 'homeassistant':('edge',), 'homeassistant-sso':('edge','identity'), 'jellyfin':('edge',), 'mastodon-direct':('edge',), 'mastodon-sso':('edge','identity'), 'donetick':('edge',), 'donetick-stock':()}
        chain= ('edge',) if suite=='livekit' and env.get('PW_LIVEKIT_MODE')=='direct' else authorities[suite]
        for name in chain: install_ca(d,site,pin,name)
        if b'Success' not in d.cmd('install',str(apk)): raise RuntimeError('stock APK installation failed')
        yield d


def transferred(d, name):
    # SeaDroid's external media cache is readable without root. No app DB or session token is read.
    paths=d.shell('find','/sdcard/Android/media/'+PKG,'-type','f','-name',name).decode().splitlines()
    if not paths: return None
    if len(paths)!=1 or not paths[0].endswith('/'+name): raise RuntimeError('ambiguous downloaded file')
    digest, filename = d.shell('sha256sum',paths[0]).decode().rstrip('\n').split('  ',1)
    if filename!=paths[0] or not re.fullmatch(r'[0-9a-f]{64}',digest): raise RuntimeError('invalid device readback')
    return digest


def refused_request(d,name,server=SERVER):
    # Passive observation only. Never print the raw app log, headers, ticket URLs or account data.
    pid=d.shell('pidof',PKG).decode().strip()
    logs=d.cmd('logcat','-d','--pid='+pid,'-s','SLog:I').decode(errors='replace')
    for code,url in re.findall(r'<-- (403) (https://[^\s\]]+)',logs):
        u=urlsplit(url)
        if u.netloc==server and re.fullmatch(r'/api2/repos/[0-9a-f-]+/file/(detail/)?',u.path) and parse_qs(u.query).get('p')==['/'+name]: return int(code)
    raise RuntimeError('no file-specific server refusal for the uncached item')


def sso_login(d, env, role):
    d.shell('pm','clear',PKG)
    d.shell('pm','clear','com.android.chrome')
    d.shell('am','start','-n',PKG+'/.ui.SplashActivity')
    for key in ('Add Account','Single Sign-On','server_edit_text'): d.tap(key)
    d.shell('input','keyevent','KEYCODE_MOVE_END')
    # Stock edit field already supplies https:// in the pinned version.
    node=d.find('server_edit_text')
    d.type('files.p0.home.arpa' if node.get('text')=='https://' else 'https://files.p0.home.arpa')
    d.shell('input','keyevent',4); d.tap('next_btn')
    end=time.monotonic()+65
    while time.monotonic()<end:
        nodes=d.nodes()
        controls={n.get('text','') for n in nodes}
        if choice:=next((s for s in ('Use without an account','Continue without an account','No thanks','Not now') if s in controls),None):
            d.tap(choice);continue
        if any(n.get('package')=='com.android.chrome' for n in nodes):
            if any('connection is not private' in value.casefold() for value in controls): raise RuntimeError('Chrome refused the Files certificate')
            break
        time.sleep(.3)
    else: raise RuntimeError('SeaDroid did not start stock Chrome (visible native SSO: '+str('Single Sign-On' in controls)+')')
    port=int(d.cmd('forward','tcp:0','localabstract:chrome_devtools_remote'))
    try:
        sp.run([*d.adb[:d.adb.index('env')],'node',HERE/'phone-sso.cjs',str(port),role],env=env,check=True,timeout=175)
    finally: d.cmd('forward','--remove','tcp:'+str(port))
    # Android's Overview toggle resumes the previous activity, not a new
    # SplashActivity (which rebuilds the task and can discard the pending poll).
    d.shell('input','keyevent','KEYCODE_APP_SWITCH')
    time.sleep(.35)
    d.shell('input','keyevent','KEYCODE_APP_SWITCH')
    until=time.monotonic()+70
    while time.monotonic()<until:
        nodes=d.nodes()
        if any(n.get('resource-id','').endswith('/permission_allow_button') for n in nodes): d.tap('permission_allow_button')
        if any(n.get('resource-id','').endswith('/tabs_library') for n in nodes): return
        time.sleep(.5)
    visible={n.get('package') for n in nodes}
    known={'Single Sign-On','Add Account','Continue','Cancel','Loading','Use without an account'}
    print('SeaDroid return',{'native':PKG in visible,'chrome':'com.android.chrome' in visible,
          'controls':sorted({n.get('text') for n in nodes}&known)},flush=True)
    pid=d.shell('pidof',PKG).decode().strip()
    if re.fullmatch(r'[1-9][0-9]*',pid):
        trace=d.cmd('logcat','-d','--pid='+pid,'-s','SLog:I').decode(errors='replace')
        codes=sorted(set(re.findall(r'<-- ([1-5][0-9]{2}) https://files\.p0\.home\.arpa/api2/client-sso-link/',trace)))
        acct=sorted(set(re.findall(r'<-- ([1-5][0-9]{2}) https://files\.p0\.home\.arpa/api2/account/info/',trace)))
        print('SeaDroid poll and account status categories',codes,acct,flush=True)
    raise RuntimeError('stock SeaDroid did not finish its native SSO poll')


def paired(env,scratch,apk,suite='seafile'):
    site=Path(env['PW_SITE']); started=time.monotonic()
    server=SERVER if suite=='seafile' else 'files.p0.home.arpa'
    with device(env,scratch,apk,suite,boot_timeout=210) as d:
        def enter(role):
            if suite=='seafile-sso': sso_login(d,env,role)
            else: login(d,site,role,server)
        web=sp.Popen(['node',HERE/'paired-web.cjs'],env=env,stdin=sp.PIPE,stdout=sp.PIPE,text=True)
        def ask(action):
            web.stdin.write(json.dumps({'action':action})+'\n');web.stdin.flush()
            if not select.select([web.stdout],[],[],150)[0]: raise RuntimeError('browser timed out at '+action)
            line=web.stdout.readline()
            if not line: raise RuntimeError('browser failed at '+action)
            return json.loads(line)
        try:
            data=ask('prepare'); print('Web writer shared two private libraries',flush=True)
            enter('outsider')
            for _ in range(8):
                labels={n.get('text') for n in d.nodes()}
                if data['down'] in labels or data['up'] in labels: raise RuntimeError('outsider sees a private library')
                if 'You have no libraries yet' in labels or 'My Own Libraries' in labels: break
            else: raise RuntimeError('outsider listing did not load')
            ask('outsider')
            enter('reader');d.tap(data['down']);d.find(data['file']);d.tap('More options')
            if d.find('Upload file').get('enabled')!='false': raise RuntimeError('reader has upload control')
            d.shell('input','keyevent',4);d.tap(data['file'])
            for _ in range(25):
                digest=transferred(d,data['file'])
                if digest: break
                time.sleep(1)
            if digest!=data['sha256']: raise RuntimeError('web to Android: downloaded bytes missing or changed')
            print('Web → Android SHA-256 matched',flush=True)
            if not any(n.get('text')==data['uncached'] for n in d.nodes()): d.shell('input','keyevent',4)
            d.find(data['uncached']); ask('revoke');d.tap(data['uncached']);d.find('Error when loading the folder.\n Tap to refresh')
            code=refused_request(d,data['uncached'],server)
            if transferred(d,data['uncached']): raise RuntimeError('unexpected post-revocation download')
            enter('owner');digest2=upload(d,site,data);d.find(data['upload'],timeout=40)
            if ask('verify')['sha256']!=digest2: raise RuntimeError('Android to web: bytes changed')
            web.stdin.close()
            if web.wait(timeout=10): raise RuntimeError('browser shutdown failed')
            print(json.dumps({'journey':'seafile-stock-android-handoffs','result':'pass','version':'4.0.14','android':d.shell('getprop','ro.build.fingerprint').decode().strip(),'webToAndroid':digest,'androidToWeb':digest2,'revokedStatus':code,'seconds':round(time.monotonic()-started,1)}),flush=True)
        finally: stop(web)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);m=a.add_mutually_exclusive_group();m.add_argument('--direct',action='store_true');m.add_argument('--sso',action='store_true');a.add_argument('image',type=Path);a.add_argument('scratch',type=Path);a.add_argument('apk',type=Path);v=a.parse_args();os.umask(0o077)
    check_apk(v.apk,Path(os.environ['ANDROID_HOME']))
    suite='seafile-direct' if v.direct else 'seafile-sso' if v.sso else 'seafile'
    with fixture(v.image.resolve(strict=True),v.scratch.resolve(strict=True),suite) as env: paired(env,v.scratch.resolve(),v.apk.resolve(strict=True),suite)
