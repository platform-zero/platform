#!/usr/bin/env python3
"""Fresh stock SeaDroid + Chromium paired journey. Uses the same VM fixture as the standalone web test."""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import signal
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
def device(env, scratch, apk, suite='seafile', media_env=None):
    if suite not in ('seafile','ntfy','element','livekit'): raise ValueError('unknown device fixture')
    site = Path(env['PW_SITE']); sdk = Path(os.environ['ANDROID_HOME']).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix=suite+'-avd-',dir=scratch) as s, ExitStack() as stack:
        home=Path(s); avd=home/'.android/avd'; data=avd/'test.avd'; data.mkdir(parents=True)
        (avd/'test.ini').write_text(f'avd.ini.encoding=UTF-8\npath={data}\ntarget=android-34\n')
        (data/'config.ini').write_text('AvdId=test\nabi.type=x86_64\nhw.cpu.arch=x86_64\nhw.cpu.ncore=4\nhw.ramSize=3072\nhw.lcd.width=720\nhw.lcd.height=1280\nhw.lcd.density=280\nhw.keyboard=yes\nhw.gpu.enabled=yes\ndisk.dataPartition.size=4G\ntag.id=google_apis\nimage.sysdir.1='+IMAGE+'\n')
        wire=site/'android.sock'; host=sp.Popen([sys.executable,HERE/'android_wire.py','host',wire,env['PW_WEB_PORT']]);stack.callback(stop,host)
        childenv={'PATH':os.environ['PATH'],'HOME':s,'ANDROID_HOME':str(sdk),'ANDROID_SDK_ROOT':str(sdk),'ANDROID_EMULATOR_HOME':str(avd.parent),'TMPDIR':s}
        if suite=='livekit':
            # The emulator's user-mode NIC reaches the same isolated tap as Chromium.
            # No UDP proxy, backend route, host DNS, or SDP rewriting.
            childenv.update(media_env or {})
            cmd=['sh',HERE.parent/'livekit/android-lan.sh',HERE,wire]
        else:
            cmd=['unshare','-Urn','sh',HERE/'android-namespace.sh',HERE,wire,suite]
        # Keep launcher diagnostics ephemeral. On boot failure emit a bounded category only.
        startup=stack.enter_context(tempfile.TemporaryFile()) if suite=='livekit' else sp.DEVNULL
        ns=sp.Popen(cmd,env=childenv,stdout=startup,stderr=startup,start_new_session=True)
        def shutdown():
            if ns.poll() is None:
                try: d.cmd('emu','kill',timeout=4);ns.wait(timeout=15)
                except (RuntimeError,sp.TimeoutExpired,NameError):
                    os.killpg(ns.pid,signal.SIGTERM);ns.wait(timeout=15)
        stack.callback(shutdown)
        end=time.monotonic()+150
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
            if suite=='livekit':
                startup.seek(0); bootlog=startup.read(262144).lower()
                for text in ('unknown option','invalid audio','unknown audio','audio backend','permission denied','already in use','cannot be used','unknown camera','invalid camera','panic:','failed to initialize'):
                    if text.encode() in bootlog:category=text;break
            raise RuntimeError('emulator failed to boot in isolated namespace: '+category)
        d.shell('input','keyevent',82);d.shell('settings','put','system','screen_off_timeout',1800000)
        d.shell('settings','put','global','private_dns_mode','off'); d.shell('svc','wifi','enable')
        pin=str(100000+secrets.randbelow(900000)); d.shell('locksettings','set-pin',pin)
        authorities = {'seafile':('edge','seafile'), 'ntfy':('edge',), 'element':('edge','identity'), 'livekit':('edge','identity')}
        for name in authorities[suite]: install_ca(d,site,pin,name)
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


def refused_request(d,name):
    # Passive observation only. Never print the raw app log, headers, ticket URLs or account data.
    pid=d.shell('pidof',PKG).decode().strip()
    logs=d.cmd('logcat','-d','--pid='+pid,'-s','SLog:I').decode(errors='replace')
    for code,url in re.findall(r'<-- (403) (https://[^\s\]]+)',logs):
        u=urlsplit(url)
        if u.netloc==SERVER and re.fullmatch(r'/api2/repos/[0-9a-f-]+/file/(detail/)?',u.path) and parse_qs(u.query).get('p')==['/'+name]: return int(code)
    raise RuntimeError('no file-specific server refusal for the uncached item')


def paired(env,scratch,apk):
    site=Path(env['PW_SITE']); started=time.monotonic()
    with device(env,scratch,apk) as d:
        web=sp.Popen(['node',HERE/'paired-web.cjs'],env=env,stdin=sp.PIPE,stdout=sp.PIPE,text=True)
        def ask(action):
            web.stdin.write(json.dumps({'action':action})+'\n');web.stdin.flush()
            if not select.select([web.stdout],[],[],150)[0]: raise RuntimeError('browser timed out at '+action)
            line=web.stdout.readline()
            if not line: raise RuntimeError('browser failed at '+action)
            return json.loads(line)
        try:
            data=ask('prepare'); print('Web writer shared two private libraries',flush=True)
            login(d,site,'outsider')
            for _ in range(8):
                labels={n.get('text') for n in d.nodes()}
                if data['down'] in labels or data['up'] in labels: raise RuntimeError('outsider sees a private library')
                if 'You have no libraries yet' in labels or 'My Own Libraries' in labels: break
            else: raise RuntimeError('outsider listing did not load')
            ask('outsider')
            login(d,site,'reader');d.tap(data['down']);d.find(data['file']);d.tap('More options')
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
            code=refused_request(d,data['uncached'])
            if transferred(d,data['uncached']): raise RuntimeError('unexpected post-revocation download')
            login(d,site,'owner');digest2=upload(d,site,data);d.find(data['upload'],timeout=40)
            if ask('verify')['sha256']!=digest2: raise RuntimeError('Android to web: bytes changed')
            web.stdin.close()
            if web.wait(timeout=10): raise RuntimeError('browser shutdown failed')
            print(json.dumps({'journey':'seafile-stock-android-handoffs','result':'pass','version':'4.0.14','android':d.shell('getprop','ro.build.fingerprint').decode().strip(),'webToAndroid':digest,'androidToWeb':digest2,'revokedStatus':code,'seconds':round(time.monotonic()-started,1)}),flush=True)
        finally: stop(web)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('image',type=Path);a.add_argument('scratch',type=Path);a.add_argument('apk',type=Path);v=a.parse_args();os.umask(0o077)
    check_apk(v.apk,Path(os.environ['ANDROID_HOME']))
    with fixture(v.image.resolve(strict=True),v.scratch.resolve(strict=True)) as env: paired(env,v.scratch.resolve(),v.apk.resolve(strict=True))
