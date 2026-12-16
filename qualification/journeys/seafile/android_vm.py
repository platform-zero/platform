#!/usr/bin/env python3
"""Stock SeaDroid paired with the independent Files Web driver."""
import argparse
import json
import os
from pathlib import Path
import re
import select
import subprocess as sp
import time
from urllib.parse import parse_qs, urlsplit

import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'journey_core'))
from disposable_vm import fixture
from scoped import auth_mode, suite_for
from journey_routes import host, origin
from signed_android import IMAGE, verify_apk
from android_device import device, emulator_slot, stop
from android_ui import ChromeRefusal, hide_keyboard, wait_chrome
from seadroid import login, upload, PKG, SERVER

# Digest published in haiwen/seadroid GitHub release v4.0.14, asset seafile_4.0.14.apk.
APK = 'fe3964b19ea4b5539bb82af04f3d763a971c5c6f1f3eeb676d11aecb9999d63c'
SIGNER = '6e89bba340fc15a65e63ed5e03d9f1dc8b0c8bf46b4ee38495964d1012642d28'


def check_apk(apk,sdk):
    verify_apk(apk, APK, SIGNER, sdk)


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


def stable_next(d, expected):
    """Confirm the final form and coordinates together after the IME closes."""
    previous=None
    end=time.monotonic()+25
    while time.monotonic()<end:
        try: nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            previous=None
            continue
        def controls(name):
            return [n for n in nodes if n.get('package')==PKG and n.get('enabled')=='true'
                    and n.get('resource-id','').endswith('/'+name)]
        fields,buttons=controls('server_edit_text'),controls('next_btn')
        if len(fields)>1 or len(buttons)>1:raise RuntimeError('ambiguous SeaDroid form')
        if fields and fields[0].get('text')!=expected:raise RuntimeError('SeaDroid address changed')
        bounds=None
        if fields and buttons:
            coords=tuple(map(int,re.findall(r'-?\d+',buttons[0].get('bounds',''))))
            if len(coords)==4:
                x,y,r,b=coords
                if 0<=x<r<=720 and 0<=y<b<=1280:bounds=coords
        if bounds and previous==bounds:return (x+r)//2,(y+b)//2
        previous=bounds
        time.sleep(.25)
    raise RuntimeError('SeaDroid form did not settle')


def account_form(d, *, mark=lambda _:None):
    # Changing users destroys both activities. Wait for fresh, enabled stock
    # controls, not a stale tree from the task that Android is closing.
    def control(key, *, tap=False, expected=None):
        end=time.monotonic()+35
        while time.monotonic()<end:
            try: nodes=d.nodes()
            except RuntimeError as err:
                if str(err)!='Android accessibility tree unavailable':raise
                continue
            for n in nodes:
                if n.get('package')!=PKG or n.get('enabled')!='true':continue
                if key not in (n.get('text'),n.get('content-desc'),n.get('resource-id','').split('/')[-1]):continue
                if expected is not None and n.get('text')!=expected:continue
                x,y,r,b=map(int,re.findall(r'-?\d+',n.get('bounds')))
                if x<0 or y<0 or r<=x or b<=y:continue
                if tap:d.shell('input','tap',(x+r)//2,(y+b)//2)
                return n
            time.sleep(.25)
        raise RuntimeError('SeaDroid account control not ready')

    # Run each package-manager operation directly, not through a shell
    # reading stdin. Allow time for process teardown and data removal;
    # a timeout or incomplete acknowledgment must never trigger another clear.
    for package,stage in ((PKG,'seadroid-reset'),('com.android.chrome','chrome-reset')):
        mark(stage)
        if d.cmd('shell','-T','pm','clear',package,timeout=60).strip()!=b'Success':
            raise RuntimeError('disposable Android account isolation failed')
    mark('open')
    status=d.shell('am','start','-W','-n',PKG+'/.ui.SplashActivity')
    if not re.search(rb'(?m)^Status: ok\r?$',status):raise RuntimeError('SeaDroid activity refused')
    control('Add Account',tap=True)
    mark('address')
    control('Single Sign-On',tap=True)
    node=control('server_edit_text',tap=True)
    if node.get('text') not in ('','https://'):raise RuntimeError('unexpected SeaDroid server preset')
    d.shell('input','keyevent','KEYCODE_MOVE_END')
    d.type(host('files') if node.get('text')=='https://' else origin('files'))
    control('server_edit_text',expected=origin('files'))
    hide_keyboard(d)
    return stable_next(d,origin('files'))


def sso_login(d, env, role, *, mark=lambda _:None):
    point=account_form(d,mark=mark)
    mark('chrome')
    # This tap starts native SSO. After it, only observe or drive the stock
    # browser it opened; never re-tap Next or launch a replacement activity.
    d.shell('input','tap',*point)
    wait_chrome(d,{host('files'),host('auth')},source=PKG)
    mark('issuer')
    port=int(d.cmd('forward','tcp:0','localabstract:chrome_devtools_remote'))
    try:
        sp.run([*d.adb[:d.adb.index('env')],'node',HERE/'phone-sso.cjs',str(port),role],env=env,check=True,timeout=175)
    finally: d.cmd('forward','--remove','tcp:'+str(port))
    mark('resume')
    # Android's Overview toggle resumes the previous activity, not a new
    # SplashActivity (which rebuilds the task and can discard the pending poll).
    d.shell('input','keyevent','KEYCODE_APP_SWITCH')
    time.sleep(.35)
    d.shell('input','keyevent','KEYCODE_APP_SWITCH')
    until=time.monotonic()+90
    allowed=False
    nodes=[]
    while time.monotonic()<until:
        try: nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            # Overview can briefly expose no tree. Observe again without
            # repeating the switch, permission, SSO or account reset.
            nodes=[]
            time.sleep(.5)
            continue
        if any(n.get('resource-id','').endswith('/permission_allow_button') for n in nodes):
            if not allowed:
                allowed=True
                d.tap('permission_allow_button')
        elif any(n.get('package')==PKG and n.get('resource-id','').endswith('/tabs_library') for n in nodes): return
        time.sleep(.5)
    visible={n.get('package') for n in nodes}
    known={'Single Sign-On','Add Account','Continue','Cancel','Loading','Use without an account'}
    print('SeaDroid return',{'native':PKG in visible,'chrome':'com.android.chrome' in visible,
          'controls':sorted({n.get('text') for n in nodes}&known)},flush=True)
    pid=d.shell('pidof',PKG).decode().strip()
    if re.fullmatch(r'[1-9][0-9]*',pid):
        trace=d.cmd('logcat','-d','--pid='+pid,'-s','SLog:I').decode(errors='replace')
        prefix=r'<-- ([1-5][0-9]{2}) '+re.escape(origin('files'))+'/api2/'
        codes=sorted(set(re.findall(prefix+'client-sso-link/',trace)))
        acct=sorted(set(re.findall(prefix+'account/info/',trace)))
        print('SeaDroid poll and account status categories',codes,acct,flush=True)
    raise RuntimeError('stock SeaDroid did not finish its native SSO poll')


def outsider_listing(d, data):
    # Observe only. Never relaunch or refresh the account if this times out.
    until=time.monotonic()+30
    while time.monotonic()<until:
        try: nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            continue
        labels={n.get('text') for n in nodes if n.get('package')==PKG}
        if data['down'] in labels or data['up'] in labels:raise RuntimeError('outsider sees a private library')
        if 'You have no libraries yet' in labels or 'My Own Libraries' in labels:return
        time.sleep(.4)
    raise RuntimeError('outsider listing did not load')


def paired(env,scratch,apk,suite='seafile',*,mark=lambda _:None):
    mark('emulator-start')
    site=Path(env['PW_SITE']); started=time.monotonic()
    server=SERVER if suite=='seafile' else host('files')
    with device(env,scratch,apk,suite,boot_timeout=210) as d:
        def enter(role):
            if suite=='seafile-sso':
                try: sso_login(d,env,role,mark=lambda stage:mark(stage if stage in ('seadroid-reset','chrome-reset') else role+'-'+stage))
                except ChromeRefusal as exc:
                    if exc.stage!='chrome-no-tab':mark(exc.stage)
                    raise
            else: login(d,site,role,server)
        mark('paired-browser')
        web=sp.Popen(['node',HERE/'paired-web.cjs'],env=env,stdin=sp.PIPE,stdout=sp.PIPE,text=True)
        def ask(action):
            web.stdin.write(json.dumps({'action':action})+'\n');web.stdin.flush()
            if not select.select([web.stdout],[],[],150)[0]: raise RuntimeError('browser timed out at '+action)
            line=web.stdout.readline()
            if not line: raise RuntimeError('browser failed at '+action)
            return json.loads(line)
        try:
            mark('share-fixture');data=ask('prepare'); print('Web writer shared two private libraries',flush=True)
            enter('outsider');mark('outsider-listing');outsider_listing(d,data)
            mark('outsider-denial')
            if ask('outsider')!={'denied':True,'unchanged':True}:raise RuntimeError('missing independent outsider denial')
            enter('reader');mark('phone-download');d.tap(data['down']);d.find(data['file']);d.tap('More options')
            if d.find('Upload file').get('enabled')!='false': raise RuntimeError('reader has upload control')
            d.shell('input','keyevent',4);d.tap(data['file'])
            for _ in range(25):
                digest=transferred(d,data['file'])
                if digest: break
                time.sleep(1)
            if digest!=data['sha256']: raise RuntimeError('web to Android: downloaded bytes missing or changed')
            print('Web → Android SHA-256 matched',flush=True)
            if not any(n.get('text')==data['uncached'] for n in d.nodes()): d.shell('input','keyevent',4)
            mark('uncached-revocation');d.find(data['uncached']); ask('revoke');d.tap(data['uncached']);d.find('Error when loading the folder.\n Tap to refresh')
            code=refused_request(d,data['uncached'],server)
            if transferred(d,data['uncached']): raise RuntimeError('unexpected post-revocation download')
            enter('owner');mark('phone-upload');digest2=upload(d,site,data);d.find(data['upload'],timeout=40)
            d.review(PKG)
            mark('browser-digest')
            if ask('verify')['sha256']!=digest2: raise RuntimeError('Android to web: bytes changed')
            web.stdin.close()
            if web.wait(timeout=10): raise RuntimeError('browser shutdown failed')
            print(json.dumps({'journey':'seafile-stock-android-handoffs','result':'pass','version':'4.0.14','android':d.shell('getprop','ro.build.fingerprint').decode().strip(),'webToAndroid':digest,'androidToWeb':digest2,'revokedStatus':code,'seconds':round(time.monotonic()-started,1)}),flush=True)
        finally: stop(web)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);m=a.add_mutually_exclusive_group();m.add_argument('--direct',action='store_true');m.add_argument('--sso',action='store_true');a.add_argument('image',type=Path);a.add_argument('scratch',type=Path);a.add_argument('apk',type=Path);v=a.parse_args();os.umask(0o077)
    check_apk(v.apk,Path(os.environ['ANDROID_HOME']))
    suite=suite_for(HERE,auth_mode(v),'seafile',client='stock-android')
    with fixture(v.image.resolve(strict=True),v.scratch.resolve(strict=True),suite) as env: paired(env,v.scratch.resolve(),v.apk.resolve(strict=True),suite)
