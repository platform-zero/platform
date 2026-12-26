#!/usr/bin/env python3
"""Stock SeaDroid paired with the independent Files Web driver."""
import argparse
import hashlib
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
import progress
from signed_android import APK_DIGESTS, BROWSER, IMAGE as IMAGE, verify_apk
from android_device import device, stop
from android_ui import ChromeRefusal, hide_keyboard, initialize_chrome, matches, node_bounds, tab_command, tab_failure, wait_chrome
from seadroid import libraries, login, upload, PKG, SERVER

# Digest published in haiwen/seadroid GitHub release v4.0.14, asset seafile_4.0.14.apk.
APK = APK_DIGESTS['seafile']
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


def file_status(d,pid,server,repo,name):
    # Passive observation only. Never print the raw app log, headers, ticket URLs or account data.
    if not re.fullmatch('[1-9][0-9]*',pid) or d.shell('pidof',PKG).decode().strip()!=pid:
        raise RuntimeError('reader process changed')
    if not re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',repo):
        raise RuntimeError('invalid library identity')
    logs=d.cmd('logcat','-d','--pid='+pid,'-s','SLog:I').decode(errors='replace')
    statuses=set()
    for code,url in re.findall(r'<-- ([1-5][0-9]{2}) (https://[^\s\]]+)',logs):
        u=urlsplit(url)
        if u.netloc!=server or u.path not in (f'/api2/repos/{repo}/file/',f'/api2/repos/{repo}/file/detail/'):continue
        paths=parse_qs(u.query,keep_blank_values=True).get('p',[])
        if '/'+name in paths:
            if paths!=['/'+name]:raise RuntimeError('ambiguous file request')
            statuses.add(int(code))
    return statuses


def rendered_preview(nodes,digest):
    # FileActivity only downloads. The stock plain-text viewer renders our
    # single hex line in MarkdownActivity's textView, not a file-list row.
    body=[n for n in nodes if n.get('package')==PKG and n.get('resource-id')==PKG+':id/textView']
    if not body:return False
    if len(body)!=1:raise RuntimeError('ambiguous text preview')
    value=body[0].get('text','').removesuffix('\n')
    if not value:return False
    if not re.fullmatch('[a-f0-9]{256}',value) or hashlib.sha256((value+'\n').encode()).hexdigest()!=digest:
        raise RuntimeError('wrong text preview')
    return True


def reader_view(d,data,view):
    # Cache writes can finish before the preview replaces the old listing.
    # Never send Back just because a tree was empty or still in transition.
    end=progress.horizon(25)
    previous=None
    while time.monotonic()<end:
        try:nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            previous=None
            continue
        def hits(label):return [n for n in nodes if n.get('package')==PKG and n.get('text')==label]
        saved,other=hits(data['file']),hits(data['uncached'])
        point=None
        if view=='preview':
            if saved and not other and rendered_preview(nodes,data['sha256']):
                if len(saved)!=1:raise RuntimeError('ambiguous preview title')
                point=node_bounds(saved[0])
        elif saved and other:
            if len(other)!=1 or len(saved)!=1:raise RuntimeError('ambiguous file listing')
            point=node_bounds(other[0])
        if point and point==previous:
            if time.monotonic()>=end:break
            if view=='preview':d.shell('input','keyevent',4)
            elif view=='open':d.tap(data['uncached'],package=PKG,nodes=nodes)
            return
        previous=point
        time.sleep(.25)
    raise RuntimeError('file view not settled')


def revoke(d,data,server,ask,mark):
    reader_view(d,data,'preview')
    reader_view(d,data,'listing')
    pid=d.shell('pidof',PKG).decode().strip()
    def status():return file_status(d,pid,server,data['repo'],data['uncached'])
    if data['uncached']==data['file'] or transferred(d,data['uncached']) or status():
        raise RuntimeError('revocation target not fresh')
    mark('revoke-grant')
    if ask('revoke')!={'revoked':True}:raise RuntimeError('withdrawal not acknowledged')
    mark('uncached-revocation')
    if transferred(d,data['uncached']) or status():raise RuntimeError('unexpected access before tap')
    reader_view(d,data,'open')
    mark('revoked-request')
    d.find('Error when loading the folder.\n Tap to refresh',package=PKG)
    if status()!={403}:raise RuntimeError('missing or contradictory file-specific refusal')
    if transferred(d,data['uncached']):raise RuntimeError('unexpected post-revocation download')
    return 403


def stable_next(d, expected):
    """Confirm the final form and coordinates together after the IME closes."""
    previous=None
    end=progress.horizon(25)
    while time.monotonic()<end:
        try: nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            previous=None
            continue
        def controls(name):
            hits=[n for n in nodes if n.get('package')==PKG and n.get('resource-id','').endswith('/'+name)]
            if any(n.get('resource-id')!=PKG+':id/'+name for n in hits):raise RuntimeError('foreign SeaDroid form')
            return hits
        fields,buttons=controls('server_edit_text'),controls('next_btn')
        if len(fields)>1 or len(buttons)>1:raise RuntimeError('ambiguous SeaDroid form')
        if fields and fields[0].get('text')!=expected:raise RuntimeError('SeaDroid address changed')
        bounds=None
        if fields and buttons and fields[0].get('enabled')=='true':
            try:bounds=node_bounds(buttons[0])
            except RuntimeError:pass  # In transition: observe again without acting.
        if bounds and previous==bounds:
            if time.monotonic()>=end:break
            x,y,r,b=bounds
            return (x+r)//2,(y+b)//2
        previous=bounds
        time.sleep(.25)
    raise RuntimeError('SeaDroid form did not settle')


def account_form(d, *, mark=lambda _:None):
    # Changing users destroys both activities. Wait for fresh, enabled stock
    # controls, not a stale tree from the task that Android is closing.
    def control(key, *, tap=False, expected=None, focused=False):
        end=progress.horizon(35)
        while time.monotonic()<end:
            try: nodes=d.nodes()
            except RuntimeError as err:
                if str(err)!='Android accessibility tree unavailable':raise
                continue
            if time.monotonic()>=end:break
            hits=matches(nodes,PKG,key)
            if len(hits)>1:raise RuntimeError('ambiguous SeaDroid account control')
            if key=='server_edit_text' and hits and hits[0].get('resource-id')!=PKG+':id/'+key:
                raise RuntimeError('foreign SeaDroid editor')
            if (hits and hits[0].get('enabled')=='true' and (expected is None or hits[0].get('text')==expected)
                    and (not focused or hits[0].get('focused')=='true')):
                x,y,r,b=node_bounds(hits[0])
                if tap:d.shell('input','tap',(x+r)//2,(y+b)//2)
                return hits[0]
            time.sleep(.25)
        raise RuntimeError('SeaDroid account control not ready')

    # Run each package-manager operation directly, not through a shell
    # reading stdin. Allow time for process teardown and data removal;
    # a timeout or incomplete acknowledgment must never trigger another clear.
    for package,stage in ((PKG,'seadroid-reset'),(BROWSER,'chrome-reset')):
        mark(stage)
        if d.cmd('shell','-T','pm','clear',package,timeout=60).strip()!=b'Success':
            raise RuntimeError('disposable Android account isolation failed')
    # The mandatory per-actor clear also erased the template's first-run consent.
    initialize_chrome(d,mark=lambda stage:mark('chrome-after-clear' if stage=='chrome-unrecognized' else stage))
    mark('open')
    status=d.shell('am','start','-W','-n',PKG+'/.ui.SplashActivity')
    if not re.search(rb'(?m)^Status: ok\r?$',status):raise RuntimeError('SeaDroid activity refused')
    control('Add Account',tap=True)
    mark('address')
    control('Single Sign-On',tap=True)
    node=control('server_edit_text',tap=True)
    if node.get('text') not in ('','https://'):raise RuntimeError('unexpected SeaDroid server preset')
    control('server_edit_text',expected=node.get('text'),focused=True)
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
    try:
        with tab_command(d,HERE/'phone-sso.cjs',role) as cmd:
            sp.run(cmd,env=env,check=True,timeout=progress.bound(175))
    except sp.CalledProcessError as exc:
        failure=tab_failure('seafile',exc.returncode)
        if failure:mark(failure)
        raise
    mark('resume')
    # Android's Overview toggle resumes the previous activity, not a new
    # SplashActivity (which rebuilds the task and can discard the pending poll).
    d.shell('input','keyevent','KEYCODE_APP_SWITCH')
    time.sleep(.35)
    d.shell('input','keyevent','KEYCODE_APP_SWITCH')
    until=progress.horizon(90)
    dismissed=False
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
        ready,dismissed=libraries(d,nodes,dismissed)
        if ready:return
        time.sleep(.5)
    visible={n.get('package') for n in nodes}
    known={'Single Sign-On','Add Account','Continue','Cancel','Loading','Use without an account'}
    print('SeaDroid return',{'native':PKG in visible,'chrome':BROWSER in visible,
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
    until=progress.horizon(30)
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
    returning='PW_CA_RETURN_PHONE' in env
    if returning and (env['PW_CA_RETURN_PHONE']!='seafile.phone-transfer' or suite!='seafile-sso' or
                      env.get('PW_CASE_ROSTER')!='files-phone' or 'PW_CA_FRESH' in env):raise PermissionError('wrong Files pairing')
    def publish(name):
        with (site/'files-marker.tmp').open('xb') as f:
            os.fchmod(f.fileno(),0o600);f.write(b'seafile.phone-transfer\n')
        os.rename(site/'files-marker.tmp',site/name)
    server=SERVER if suite=='seafile' else host('files')
    with device(env,scratch,apk,suite,boot_timeout=210,mark=mark) as d:
        def enter(role):
            if suite=='seafile-sso':
                try: sso_login(d,env,role,mark=lambda stage:mark(stage if stage=='seadroid-reset' or stage.startswith(('chrome-','tab-','tls-')) else role+'-'+stage))
                except ChromeRefusal as exc:
                    if exc.stage!='chrome-no-tab':mark(exc.stage)
                    raise
            else: login(d,site,role,server)
        mark('paired-browser')
        web=sp.Popen(['node',HERE/'paired-web.cjs'],env=env,stdin=sp.PIPE,stdout=sp.PIPE,text=True)
        def ask(action):
            web.stdin.write(json.dumps({'action':action})+'\n');web.stdin.flush()
            if not select.select([web.stdout],[],[],progress.bound(150))[0]: raise RuntimeError('browser timed out at '+action)
            line=web.stdout.readline()
            if not line: raise RuntimeError('browser failed at '+action)
            return json.loads(line)
        try:
            steps=progress.Journey('seafile.phone-transfer')
            mark('share-fixture');data=steps.once('prepare',ask,'prepare'); print('Web writer shared two private libraries',flush=True)
            steps.once('outsider',enter,'outsider');mark('outsider-listing');outsider_listing(d,data)
            progress.verified('phone','server')
            mark('outsider-denial')
            if ask('outsider')!={'denied':True,'unchanged':True}:raise RuntimeError('missing independent outsider denial')
            steps.once('reader',enter,'reader');mark('phone-download');d.tap(data['down'],package=PKG)
            d.find(data['file'],package=PKG);d.tap('More options',package=PKG)
            if d.find('Upload file',package=PKG).get('enabled')!='false': raise RuntimeError('reader has upload control')
            d.shell('input','keyevent',4);d.tap(data['file'],package=PKG)
            progress.verified('phone','challenge')
            end=progress.horizon(25)
            def downloaded():
                if time.monotonic()>=end:raise TimeoutError('download unavailable')
                digest=transferred(d,data['file'])
                if digest is not None and digest!=data['sha256']:raise RuntimeError('downloaded bytes changed')
                return digest
            digest=steps.read('download',downloaded,lambda value:value is None,lambda:time.sleep(1))
            progress.verified('phone','content')
            print('Web → Android SHA-256 matched',flush=True)
            code=steps.once('revoke',revoke,d,data,server,ask,mark)
            steps.once('owner',enter,'owner');mark('phone-upload');digest2=steps.once('upload',upload,d,site,data);d.find(data['upload'],timeout=40,package=PKG)
            d.review(PKG)
            if returning:
                mark('files-paired');publish('files-paired');end=progress.horizon(35)
                while os.path.lexists(site/'files-paired'):
                    if time.monotonic()>=end:raise RuntimeError('missing Files device witness')
                    time.sleep(.2)
            mark('browser-digest')
            with steps.step('verify'):
                if ask('verify')['sha256']!=digest2: raise RuntimeError('Android to web: bytes changed')
            steps.finish()
            progress.verified('phone','readback')
            web.stdin.close()
            if web.wait(timeout=progress.bound(10)): raise RuntimeError('browser shutdown failed')
            if returning:publish('observed')
            else:print(json.dumps({'journey':'seafile-stock-android-handoffs','result':'pass','version':'4.0.14','android':d.shell('getprop','ro.build.fingerprint').decode().strip(),'webToAndroid':digest,'androidToWeb':digest2,'revokedStatus':code,'seconds':round(time.monotonic()-started,1)}),flush=True)
        finally: stop(web)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);m=a.add_mutually_exclusive_group();m.add_argument('--direct',action='store_true');m.add_argument('--sso',action='store_true');a.add_argument('image',type=Path);a.add_argument('scratch',type=Path);a.add_argument('apk',type=Path);v=a.parse_args();os.umask(0o077)
    check_apk(v.apk,Path(os.environ['ANDROID_HOME']))
    suite=suite_for(HERE,auth_mode(v),'seafile',client='stock-android')
    with fixture(v.image.resolve(strict=True),v.scratch.resolve(strict=True),suite) as env: paired(env,v.scratch.resolve(),v.apk.resolve(strict=True),suite)
