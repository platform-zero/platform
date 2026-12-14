"""Element X APK admission for the private chat journey (official upstream F-Droid release)."""
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess as sp
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'journey_core'))
from android_device import device
from android_ui import wait_chrome
from signed_android import verify_apk


PKG='io.element.android.x'
from journey_routes import host
HOST=host('matrix')
APK_SHA='c974bf384c98926765746b1324cd43f75c54bc3ba542957132c887698eacf9a6'
SIGNER='6a2fdc3148049ce0d5c6e85010723b83fb207d20c7477f5c22ac53c877e92d47'

def preflight(apk):
    verify_apk(apk, APK_SHA, SIGNER)


def labels(nodes,pkg):
    return {v for n in nodes if n.get('package')==pkg for v in (n.get('text'),n.get('content-desc')) if v}


def return_view(nodes):
    """Classify the foreground without recording URLs, codes or the UI tree."""
    app=labels(nodes,PKG)
    if app:
        if 'Confirm your digital identity' in app:return 'return-verification'
        if 'Offline' in app:return 'return-offline'
        if 'Error' in app or 'Sorry, an error occurred' in app:return 'return-error'
        if 'Not now' in app:return 'return-onboarding'
        if 'Chats' in app:return 'return-chats'
        return 'return-app'
    packages={n.get('package') for n in nodes}
    if 'com.android.chrome' in packages:return 'return-browser'
    if packages & {'com.android.launcher3','com.google.android.apps.nexuslauncher'}:return 'return-launcher'
    if packages & {'com.android.permissioncontroller','com.google.android.permissioncontroller'}:return 'return-permission'
    return 'return-other'


def edit_field(d):
    fields=[n for n in d.nodes() if n.get('package')==PKG and n.get('class')=='android.widget.EditText']
    if len(fields)!=1: raise RuntimeError('expected a single Element X input')
    x,y,r,b=map(int,re.findall(r'\d+',fields[0].get('bounds')))
    d.shell('input','tap',(x+r)//2,(y+b)//2)


def home(d,env,direct=False,device_key=None,*,mark=lambda _:None):
    mark('homeserver-entry')
    d.shell('am','start','-n',PKG+'/.MainActivity');d.tap('Sign in manually');d.tap('Clear');edit_field(d);d.type(HOST);d.tap('Continue')
    mark('secure-custom-tab')
    wait_chrome(d,{host('matrix-auth' if direct else 'auth')},
                strict=not (env.get('PW_LIVEKIT_MODE') or env.get('PW_REAL_DOMAIN')=='yes'))
    mark('issuer-return')
    port=int(d.cmd('forward','tcp:0','localabstract:chrome_devtools_remote'));proc=None
    try:
        stages={31:'tab-transport',32:'tab-authority',33:'tab-issuer',34:'tab-consent'}
        def note_tab_failure():
            failure=stages.get(proc.poll())
            if failure is not None:mark(failure)
        # Only this test AVD's Custom Tab, over its isolated loopback. No phone
        # cookies, OAuth codes, access tokens or Matrix keys cross clients.
        proc=sp.Popen([*d.adb[:d.adb.index('env')],'node',HERE/'custom-tab.cjs',str(port),*(['--direct'] if direct else [])],env=env,start_new_session=True)
        end=time.monotonic()+200; entered=False; reopened=False; launcher_since=None
        view='issuer-return'
        while time.monotonic()<end:
            try: nodes=d.nodes()
            except RuntimeError as err:
                if str(err)!='Android accessibility tree unavailable':raise
                view='return-no-tree';mark(view);continue
            texts=labels(nodes,PKG)
            current=return_view(nodes)
            if current!=view:
                view=current;mark(view)
            if view!='return-launcher':launcher_since=None
            if {'Chats','Start chat'}<=texts:
                if direct and proc.wait(timeout=12)!=0: raise RuntimeError('native MAS authorization not confirmed')
                return
            if not entered and device_key and 'Confirm your digital identity' in texts and 'Use recovery key' in texts:
                mark('device-recovery')
                d.tap('Use recovery key');d.find('Enter your recovery key');edit_field(d);d.type(device_key.replace(' ',''));entered=True
                d.shell('input','keyevent',4);d.tap('Continue')
            elif entered and 'Done' in texts: d.tap('Done')
            elif 'Not now' in texts and texts & {'Help improve Element X','Allow notifications and never miss a message','Choose how to receive notifications'}:d.tap('Not now')
            elif {'Error','OK'}<=texts and any(t.startswith('An error occurred, you may not receive notifications') for t in texts):d.tap('OK')
            elif proc.poll() not in (0,None) and not texts:
                note_tab_failure()
                raise RuntimeError('private issuer sign-in failed')
            elif not reopened and view=='return-launcher' and proc.poll()==0:
                # Restore only an already-authorized activity displaced by the
                # stock launcher. Never replay sign-in, consent or a callback.
                if launcher_since is None:launcher_since=time.monotonic()
                elif time.monotonic()-launcher_since>=5:
                    reopened=True
                    d.shell('am','start','-W','-a','android.intent.action.MAIN','-c','android.intent.category.LAUNCHER','-n',PKG+'/.MainActivity')
            time.sleep(.3)
        mark(view)
        note_tab_failure()
        raise RuntimeError('did not return to signed-in Element X Chats')
    finally:
        if proc and proc.poll() is None:
            os.killpg(proc.pid,signal.SIGTERM)
            try:proc.wait(timeout=5)
            except sp.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
        d.cmd('forward','--remove','tcp:'+str(port))


def stage(proc,phase,timeout):
    # Do not print browser page bodies, exception payloads or auth handoffs.
    end=time.monotonic()+timeout
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout,selectors.EVENT_READ)
        while time.monotonic()<end and sel.select(max(0,end-time.monotonic())):
            line=proc.stdout.readline(4096)
            if not line or len(line)>=4096:break
            if line.startswith(b'PAIR '):
                data=json.loads(line[5:]);
                if data.get('phase')!=phase:raise RuntimeError('out-of-order browser evidence')
                return data
    raise RuntimeError('missing browser evidence: '+phase)


def inviter(env):
    rosters=json.loads((HERE/'case-actors.json').read_text())
    return rosters[env.get('PW_CASE_ROSTER','original')]['member-a']


def run(env,scratch,apk,*,direct=False,verify_device=False,mark=lambda _:None):
    alice=inviter(env)
    start=time.monotonic(); key=None
    mark('issuer-enrollment')
    if verify_device:
        sp.run(['node',HERE/'phone-member.cjs',*(['--direct'] if direct else [])],env=env,check=True,timeout=240)
        f=Path(env['PW_SITE'])/'phone-device-key';key=f.read_text();f.unlink()
    elif not direct: sp.run(['node',HERE/'issuer-enroll.cjs'],env=env,check=True,timeout=200)
    mark('emulator-start')
    with device(env,scratch,apk,'element-direct' if direct else 'element',boot_timeout=300) as d:
        home(d,env,direct,key,mark=mark)
        mark('encrypted-room-invite')
        p=sp.Popen(['node',HERE/'paired-web.cjs',*(['--direct'] if direct else [])],env=env,stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0)
        try:
            inv=stage(p,'invited',180);d.find(inv['name'],timeout=45)
            if not {inv['name'],f'{alice} (@{alice}:{HOST}) invited you','Accept'}<=labels(d.nodes(),PKG):raise RuntimeError('wrong invitation')
            d.tap('Accept');d.find('Add attachment');d.find(inv['name']);p.stdin.write(b'joined\n');sent=stage(p,'sent',70)
            mark('message-decryption')
            d.find(inv['hello'],timeout=45)
            if not {inv['name'],inv['hello'],alice}<=labels(d.nodes(),PKG):raise RuntimeError('phone did not decrypt the expected message from Alice')
            mark('reply-and-denial')
            edit_field(d);d.type(inv['reply']);d.tap('Send message');p.stdin.write(b'replied\n');res=stage(p,'received',80)
            d.review(PKG)
            if res['room']!=inv['room'] or res['webEvent']!=sent['webEvent'] or res['phoneEvent']==sent['webEvent']:raise RuntimeError('room/event acknowledgement mismatch')
            if res.get('outsider')!=403: raise RuntimeError('missing independent phone-room admission denial')
            p.stdin.close()  # No further phases: tell the browser peer to release its input pipe.
            if p.wait(timeout=20)!=0:raise RuntimeError('browser readback failed')
        finally:
            p.stdin.close();
            if p.poll() is None:p.terminate()
            try:p.wait(timeout=10)
            except sp.TimeoutExpired:p.kill();p.wait()
            p.stdout.close()
    print(json.dumps({'journey':'element-x-direct' if direct else 'element-x','outsider':res['outsider'],'result':'pass','room':res['room'],'webEvent':res['webEvent'],'phoneEvent':res['phoneEvent'],'seconds':round(time.monotonic()-start,1)}),flush=True)
