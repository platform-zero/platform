"""Element X APK admission for the private chat journey (official upstream F-Droid release)."""
import hashlib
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
sys.path.insert(0,str(HERE.parent/'seafile'))
from android_vm import IMAGE, device


PKG='io.element.android.x'
HOST='matrix.p0.home.arpa'
APK_SHA='c974bf384c98926765746b1324cd43f75c54bc3ba542957132c887698eacf9a6'
SIGNER='6a2fdc3148049ce0d5c6e85010723b83fb207d20c7477f5c22ac53c877e92d47'

def preflight(apk):
    sdk=Path(os.environ['ANDROID_HOME']); tools=sdk/'build-tools/36.0.0'
    with apk.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
    if digest!=APK_SHA: raise ValueError('not the signed upstream Element X 26.10.0 x86_64 release')
    sig=sp.check_output([tools/'apksigner','verify','--print-certs',apk],text=True)
    if re.findall(r'^Signer #\d+ certificate SHA-256 digest: (\w+)$',sig,re.M)!=[SIGNER]:raise ValueError('unexpected Element X signer')
    if not (sdk/IMAGE/'system.img').is_file():raise ValueError('missing compatible Android image')


def labels(nodes,pkg):
    return {v for n in nodes if n.get('package')==pkg for v in (n.get('text'),n.get('content-desc')) if v}


def edit_field(d):
    fields=[n for n in d.nodes() if n.get('package')==PKG and n.get('class')=='android.widget.EditText']
    if len(fields)!=1: raise RuntimeError('expected a single Element X input')
    x,y,r,b=map(int,re.findall(r'\d+',fields[0].get('bounds')))
    d.shell('input','tap',(x+r)//2,(y+b)//2)


def home(d,env,direct=False,device_key=None):
    d.shell('am','start','-n',PKG+'/.MainActivity');d.tap('Sign in manually');d.tap('Clear');edit_field(d);d.type(HOST);d.tap('Continue')
    end=time.monotonic()+45
    while time.monotonic()<end:
        nodes=d.nodes();texts=labels(nodes,'com.android.chrome')
        if 'Use without an account' in texts: d.tap('Use without an account')
        elif {('matrix-auth.p0.home.arpa' if direct else 'auth.p0.home.arpa'),'Connection is secure'}<=texts:break
        elif env.get('PW_LIVEKIT_MODE') and any(n.get('package')=='com.android.chrome' for n in nodes):
            if any('connection is not private' in t.casefold() for t in texts):raise RuntimeError('Chrome refused Matrix TLS')
            break # The CDP driver still verifies the exact secure origin before submitting credentials.
        time.sleep(.3)
    else:raise RuntimeError('Element X did not open the secure private sign-in page')
    port=int(d.cmd('forward','tcp:0','localabstract:chrome_devtools_remote'));proc=None
    try:
        # Only this test AVD's Custom Tab, over its isolated loopback. No phone
        # cookies, OAuth codes, access tokens or Matrix keys cross clients.
        proc=sp.Popen([*d.adb[:d.adb.index('env')],'node',HERE/'custom-tab.cjs',str(port),*(['--direct'] if direct else [])],env=env,start_new_session=True)
        end=time.monotonic()+200; entered=False
        while time.monotonic()<end:
            texts=labels(d.nodes(),PKG)
            if {'Chats','Start chat'}<=texts:
                if direct and proc.wait(timeout=12)!=0: raise RuntimeError('native MAS authorization not confirmed')
                return
            if device_key and 'Confirm your digital identity' in texts and 'Use recovery key' in texts:
                d.tap('Use recovery key');d.find('Enter your recovery key');edit_field(d);d.type(device_key.replace(' ',''));entered=True
                d.shell('input','keyevent',4);d.tap('Continue')
            elif entered and 'Done' in texts: d.tap('Done')
            elif 'Not now' in texts and ('Help improve Element X' in texts or 'Allow notifications and never miss a message' in texts):d.tap('Not now')
            elif {'Error','OK'}<=texts and any(t.startswith('An error occurred, you may not receive notifications') for t in texts):d.tap('OK')
            elif proc.poll() not in (0,None) and not texts:raise RuntimeError('private issuer sign-in failed')
            time.sleep(.3)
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


def run(env,scratch,apk,*,direct=False,verify_device=False):
    alice=inviter(env)
    start=time.monotonic(); key=None
    if verify_device:
        sp.run(['node',HERE/'phone-member.cjs',*(['--direct'] if direct else [])],env=env,check=True,timeout=240)
        f=Path(env['PW_SITE'])/'phone-device-key';key=f.read_text();f.unlink()
    elif not direct: sp.run(['node',HERE/'issuer-enroll.cjs'],env=env,check=True,timeout=200)
    with device(env,scratch,apk,'element-direct' if direct else 'element',boot_timeout=300) as d:
        home(d,env,direct,key)
        p=sp.Popen(['node',HERE/'paired-web.cjs',*(['--direct'] if direct else [])],env=env,stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0)
        try:
            inv=stage(p,'invited',180);d.find(inv['name'],timeout=45)
            if not {inv['name'],f'{alice} (@{alice}:matrix.p0.home.arpa) invited you','Accept'}<=labels(d.nodes(),PKG):raise RuntimeError('wrong invitation')
            d.tap('Accept');d.find('Add attachment');d.find(inv['name']);p.stdin.write(b'joined\n');sent=stage(p,'sent',70)
            d.find(inv['hello'],timeout=45)
            if not {inv['name'],inv['hello'],alice}<=labels(d.nodes(),PKG):raise RuntimeError('phone did not decrypt the expected message from Alice')
            edit_field(d);d.type(inv['reply']);d.tap('Send message');p.stdin.write(b'replied\n');res=stage(p,'received',80)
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
