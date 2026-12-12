#!/usr/bin/env python3
"""Pinned official Mastodon: native OAuth return and a phone-only private mention."""
import argparse
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'seafile'))
from android_vm import device, IMAGE
from vm import fixture

PKG = 'org.joinmastodon.android'
HOST = 'social.p0.home.arpa'
APK_SHA = '8105d55ed5710b56b8ffb8cabbb7530806656be13ee65e28f4dee14126989b95'
SIGNER = 'a3f19b26da3fe12b0285685f6ecc41515e6a9adcc5530b47c95d847cdae4a7e8'


def check_apk(apk):
    sdk = Path(os.environ['ANDROID_HOME']); tools = sdk/'build-tools/36.0.0'
    with apk.open('rb') as f: digest = hashlib.file_digest(f, 'sha256').hexdigest()
    if digest != APK_SHA: raise ValueError('not the official 2.13.5 release APK')
    sign = sp.check_output([tools/'apksigner','verify','--print-certs',apk],text=True)
    if re.findall(r'^Signer #\d+ certificate SHA-256 digest: (\w+)$',sign,re.M) != [SIGNER]:
        raise ValueError('unexpected official Mastodon signer')
    if not (sdk/IMAGE/'system.img').is_file(): raise ValueError('missing stock AVD system disk')


def ui(nodes, names, package=None):
    return next((n for n in nodes if n.get('enabled')=='true' and (not package or n.get('package')==package)
                 and {n.get('text',''),n.get('content-desc',''),n.get('resource-id','').split('/')[-1]}.intersection(names)),None)


def tap(d,n):
    x,y,r,b = map(int,re.findall(r'\d+',n.get('bounds')))
    d.shell('input','tap',(x+r)//2,(y+b)//2)


def wait(d,*names,package=PKG,timeout=40):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        n=ui(d.nodes(),names,package)
        if n is not None:return n
        time.sleep(.25)
    raise RuntimeError('missing expected visible Mastodon control: '+names[0])


@contextmanager
def tab(d,env):
    port=int(d.cmd('forward','tcp:0','localabstract:chrome_devtools_remote'))
    proc=None
    try:
        proc=sp.Popen([*d.adb[:d.adb.index('env')],'node',HERE/'phone-login.cjs',str(port)],env=env,start_new_session=True)
        yield proc
    finally:
        if proc and proc.poll() is None:
            os.killpg(proc.pid,signal.SIGTERM)
            try:proc.wait(timeout=5)
            except sp.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
        d.cmd('forward','--remove','tcp:'+str(port))


def sign_in(d,env):
    d.shell('am','start','-n',PKG+'/.MainActivity')
    tap(d,wait(d,'btn_log_in','Log in'))
    wait(d,'Welcome back')
    nodes=d.nodes(); entry=next((n for n in nodes if n.get('package')==PKG and n.get('class')=='android.widget.EditText' and n.get('enabled')=='true'),None)
    if entry is not None:tap(d,entry)
    else:
        # 2.13.5 renders Server URL, but its floating-hint edit is not in the
        # accessibility tree before focus. Verify the pinned chooser geometry.
        if d.shell('wm','size').strip()!=b'Physical size: 720x1280':raise RuntimeError('unexpected native chooser size')
        d.shell('input','tap',245,275)
    d.type(HOST);d.shell('input','keyevent',66)
    print('Mastodon native server submitted',flush=True)
    browser='com.android.chrome'; end=time.monotonic()+65
    while time.monotonic()<end:
        nodes=d.nodes()
        if (control:=ui(nodes,('Use without an account','Continue without an account'),browser)) is not None:tap(d,control)
        elif any(n.get('package')==browser for n in nodes):
            if any('privacy error' in n.get('text','').casefold() or 'connection is not private' in n.get('text','').casefold() for n in nodes):
                raise RuntimeError('Chrome refused private HTTPS')
            if ui(nodes,(HOST,'Connection is secure','View site information'),browser) is not None:break
        elif ui(nodes,('Next','btn_next'),PKG) is not None and ui(nodes,(HOST,),PKG) is not None:
            # Some builds select a server on Enter and wait for the Next button.
            tap(d,ui(nodes,('Next','btn_next'),PKG))
        time.sleep(.25)
    else:
        print('Mastodon native chooser controls:',[v for v in ('Welcome back','Server URL','Next','Log in','Retrieving server info…','Try again','Close app','Choose an app') if ui(nodes,(v,)) is not None],flush=True)
        print('Mastodon Chrome visible:',any(n.get('package')==browser for n in nodes),flush=True)
        raise RuntimeError('the app did not open the secure private server in Chrome')
    consent_path=Path(env['PW_SITE'])/'mastodon-consent-ready'
    with tab(d,env) as proc:
        end=time.monotonic()+190; approved=False; foregrounded=False
        while time.monotonic()<end:
            nodes=d.nodes()
            if (skip:=ui(nodes,('Not now','Don’t allow',"Don't allow"),'com.android.permissioncontroller')) is not None:tap(d,skip)
            authorize=ui(nodes,('Authorize','Allow'),'com.android.chrome')
            if not approved and authorize is not None and consent_path.is_file():
                if consent_path.read_bytes()!=b'authorize\n':raise RuntimeError('invalid consent witness')
                tap(d,authorize);approved=True;consent_path.unlink()
            chooser=ui(nodes,('Open','Open Mastodon','Just once','Continue'))
            if chooser is not None and any('Mastodon' in n.get('text','') for n in nodes if n.get('package')!=PKG):tap(d,chooser)
            if ui(nodes,('Home','Notifications','Compose','New post','fab','compose_fab','Home timeline','tab_home'),PKG) is not None:
                if proc.wait(timeout=12)!=0:raise RuntimeError('native client authorization not confirmed')
                return
            if proc.poll() not in (None,0):raise RuntimeError('private Custom Tab sign-in refused')
            if proc.poll()==0 and not foregrounded and not any(n.get('package') in (PKG,browser) for n in nodes):
                d.shell('am','start','-a','android.intent.action.MAIN','-c','android.intent.category.LAUNCHER','-n',PKG+'/.MainActivity')
                foregrounded=True
            time.sleep(.3)
        # A Custom Tab closing is not evidence of the native exchange. Retain
        # only the stock activity class and fixed accessibility observations.
        activities=d.shell('dumpsys','activity','activities')
        foreground=re.search(rb'(?m)^\s*(?:topResumedActivity|mResumedActivity)[^\n]* org\.joinmastodon\.android/\.(MainActivity|OAuthActivity)(?:\s|})',activities)
        print('Mastodon return state:',{'native':any(n.get('package')==PKG for n in nodes),
              'chrome':any(n.get('package')=='com.android.chrome' for n in nodes),
              'activity':foreground[1].decode('ascii') if foreground else 'other',
              'controls':[v for v in ('Open','Authorize','Log in','Cancel','Home','Notifications','Get started','Continue','Choose an app','Skip','Close app','tab_home','btn_log_in','OK','Error') if ui(nodes,(v,)) is not None],
              'tabExited':proc.poll() is not None,'consentTapped':approved,
              'systemUI':any(n.get('package') in ('android','com.android.systemui','com.android.permissioncontroller') for n in nodes)},flush=True)
        raise RuntimeError('no signed-in native Mastodon timeline')


def post(d,marker,cast):
    recipient={'original':'labowner','social-phone':'socialphonereceiver'}[cast]
    tap(d,wait(d,'New post','Compose','compose_fab','fab'))
    tap(d,wait(d,'btn_visibility','Change post privacy','Post visibility'))
    first=wait(d,'Private mention','visibility_spinner','Visibility')
    if first.get('text')!='Private mention':
        spinner=wait(d,'visibility_spinner','Public','Quiet public','Followers only')
        tap(d,spinner);first=wait(d,'Private mention')
    tap(d,first)
    if (save:=ui(d.nodes(),('Save','Done','save_button','btn_save'),PKG)) is not None:tap(d,save)
    label=wait(d,'visibility_text1','visibility_text2')
    if label.get('text') not in ('Private mention','Everyone mentioned in the post'):
        raise RuntimeError('compose did not confirm private-mention visibility')
    tap(d,wait(d,'toot_text'));d.type('@'+recipient+' '+marker)
    label=wait(d,'visibility_text1','visibility_text2')
    if label.get('text') not in ('Private mention','Everyone mentioned in the post'):
        raise RuntimeError('private-mention visibility changed before publish')
    tap(d,wait(d,'Publish','publish','Post','publish_button'))
    wait(d,'Home','Notifications','Compose')


def paired(env, scratch, apk, suite, *, pilot=False):
    if suite not in ('mastodon-sso','mastodon-direct'):
        raise ValueError('unknown phone fixture')
    cast=env.get('PW_CASE_ROSTER','original')
    if cast not in ('original','social-phone') or (cast!='original' and suite!='mastodon-sso'):
        raise ValueError('incompatible Mastodon phone actor profile')
    if suite == 'mastodon-sso':
        # The phone starts its own login, without a browser grant or session.
        sp.run(['node',HERE/'web.cjs','--phone-enroll'],env=env,check=True,timeout=200)
    with device(env,scratch,apk,suite,boot_timeout=250) as d:
        sign_in(d,env)
        if pilot:
            print('Mastodon login-only pilot; not qualified',flush=True)
        else:
            marker='Phone parcel '+secrets.token_hex(6)
            post(d,marker,cast)
            sp.run(['node',HERE/'web.cjs','--phone-readback',marker],env=env,check=True,timeout=280)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('scratch',type=Path);p.add_argument('apk',type=Path)
    p.add_argument('--sso',action='store_true');p.add_argument('--pilot',action='store_true',help='handshake only; never score')
    a=p.parse_args(); apk=a.apk.resolve(strict=True); check_apk(apk)
    suite='mastodon-sso' if a.sso else 'mastodon-direct'; mode='sso' if a.sso else 'direct'
    scratch=a.scratch.resolve(strict=True)
    with fixture(a.image.resolve(strict=True),scratch,suite,social_phone_trace=True) as env:
        env['PW_SOCIAL_MODE']=mode
        paired(env,scratch,apk,suite,pilot=a.pilot)
