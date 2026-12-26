#!/usr/bin/env python3
"""Pinned official Mastodon: native OAuth return and a phone-only private mention."""
import argparse
import json
import os
import re
from pathlib import Path
import secrets
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
import progress
from android_device import device
from android_ui import ChromeRefusal, tab_failure, tab_process, tap_node, wait_chrome
from signed_android import APK_DIGESTS, BROWSER, PERMISSIONS, verify_apk
from disposable_vm import fixture
from scoped import suite_for

PKG = 'org.joinmastodon.android'
from journey_routes import host
HOST = host('social')
APK_SHA = APK_DIGESTS['mastodon']
SIGNER = 'a3f19b26da3fe12b0285685f6ecc41515e6a9adcc5530b47c95d847cdae4a7e8'


def check_apk(apk):
    verify_apk(apk, APK_SHA, SIGNER)


def ui(nodes, names, package=None):
    return next((n for n in nodes if n.get('enabled')=='true' and (not package or n.get('package')==package)
                 and {n.get('text',''),n.get('content-desc',''),n.get('resource-id','').split('/')[-1]}.intersection(names)),None)


def tap(d,n):
    tap_node(d,n,PKG)


def wait(d,*names,package=PKG,timeout=40):
    end=progress.horizon(timeout)
    while time.monotonic()<end:
        n=ui(d.nodes(),names,package)
        if n is not None:return n
        time.sleep(.25)
    raise RuntimeError('missing expected visible Mastodon control: '+names[0])


def handoff_button(nodes):
    # Chromium can ask before handing the OAuth URI back to Mastodon. A
    # page with the same words is not the browser's native message banner.
    chrome=[n for n in nodes if n.get('package')==BROWSER]
    titles=[n for n in chrome if n.get('resource-id')==BROWSER+':id/message_title' and
            ' '.join(n.get('text','').replace('\u2068','').replace('\u2069','').split())==
            'This site wants to open the Mastodon app']
    choices=[]
    if len(titles)==1:
        choices.extend(n for n in chrome if n.get('resource-id')==BROWSER+':id/message_primary_button' and
                       n.get('text') in ('Open','Open Mastodon'))
    system=[n for n in nodes if n.get('package')=='android']
    if any(n.get('text') in ('Mastodon','Open Mastodon','Open with Mastodon') for n in system):
        choices.extend(n for n in system if n.get('text') in ('Open','Open Mastodon','Just once'))
    if len(choices)>1 or len(titles)>1:raise RuntimeError('ambiguous Mastodon return')
    return choices[0] if choices else None


def notification_denial(nodes):
    # Android can expose the dialog before its buttons are enabled. A
    # second request may use a permanent denial on this disposable clone.
    system=[n for n in nodes if n.get('package')==PERMISSIONS]
    def text(n):
        return ' '.join(n.get('text','').replace('\u2068','').replace('\u2069','').split()).casefold()
    questions=[text(n) for n in system if text(n).startswith('allow ') and ' to ' in text(n)]
    if not questions:return None
    if questions!=['allow mastodon to send you notifications?']:
        raise RuntimeError('unexpected Mastodon permission')
    deny=[n for n in system if n.get('resource-id') in (
        PERMISSIONS+':id/permission_deny_button',PERMISSIONS+':id/permission_deny_and_dont_ask_again_button')
        and text(n).replace('’',"'")=="don't allow"]
    if len(deny)>1:raise RuntimeError('ambiguous notification denial')
    return deny[0] if deny and deny[0].get('enabled')=='true' else None


def sign_in(d,env,*,mark=lambda _:None):
    d.shell('am','start','-n',PKG+'/.MainActivity')
    tap(d,wait(d,'btn_log_in','Log in'))
    mark('server-chooser')
    wait(d,'Welcome back')
    nodes=d.nodes(); entry=next((n for n in nodes if n.get('package')==PKG and n.get('class')=='android.widget.EditText' and n.get('enabled')=='true'),None)
    if entry is not None:tap(d,entry)
    else:
        # 2.13.5 renders Server URL, but its floating-hint edit is not in the
        # accessibility tree before focus. Verify the pinned chooser geometry.
        if d.shell('wm','size').strip()!=b'Physical size: 720x1280':raise RuntimeError('unexpected native chooser size')
        d.shell('input','tap',245,275)
    mark('server-address')
    d.type(HOST);d.shell('input','keyevent',66)
    mark('server-lookup')
    print('Mastodon native server submitted',flush=True)
    def select_server(nodes):
        if ui(nodes,(HOST,),PKG) is None:return None
        button=ui(nodes,('Next','btn_next'),PKG)
        if button is not None:mark('server-next')
        return button
    try:
        wait_chrome(d,{HOST},source=PKG,select_server=select_server)
    except ChromeRefusal as exc:
        mark('browser-prompt' if exc.stage=='chrome-no-tab' else exc.stage)
        raise
    consent_path=Path(env['PW_SITE'])/'mastodon-consent-ready'
    mark('browser-issuer')
    with tab_process(d,env,HERE/'phone-login.cjs') as proc:
        end=progress.horizon(190); approved=False; foregrounded=False; chosen=False; denied=False
        while time.monotonic()<end:
            try:nodes=d.nodes()
            except RuntimeError as exc:
                if str(exc)!='Android accessibility tree unavailable':raise
                mark('chrome-no-tree');continue
            if any(n.get('package')==PERMISSIONS for n in nodes):
                mark('native-permission')
                if not denied and (button:=notification_denial(nodes)) is not None:
                    tap_node(d,button,PERMISSIONS);denied=True
                time.sleep(.3);continue
            authorize=ui(nodes,('Authorize','Allow'),BROWSER)
            if not approved and authorize is not None and consent_path.is_file():
                if consent_path.read_bytes()!=b'authorize\n':raise RuntimeError('invalid consent witness')
                mark('native-return')
                tap_node(d,authorize,BROWSER);approved=True;consent_path.unlink()
                continue
            if approved and not chosen:
                chooser=handoff_button(nodes)
                if chooser is not None:
                    mark('native-chooser')
                    tap_node(d,chooser,chooser.get('package'));chosen=True;continue
            if ui(nodes,('Home','Notifications','Compose','New post','fab','compose_fab','Home timeline','tab_home'),PKG) is not None:
                mark('native-confirm')
                if not approved or proc.wait(timeout=progress.bound(12))!=0:
                    mark(tab_failure('mastodon',proc.returncode) or 'native-confirm')
                    raise RuntimeError('native client authorization not confirmed')
                return
            if proc.poll() not in (None,0):
                mark(tab_failure('mastodon',proc.returncode) or 'browser-issuer')
                raise RuntimeError('private Custom Tab sign-in refused')
            if proc.poll()==0 and not foregrounded and not any(n.get('package') in (PKG,BROWSER) for n in nodes):
                d.shell('am','start','-a','android.intent.action.MAIN','-c','android.intent.category.LAUNCHER','-n',PKG+'/.MainActivity')
                foregrounded=True
            time.sleep(.3)
        if any(n.get('package')==PERMISSIONS for n in nodes):mark('native-permission')
        elif any(n.get('package')==BROWSER for n in nodes):mark('native-browser')
        elif any(n.get('package')==PKG for n in nodes):mark('native-app')
        else:mark('native-other')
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
    tap(d,wait(d,'toot_text'))
    editor=wait(d,'toot_text')
    if editor.get('focused')!='true':raise RuntimeError('unfocused post editor')
    text='@'+recipient+' '+marker
    d.type(text)
    editor=wait(d,'toot_text')
    if editor.get('text')!=text or editor.get('focused')!='true':raise RuntimeError('wrong mention')
    label=wait(d,'visibility_text1','visibility_text2')
    if label.get('text') not in ('Private mention','Everyone mentioned in the post'):
        raise RuntimeError('private-mention visibility changed before publish')
    d.review(PKG)
    tap(d,wait(d,'Publish','publish','Post','publish_button'))
    wait(d,'Home','Notifications','Compose')


PHONE='mastodon.phone-mention'


def private(home,name,data):
    with (home/name).open('xb') as f:
        os.fchmod(f.fileno(),0o600);f.write(data)


def prepare(home):
    g=json.loads((home/'grant.json').read_bytes())
    b=g['binding']
    if b['journey']!=PHONE or not re.fullmatch('[0-9a-f]{12}',g['tag']):raise PermissionError('invalid phone grant')
    for role,user in [('owner','socialphonereceiver'),('reader','socialphoneposter'),('outsider','socialphonevisitor')]:
        if g[role]['user']!=user or g[role]['subject']!=b['native'][user]['sub']:raise PermissionError('wrong phone actor')
    private(home,'social-bindings',json.dumps(b['native']).encode())
    private(home,'mastodon-phone-profile',json.dumps({k:g['reader'][k] for k in ('secret','password')}).encode())
    return 'Phone parcel '+g['tag']


def paired_token(home,mark):
    mark('social-paired');marker=home/'social-paired'
    private(home,'pair.tmp',(PHONE+'\n').encode());(home/'pair.tmp').rename(marker)
    end=progress.horizon(20)
    while os.path.lexists(marker):
        if time.monotonic()>=end:raise RuntimeError('no mobile token proof')
        time.sleep(.2)
    if not re.fullmatch(rb'[1-9][0-9]{0,19}',(home/'phone-app-id').read_bytes()):raise RuntimeError('missing paired app')


def paired(env, scratch, apk, suite, *, pilot=False, mark=lambda _:None):
    if suite not in ('mastodon-sso','mastodon-direct'):
        raise ValueError('unknown phone fixture')
    cast=env.get('PW_CASE_ROSTER','original')
    if cast not in ('original','social-phone') or (cast!='original' and suite!='mastodon-sso'):
        raise ValueError('incompatible Mastodon phone actor profile')
    returning='PW_CA_RETURN_PHONE' in env
    if returning:
        if pilot or cast!='social-phone' or env['PW_CA_RETURN_PHONE']!=PHONE or 'PW_CA_FRESH' in env:raise PermissionError('wrong phone cohort')
        home=Path(env['PW_SITE']);marker=prepare(home)
    elif suite == 'mastodon-sso':
        mark('issuer-enrollment')
        # The phone starts its own login, without a browser grant or session.
        sp.run(['node',HERE/'web.cjs','--phone-enroll'],env=env,check=True,timeout=progress.bound(200))
    mark('emulator-start')
    with device(env,scratch,apk,suite,boot_timeout=250,mark=mark) as d:
        mark('phone-signin')
        steps=progress.Journey('mastodon.phone-mention') if not pilot else None
        if steps:steps.once('login',sign_in,d,env,mark=mark)
        else:sign_in(d,env,mark=mark)
        progress.verified('phone','server')
        if pilot:
            print('Mastodon login-only pilot; not qualified',flush=True)
        else:
            if not returning:marker='Phone parcel '+secrets.token_hex(6)
            mark('phone-post')
            steps.once('post',post,d,marker,cast)
            if returning:paired_token(home,mark)
            mark('web-readback')
            steps.once('readback',sp.run,['node',HERE/'web.cjs','--phone-readback',marker],env=env,check=True,
                       timeout=progress.bound(280),stdout=sp.DEVNULL if returning else None)
            steps.finish()
            progress.verified('phone','readback')
    if returning:private(home,'observed',(PHONE+'\n').encode())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('scratch',type=Path);p.add_argument('apk',type=Path)
    p.add_argument('--sso',action='store_true');p.add_argument('--pilot',action='store_true',help='handshake only; never score')
    a=p.parse_args(); apk=a.apk.resolve(strict=True); check_apk(apk)
    mode='sso' if a.sso else 'direct'
    suite=suite_for(HERE,mode,client='stock-android')
    scratch=a.scratch.resolve(strict=True)
    with fixture(a.image.resolve(strict=True),scratch,suite,social_phone_trace=True) as env:
        env['PW_SOCIAL_MODE']=mode
        paired(env,scratch,apk,suite,pilot=a.pilot)
