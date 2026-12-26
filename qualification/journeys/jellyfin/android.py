"""Use Jellyfin's stock player controls; compare its displayed stop time to a new Web session."""
import json
import os
from pathlib import Path
import re
import select
import struct
import subprocess as sp
import time

import progress
from android_device import device, stop
from android_ui import node_bounds, tap_node, deny_permission
from signed_android import APK_DIGESTS, PERMISSIONS, verify_apk

HERE = Path(__file__).resolve().parent
PKG = 'org.jellyfin.mobile'
from journey_routes import origin
ORIGIN = origin('jellyfin')
DIGEST = APK_DIGESTS['jellyfin']
SIGNER = 'd881796ed2a67ff6ef9f676828723c6b1fa18e09388962cba4abc4a594a69131'


def check_apk(apk):
    verify_apk(apk, DIGEST, SIGNER)


def label(n):
    return {' '.join(n.get(key,'').split()).casefold() for key in ('text','content-desc')}


def find(nodes, *names):
    return next((n for n in nodes if n.get('enabled') == 'true' and label(n).intersection(names)), None)


def tap(d,n):
    if n.get('package') not in (PKG,PERMISSIONS):raise RuntimeError('unexpected Jellyfin control')
    tap_node(d,n,n.get('package'))


def app_editors(nodes):
    return [n for n in nodes if n.get('package')==PKG and n.get('class')=='android.widget.EditText' and n.get('enabled')=='true']


def submit_server(d, field, mark, *, deadline=None):
    mark('phone-server-field')
    end=min(progress.horizon(20),deadline if deadline is not None else float('inf'))
    if field not in app_editors([field]):raise RuntimeError('wrong server field')
    focused=False
    while True:
        if time.monotonic()>=end:raise RuntimeError('server field did not settle')
        try:node_bounds(field)
        except RuntimeError:mark('server-geometry')
        else:
            if field.get('focused')=='true':break
            if not focused:
                mark('server-focus');tap(d,field);focused=True
        fields=app_editors(d.nodes())
        if len(fields)!=1:raise RuntimeError('missing original server field')
        field=fields[0]
    mark('server-type');d.type(ORIGIN)
    mark('phone-server-address')
    previous=None
    for _ in range(2):
        nodes=[n for n in d.nodes() if n.get('package')==PKG]
        editors=app_editors(nodes)
        # Compose can include a hint on its own line. Never accept a partial
        # authority or an additional URL in the field, or log the typed value.
        if len(editors)!=1:raise RuntimeError('ambiguous stock server field')
        lines=editors[0].get('text','').splitlines()
        if lines.count(ORIGIN)!=1 or sum(line.count('://') for line in lines)!=1:
            raise RuntimeError('stock server field did not retain the exact HTTPS origin')
        buttons=[n for n in nodes if 'connect' in label(n)]
        if len(buttons)>1 or (not buttons and editors[0].get('focused')!='true'):
            raise RuntimeError('ambiguous stock server submission')
        target=(node_bounds(editors[0]),node_bounds(buttons[0]) if buttons else None)
        if previous is not None and previous!=target:raise RuntimeError('moving stock server control')
        previous=target
    mark('phone-server-submit')
    if deadline is not None and time.monotonic()>=deadline:raise RuntimeError('late server submission')
    if buttons:tap(d,buttons[0])
    else:d.shell('input','keyevent',66)  # Pinned client's IME Go/Enter action.


def server_refusal(nodes):
    # Classify only visible app errors, never adb logs, addresses or codes.
    text=' '.join(s for n in nodes if n.get('package')==PKG for s in label(n))
    for category,words in (
            ('dns',('unable to resolve host','unknownhostexception','no address associated with hostname')),
            ('tls',('certificate','sslhandshakeexception','sslpeerunverifiedexception')),
            ('timeout',('timed out','sockettimeoutexception')),
            ('unreachable',('unable to reach','unable to connect','could not connect','unreachable'))):
        if any(word in text for word in words):return 'phone-server-'+category
    return None


def quick_connect(nodes):
    choices=[n for n in nodes if n.get('package')==PKG and n.get('enabled')=='true'
             and any(re.fullmatch(r'(?:(?:sign|log) in with |use )?quick connect',s) for s in label(n))]
    if not choices:return None
    if len(choices)!=1:raise RuntimeError('ambiguous Quick Connect control')
    node_bounds(choices[0])
    return choices[0]


def colors(d):
    data = d.cmd('exec-out','screencap'); w,h,fmt = struct.unpack_from('<III',data); offset=len(data)-4*w*h
    if not (200<=w<=4096 and 200<=h<=4096 and fmt in (1,2) and offset in (12,16)):
        raise ValueError('unexpected display layout')
    red=blue=count=0
    for y in range(h//3,2*h//3,20):
        for x in range(w//3,2*w//3,20):
            i = offset+4*(y*w+x); r,g,b = data[i:i+3]; count+=1
            red+=int(r>165 and g<70 and b<70); blue+=int(b>165 and g<70 and r<70)
    return red/count,blue/count


def control(nodes, name):
    return next((n for n in nodes if n.get('resource-id') == PKG+':id/'+name and n.get('enabled')=='true'), None)


def controls(d):
    end=progress.horizon(25)
    while time.monotonic()<end:
        nodes=d.nodes()
        if control(nodes,'exo_progress') is not None: return nodes
        frame=control(nodes,'exo_content_frame')
        if frame is not None:
            l,t,r,b=map(int,re.findall(r'\d+',frame.get('bounds')))
            d.shell('input','tap',(l+r)//2,t+(b-t)//4)
        time.sleep(.25)
    raise RuntimeError('no visible Jellyfin player timeline')


def position(nodes, name='exo_position'):
    n=control(nodes,name)
    m=re.fullmatch(r'(\d{1,2}):([0-5]\d)',n.get('text','') if n is not None else '')
    if not m: raise RuntimeError('missing clock on stock player')
    return 60*int(m[1])+int(m[2])


def button(nodes, action):
    n=control(nodes,'exo_play_pause')
    if n is None or action not in label(n): raise RuntimeError('unexpected player state; expected '+action)
    return n


def library_controls(app,prompts):
    # Diagnostic allowlist only. Never emit a device code, user-supplied
    # title, server address, hierarchy, error text or arbitrary string hash.
    labels=set().union(*(label(n) for n in app))
    flags=(bool(app),bool(prompts),any(n.get('class')=='android.webkit.WebView' for n in app),
           any(n.get('class')=='android.app.AlertDialog' for n in app),
           any(re.fullmatch(r'(?:(?:sign|log) in with |use )?quick connect',s) for s in labels),
           'field clock' in labels,'phone screening' in labels,'my media' in labels,
           'home' in labels,'continue' in labels,'got it' in labels,'ok' in labels,
           'play' in labels,'sign in' in labels,'retry' in labels,'close' in labels)
    return sum(1<<i for i,present in enumerate(flags) if present)


def login_controls(app,challenge):
    # Compare in memory only. Do not emit challenge values or derive IDs
    # from them. A dialog is not authority to dismiss or resubmit anything.
    labels=set().union(*(label(n) for n in app))
    codes={m[1] for s in labels if (m:=re.fullmatch(r'(?:enter code )?([0-9]{6})(?: to (?:login|sign in))?[.!]?',s))}
    flags=(bool(codes),challenge in codes,bool(codes-{challenge}),
           any('quick connect' in s and 'code' in s for s in labels),
           any('expired' in s for s in labels),any('invalid' in s for s in labels),
           any('unable to connect' in s for s in labels),any('incorrect' in s for s in labels),
           any('error' in s for s in labels),any('failed' in s for s in labels),
           any('denied' in s for s in labels),any('not authorized' in s for s in labels),
           any('try again' in s for s in labels),'cancel' in labels,
           any(n.get('clickable')=='true' and 'ok' in label(n) for n in app),
           any(n.get('password')=='true' for n in app))
    return sum(1<<i for i,present in enumerate(flags) if present)


def pending_login(app,challenge):
    # Observation, not selection. The original button can remain behind a
    # modal with the same title. Never resolve its geometry or touch either.
    flags=login_controls(app,challenge)
    if flags & 4:raise RuntimeError('changed device challenge after approval')
    if flags & 2:
        if any(s in ('code expired','invalid code','quick connect expired','quick connect denied')
               for n in app for s in label(n)):
            raise RuntimeError('device challenge refused after approval')
        return True
    return bool(library_controls(app,[]) & 16)


def library_action(app,phase,folder,mark=lambda _:None):
    # A returning library need not advertise its older clip under Latest.
    # Use the commissioned collection when the exact item is absent.
    targets={'library':(('field clock','detail'),(folder,'collection')),
             'collection':(('field clock','detail'),),
             'detail':(('play','player'),('play from start','player'))}
    for name,dest in targets[phase]:
        if not name:continue
        choices=[n for n in app if n.get('package')==PKG and n.get('enabled')=='true' and name in label(n)]
        if len(choices)>1:
            # A WebView may expose a card link and its caption with the
            # same text. Only a unique actionable link may disambiguate it.
            links=[n for n in choices if n.get('clickable')=='true']
            # The installed viewer is pinned to one folder containing one
            # video. WebView exposes both poster descriptions and caption
            # links; choose the visible caption, never the poster overlay.
            captions=[]
            if folder=='phone screening' and dest in ('collection','detail'):
                for n in choices:
                    if n.get('text','').strip().casefold()!=name:continue
                    try:bounds=node_bounds(n)
                    except RuntimeError:continue
                    l,t,r,b=bounds
                    if 8<=b-t<=100 and r-l>=24:captions.append(n)
            if len(captions)==1:
                choices=captions
            elif len(links)==1 and all(n is links[0] or n.get('clickable')=='false' for n in choices):
                choices=links
            elif phase=='library' and dest=='detail' and folder:
                mark('library-ambiguous');continue  # prefer the pinned folder to duplicate Latest cards
            else:
                if dest=='collection':
                    mark('folder-captions' if captions else 'folder-links' if links else 'folder-no-link')
                else:mark('ambiguous-item' if dest=='detail' else 'ambiguous-play')
                raise RuntimeError('ambiguous playback control')
        if choices:
            try:node_bounds(choices[0])
            except RuntimeError:
                mark('library-geometry');return None
            return dest,choices[0]
    return None


def play(d,person,approve=None,*,mark=lambda _:None,folder=None):
    mark('phone-connect')
    launched=d.shell('am','start','-W','-n',PKG+'/.MainActivity')
    if not re.search(rb'(?m)^Status: ok\r?$',launched):raise RuntimeError('Jellyfin launcher activity refused')
    phase='connect'; end=progress.horizon(150)
    manual=False; nodes=[]; app=[]; prompts=[]; dismissed=set();candidate=None;challenge=None
    while time.monotonic()<end:
        if phase=='player' and colors(d)[0]>.65: break
        try: nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            candidate=None
            continue  # The newly launched/transitioning activity may be between trees.
        if time.monotonic()>=end:raise RuntimeError('late Jellyfin activity')
        app=[n for n in nodes if n.get('package')==PKG]
        edits=app_editors(app)
        prompts=[n for n in nodes if n.get('package')==PERMISSIONS]
        if phase in ('library','collection','detail','player'):
            progress.diagnostic(25,1+('library','collection','detail','player').index(phase),library_controls(app,prompts))
            if phase=='library' and challenge is not None:
                progress.diagnostic(25,5,login_controls(app,challenge))
        if prompts:
            candidate=None;mark('permission-denial')
            kinds={kind for kind in ('notifications','nearby devices') if any(kind in s for n in prompts for s in label(n))}
            if len(kinds)!=1 or dismissed.intersection(kinds):continue
            if time.monotonic()>=end:raise RuntimeError('late permission control')
            if deny_permission(d,prompts):dismissed.update(kinds)
            continue
        if phase=='connect' and len(edits)==1:
            submit_server(d,edits[0],mark,deadline=end);phase='sign in'
        elif phase=='sign in' and (reason:=server_refusal(app)):
            mark(reason);raise RuntimeError('stock client refused the server')
        elif phase=='sign in' and approve is not None and (choice:=quick_connect(app)) is not None:
            mark('quick-connect');tap(d,choice);phase='device code'
        elif phase=='sign in' and approve is not None and not manual and (choice:=find(app,'manual login')) is not None:
            mark('phone-server-signin');tap(d,choice);manual=True
        elif phase=='device code':
            codes=[m[1] for n in app for s in label(n) if (m:=re.fullmatch(r'(?:enter code )?([0-9]{6})(?: to (?:login|sign in))?[.!]?',s))]
            if len(codes)>1:raise RuntimeError('ambiguous device challenge')
            if codes:
                mark('issuer-approval')
                if time.monotonic()>=end:raise RuntimeError('late device approval')
                progress.verified('phone','challenge')
                challenge=codes[0];approve(challenge);mark('phone-library');phase='library';end=progress.horizon(120)
        elif phase=='sign in' and approve is None and any(n.get('password')=='true' for n in edits):
            username=next((n for n in edits if n.get('password')!='true'), None)
            if username is not None:
                tap(d,username);d.type(person['Username']);d.shell('input','keyevent',61)
            else:
                tap(d,next(n for n in edits if n.get('password')=='true'))
            if not any(n.get('focused')=='true' and n.get('password')=='true' and n.get('package')==PKG for n in d.nodes()): raise RuntimeError('password field not focused')
            d.type(person['Pw']);d.shell('input','keyevent',66);phase='library'
        elif phase=='sign in' and approve is None and not manual and (choice:=find(app,person['Username'].casefold(),'manual login')) is not None:
            tap(d,choice);manual=True
        elif phase=='library' and approve is not None and pending_login(app,challenge):
            # A stale sign-in form can outlive the browser confirmation. Its
            # Continue button is not a welcome dismissal or a second grant.
            candidate=None
        elif phase in ('library','collection','detail') and (action:=library_action(app,phase,folder,mark)):
            dest,target=action
            current=(phase,dest,node_bounds(target),label(target))
            if current!=candidate:
                candidate=current;continue
            candidate=None;phase=dest
            mark({'collection':'phone-collection','detail':'phone-detail','player':'decoded-playback'}[phase])
            if time.monotonic()>=end:raise RuntimeError('late playback control')
            tap_node(d,target,PKG)
        else:
            candidate=None
            n=find(app,'got it','continue')
            if n is not None:
                key=(n.get('package'),n.get('resource-id'),frozenset(label(n)))
                if key not in dismissed:
                    mark('app-welcome')
                    if time.monotonic()>=end:raise RuntimeError('late welcome control')
                    dismissed.add(key);tap_node(d,n,PKG)
        time.sleep(.35)
    else:
        if approve is not None:
            names=('manual login','sign in','quick connect','sign in with quick connect','use quick connect','connect','unable to connect')
            witnessed=sorted({s for n in nodes for s in label(n) if s in names})
            if phase=='library':
                if prompts:mark('permission-denial')
                elif not app:mark('library-no-app')
                elif pending_login(app,challenge):mark('library-not-signed-in')
                elif any(n.get('class')=='android.webkit.WebView' for n in app):mark('library-webview')
                else:mark('library-native')
            if phase=='sign in':
                if app_editors(nodes):mark('phone-server-still-entry')
                elif any(n.get('package')==PKG for n in nodes):mark('phone-server-no-signin-controls')
            print('Phone navigation:',json.dumps({'phase':phase,'controls':witnessed,'manual':manual,'editors':sum(n.get('class')=='android.widget.EditText' for n in nodes)}),flush=True)
        raise RuntimeError('Jellyfin did not reach decoded red: '+phase)
    progress.verified('phone','content')
    mark('player-pause')
    nodes=controls(d)
    if position(nodes,'exo_duration')!=420 or position(nodes)>=60: raise RuntimeError('unexpected phone clip or start')
    tap(d,button(nodes,'pause')); paused=controls(d); button(paused,'play'); before=position(paused)
    time.sleep(2); paused=controls(d)
    if position(paused)!=before: raise RuntimeError('phone did not pause')
    mark('player-seek')
    slider=control(paused,'exo_progress'); l,t,r,b=map(int,re.findall(r'\d+',slider.get('bounds')))
    y=(t+b)//2
    d.shell('input','swipe',l+int((r-l)*max(.02,before/420)),y,l+int((r-l)*.36),y,500)
    paused=controls(d); after=position(paused)
    if not 135<=after<=165: raise RuntimeError(f'seek position was {after}s; expected blue interval near 151s')
    tap(d,button(paused,'play'))
    # The controller darkens the video while paused. Judge decoded color on the playing
    # surface after it clears, not on the overlay or solely from the timeline clock.
    deadline=progress.horizon(17)
    while colors(d)[1]<=.65:
        if time.monotonic()>=deadline: raise RuntimeError(f'no decoded blue while playing after seek to {after}s')
        time.sleep(.4)
    time.sleep(2.5); running=controls(d)
    if position(running)<after+2: raise RuntimeError('phone did not resume advancing')
    tap(d,button(running,'pause')); final=controls(d);button(final,'play');stopped=position(final)
    d.review(PKG)
    progress.verified('phone','readback')
    mark('player-stop')
    d.shell('input','keyevent',4)
    for _ in (iter(int,1) if progress.supervised() else range(12)):
        if colors(d)[1]<.1:break
        time.sleep(.5)
    else: raise RuntimeError('phone did not exit playback')
    print(f'Phone: paused at {before}s, sought to {after}s (blue), resumed, stopped at {stopped}s',flush=True)
    return stopped


def signed_out(app):
    # The native client can return to the server picker instead of the
    # login screen. Neither view replaces the independent zero-device check.
    if any(label(n)&{'sign out','user menu','p0-media-phone-viewer','field clock'} for n in app):return False
    if quick_connect(app) is not None:return True
    editors=app_editors(app)
    buttons=[n for n in app if 'connect' in label(n)]
    if len(editors)==len(buttons)==1 and editors[0].get('password')=='false':
        node_bounds(editors[0]);node_bounds(buttons[0]);return True
    return False


def retire(d,home,mark):
    mark('phone-paired')
    marker=home/'playback-paired'
    temp=home/'playback-paired.tmp'
    with temp.open('xb') as f:
        os.fchmod(f.fileno(),0o600);f.write(b'jellyfin.phone-play\n')
    temp.rename(marker)
    end=progress.horizon(15)
    while os.path.lexists(marker):
        if time.monotonic()>=end:raise RuntimeError('server pairing not witnessed')
        time.sleep(.2)
    for stage,names in (('phone-user-menu',{'settings','user menu','p0-media-phone-viewer'}),
                        ('phone-sign-out',{'sign out'}),('phone-signed-out',set())):
        mark(stage);end=progress.horizon(35)
        while True:
            app=[n for n in d.nodes() if n.get('package')==PKG and n.get('enabled')=='true']
            matches=[n for n in app if label(n)&names]
            if time.monotonic()>=end or len(matches)>1:raise RuntimeError('missing or ambiguous logout control')
            if matches:
                tap_node(d,matches[0],PKG)
                break
            if stage=='phone-signed-out':
                if signed_out(app):
                    progress.verified('phone','retired')
                    break
                if find(app,'sign out') is not None:mark('logout-still-menu')
                elif find(app,'manual login','sign in','log in') is not None:mark('logout-login')
                elif find(app,'select server','add server','choose server','select a server') is not None:mark('logout-selector')
                elif app:mark('logout-other')
                else:mark('logout-no-app')
            time.sleep(.3)


def paired(env,scratch,apk,*,mark=lambda _:None):
    mark('paired-browser')
    sso=env.get('PW_JELLYFIN_MODE')=='sso'
    returning='PW_CA_RETURN_PHONE' in env
    if returning and (not sso or env['PW_CA_RETURN_PHONE']!='jellyfin.phone-play' or env.get('PW_CASE_ROSTER')!='media-phone'):
        raise PermissionError('wrong playback enrollment')
    proc=sp.Popen(['node',HERE/('paired-sso.cjs' if sso else 'paired.cjs')],env=env,stdin=sp.PIPE,stdout=sp.PIPE,text=True)
    awaiting_stop=False
    def approve(code):
        nonlocal awaiting_stop
        proc.stdin.write(f'pair {code}\n');proc.stdin.flush()
        if not select.select([proc.stdout],[],[],progress.bound(110))[0] or proc.stdout.readline().strip()!='CONFIRMED device':
            raise RuntimeError('phone challenge not confirmed')
        awaiting_stop=True
    try:
        setup_timeout = 145 if sso else 210
        if not select.select([proc.stdout],[],[],progress.bound(setup_timeout))[0] or proc.stdout.readline().strip()!='READY library': raise RuntimeError('private library setup failed')
        person=None
        if not sso:
            f=Path(env['PW_SITE'])/'mobile-member'; person=json.loads(f.read_text());f.unlink()
        mark('emulator-start')
        with device(env,scratch,apk,'jellyfin',mark=mark) as d:
            # Both fresh and returning media-phone browsers verify the exact folder and single film.
            folder='phone screening' if sso and env.get('PW_CASE_ROSTER')=='media-phone' else None
            stopped=play(d,person,approve if sso else None,mark=mark,folder=folder);del person
            if returning:retire(d,Path(env['PW_SITE']),mark)
            mark('web-resume')
            awaiting_stop=False
            out,_=proc.communicate(f'stopped:{stopped}\n',timeout=progress.bound(90))
            if proc.returncode:
                mark({71:'web-resume-identity',72:'web-resume-control',73:'web-resume-clock',
                      74:'web-resume-decode',75:'web-resume-denial'}.get(proc.returncode,'web-resume'))
                raise RuntimeError('fresh browser resume failed')
            if json.loads(out).get('journey')!='jellyfin-stock-phone-to-web':raise RuntimeError('fresh browser resume failed')
            if returning:
                evidence=json.loads(out)
                if evidence['deviceS256'] is not True or evidence['webVisitorStatus']!=404 or evidence['stop']!=stopped:
                    raise RuntimeError('incomplete playback handoff')
                with (Path(env['PW_SITE'])/'observed').open('xb') as f:
                    os.fchmod(f.fileno(),0o600);f.write(b'jellyfin.phone-play\n')
            else:print(out.strip(),flush=True)
    finally:
        try:
            # A phone failure after CONFIRMED must not look like a playback
            # receipt. EOF rejects the pending read and lets the paired browser
            # close contexts and seal its own events before emergency cleanup.
            if awaiting_stop and proc.poll() is None:
                try:
                    proc.stdin.close()
                    proc.wait(timeout=progress.bound(15))
                except (OSError,sp.TimeoutExpired):pass
        finally:stop(proc)
