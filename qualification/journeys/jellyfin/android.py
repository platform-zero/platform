"""Use Jellyfin's stock player controls; compare its displayed stop time to a new Web session."""
import json
from pathlib import Path
import re
import select
import struct
import subprocess as sp
import time

from android_device import device, stop
from android_ui import node_bounds
from signed_android import verify_apk

HERE = Path(__file__).resolve().parent
PKG = 'org.jellyfin.mobile'
from journey_routes import origin
ORIGIN = origin('jellyfin')
DIGEST = 'f9f4b3ab46cc9434df811194c2d4351417f4db83a4c1a0facd0a662d69533f7f'
SIGNER = 'd881796ed2a67ff6ef9f676828723c6b1fa18e09388962cba4abc4a594a69131'


def check_apk(apk):
    verify_apk(apk, DIGEST, SIGNER)


def label(n):
    return {' '.join(n.get(key,'').split()).casefold() for key in ('text','content-desc')}


def find(nodes, *names):
    return next((n for n in nodes if n.get('enabled') == 'true' and label(n).intersection(names)), None)


def tap(d,n):
    x,y,r,b = map(int,re.findall(r'-?\d+',n.get('bounds'))); d.shell('input','tap',(x+r)//2,(y+b)//2)


def app_editors(nodes):
    return [n for n in nodes if n.get('package')==PKG and n.get('class')=='android.widget.EditText' and n.get('enabled')=='true']


def submit_server(d, field, mark):
    mark('phone-server-field')
    node_bounds(field)
    if field.get('focused')!='true':tap(d,field)
    d.type(ORIGIN)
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
    end=time.monotonic()+25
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


def play(d,person,approve=None,*,mark=lambda _:None):
    mark('phone-connect')
    launched=d.shell('am','start','-W','-n',PKG+'/.MainActivity')
    if not re.search(rb'(?m)^Status: ok\r?$',launched):raise RuntimeError('Jellyfin launcher activity refused')
    phase='connect'; end=time.monotonic()+150
    manual=False; nodes=[]; dismissed=set()
    while time.monotonic()<end:
        if phase=='player' and colors(d)[0]>.65: break
        try: nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            continue  # The newly launched/transitioning activity may be between trees.
        app=[n for n in nodes if n.get('package')==PKG]
        edits=app_editors(app)
        if phase=='connect' and len(edits)==1:
            submit_server(d,edits[0],mark);phase='sign in'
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
                mark('issuer-approval');approve(codes[0]);mark('phone-library');phase='library';end=time.monotonic()+120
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
        elif phase=='library' and (item:=find(app,'field clock')) is not None:
            tap(d,item);phase='detail'
        elif phase=='detail' and (go:=find(app,'play','play from start')) is not None:
            mark('decoded-playback');tap(d,go);phase='player'
        else:
            # User may decline optional nearby-device and notification permissions.
            prompts=[n for n in nodes if n.get('package') in ('com.android.permissioncontroller','com.google.android.permissioncontroller')]
            n=find(prompts,"don't allow",'don’t allow','do not allow')
            if n is None:n=find(app,'got it','continue')
            if n is not None:
                key=(n.get('package'),n.get('resource-id'),frozenset(label(n)))
                if key in dismissed:raise RuntimeError('repeated phone prompt')
                dismissed.add(key);tap(d,n)
        time.sleep(.35)
    else:
        if approve is not None:
            names=('manual login','sign in','quick connect','sign in with quick connect','use quick connect','connect','unable to connect')
            witnessed=sorted({s for n in nodes for s in label(n) if s in names})
            if phase=='sign in':
                if app_editors(nodes):mark('phone-server-still-entry')
                elif any(n.get('package')==PKG for n in nodes):mark('phone-server-no-signin-controls')
            print('Phone navigation:',json.dumps({'phase':phase,'controls':witnessed,'manual':manual,'editors':sum(n.get('class')=='android.widget.EditText' for n in nodes)}),flush=True)
        raise RuntimeError('Jellyfin did not reach decoded red: '+phase)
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
    deadline=time.monotonic()+17
    while colors(d)[1]<=.65:
        if time.monotonic()>=deadline: raise RuntimeError(f'no decoded blue while playing after seek to {after}s')
        time.sleep(.4)
    time.sleep(2.5); running=controls(d)
    if position(running)<after+2: raise RuntimeError('phone did not resume advancing')
    tap(d,button(running,'pause')); final=controls(d);button(final,'play');stopped=position(final)
    d.review(PKG)
    mark('player-stop')
    d.shell('input','keyevent',4)
    for _ in range(12):
        if colors(d)[1]<.1:break
        time.sleep(.5)
    else: raise RuntimeError('phone did not exit playback')
    print(f'Phone: paused at {before}s, sought to {after}s (blue), resumed, stopped at {stopped}s',flush=True)
    return stopped


def paired(env,scratch,apk,*,mark=lambda _:None):
    mark('paired-browser')
    sso=env.get('PW_JELLYFIN_MODE')=='sso'
    proc=sp.Popen(['node',HERE/('paired-sso.cjs' if sso else 'paired.cjs')],env=env,stdin=sp.PIPE,stdout=sp.PIPE,text=True)
    def approve(code):
        proc.stdin.write(f'pair {code}\n');proc.stdin.flush()
        if not select.select([proc.stdout],[],[],110)[0] or proc.stdout.readline().strip()!='CONFIRMED device':
            raise RuntimeError('phone challenge not confirmed')
    try:
        setup_timeout = 145 if sso else 210
        if not select.select([proc.stdout],[],[],setup_timeout)[0] or proc.stdout.readline().strip()!='READY library': raise RuntimeError('private library setup failed')
        person=None
        if not sso:
            f=Path(env['PW_SITE'])/'mobile-member'; person=json.loads(f.read_text());f.unlink()
        mark('emulator-start')
        with device(env,scratch,apk,'jellyfin') as d:
            stopped=play(d,person,approve if sso else None,mark=mark);del person
            mark('web-resume')
            out,_=proc.communicate(f'stopped:{stopped}\n',timeout=90)
            if proc.returncode:
                mark({71:'web-resume-identity',72:'web-resume-control',73:'web-resume-clock',
                      74:'web-resume-decode',75:'web-resume-denial'}.get(proc.returncode,'web-resume'))
                raise RuntimeError('fresh browser resume failed')
            if json.loads(out).get('journey')!='jellyfin-stock-phone-to-web':raise RuntimeError('fresh browser resume failed')
            print(out.strip(),flush=True)
    finally:stop(proc)
