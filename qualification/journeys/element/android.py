"""Element X APK admission for the private chat journey (official upstream F-Droid release)."""
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess as sp
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'journey_core'))
import progress
from android_device import device
from android_ui import ChromeRefusal, control_bounds, hide_keyboard, matches as ui_matches, node_bounds, tab_failure, tab_process, wait_chrome
from signed_android import APK_DIGESTS, BROWSER, LAUNCHER, PERMISSIONS, verify_apk


PKG='io.element.android.x'
from journey_routes import host
HOST=host('matrix')
# Element X 26.12.0, F-Droid x86_64. Shared with the LiveKit phone case.
APK_SHA=APK_DIGESTS['element']
SIGNER='6a2fdc3148049ce0d5c6e85010723b83fb207d20c7477f5c22ac53c877e92d47'

def preflight(apk):
    verify_apk(apk, APK_SHA, SIGNER)


def labels(nodes,pkg):
    return {v for n in nodes if n.get('package')==pkg for v in (n.get('text'),n.get('content-desc')) if v}


def signin_stage(step):
    if step in ('return-chats','return-other','return-no-tree'):return 'issuer-return'
    if step=='return-permission':return 'return-onboarding'
    if step in ('proposal-geometry','proposal-context'):return 'reply-proposal'
    return step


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
    if BROWSER in packages:return 'return-browser'
    if LAUNCHER in packages:return 'return-launcher'
    if PERMISSIONS in packages:return 'return-permission'
    return 'return-other'


def message_nodes(nodes,label):
    # Element X 26.12 TimelineItemTextView wraps both text renderers in a
    # Box with contentDescription=plainText. Count a nested text leaf once,
    # never coalesce siblings, separate bubbles or a composer and a bubble.
    hits=[n for n in nodes if n.get('package')==PKG and label in (n.get('text'),n.get('content-desc'))]
    wrappers=set()
    for box in hits:
        if (box.get('content-desc')!=label or box.get('text') or
                box.get('class')!='android.view.View' or not hasattr(box,'iter')):
            continue
        children=[n for n in box.iter('node') if n is not box and
                  label in (n.get('text'),n.get('content-desc'))]
        if len(children)!=1:continue
        leaf=children[0]
        if (leaf not in hits or leaf.get('class')!='android.widget.TextView' or
                leaf.get('text')!=label or leaf.get('content-desc')):continue
        x,y,r,b=node_bounds(box)
        left,top,right,bottom=node_bounds(leaf)
        if x<=left and y<=top and right<=r and bottom<=b:
            wrappers.add(id(box))
    return [n for n in hits if id(n) not in wrappers]


def wait_for_proposal(d,inv):
    # A timeline bubble is not a control. Use the same structural identity
    # here as at swipe and readback, without combining separate observations.
    deadline=progress.horizon(45)
    while time.monotonic()<deadline:
        nodes=d.nodes()
        proposals=message_nodes(nodes,inv['hello'])
        if (len(proposals)>1 or message_nodes(nodes,inv['reply']) or
                proposals and proposals[0].get('class')=='android.widget.EditText'):
            raise RuntimeError('unexpected Element proposal')
        if proposals and {inv['name'],inv['author']}<=labels(nodes,PKG):
            node_bounds(proposals[0])
            if time.monotonic()<deadline:return
            break
    raise RuntimeError('missing original decrypted Element proposal')


def reply_view(d,inv):
    nodes=[n for n in d.nodes() if n.get('package')==PKG]
    if not {inv['name'],inv['hello']}<=labels(nodes,PKG):
        raise RuntimeError('wrong Element reply view')
    return nodes,message_nodes(nodes,inv['reply'])


def quote_proposal(d,inv,*,mark=lambda _:None):
    mark('reply-proposal')
    # Element X's horizontal swipe on the incoming row opens its native Reply
    # composer. Bind the gesture to one stable proposal in this room, not a
    # coordinate relative to the bottom of a moving timeline.
    deadline=progress.horizon(16)
    previous=None
    for _ in (iter(int,1) if progress.supervised() else range(4)):
        nodes,replies=reply_view(d,inv)
        if replies or inv['author'] not in labels(nodes,PKG) or 'Close' in labels(nodes,PKG):
            mark('proposal-context')
            raise RuntimeError('unexpected Element proposal view')
        matches=message_nodes(nodes,inv['hello'])
        if len(matches)!=1 or matches[0].get('class')=='android.widget.EditText':
            mark('proposal-ambiguous')
            raise RuntimeError('expected one proposal')
        try:bounds=node_bounds(matches[0])
        except RuntimeError:
            mark('proposal-geometry')
            raise
        if previous==bounds:break
        previous=bounds
    else:
        mark('proposal-geometry')
        raise RuntimeError('unsettled Element proposal')
    x,y,r,b=bounds
    start=(x+r)//2
    if start+210>=720:
        mark('proposal-geometry')
        raise RuntimeError('no room for Element reply gesture')
    mark('reply-preview')
    if time.monotonic()>=deadline:raise RuntimeError('stale Element proposal')
    d.shell('input','swipe',start,(y+b)//2,start+210,(y+b)//2,320)
    nodes,replies=reply_view(d,inv)
    if replies:raise RuntimeError('unexpected Element draft')
    check_quote(nodes,inv,composing=True)
    edit_field(d,nodes)


def check_quote(nodes,inv,*,composing):
    # There is one original proposal and one explicit quoted preview. The
    # response itself must still occur exactly once, never twice.
    def matches(label):
        return sum(label in (n.get('text'),n.get('content-desc')) for n in nodes)
    if (len(message_nodes(nodes,inv['hello']))!=2 or matches('In reply to '+inv['author'])!=1 or
            matches('Close')!=int(composing)):
        raise RuntimeError('unbound Element reply')


def send_once(d,inv,*,mark=lambda _:None):
    quote_proposal(d,inv,mark=mark)
    mark('reply-draft')
    d.type(inv['reply'])
    hide_keyboard(d)
    # Verify the pending text belongs only to this room's composer. The IME
    # can move Send. Use one settled target, not a fresh label lookup at tap.
    deadline=progress.horizon(16)
    previous=None
    for _ in (iter(int,1) if progress.supervised() else range(4)):
        nodes,replies=reply_view(d,inv)
        if len(replies)!=1 or replies[0].get('class')!='android.widget.EditText':
            raise RuntimeError('unexpected Element draft')
        check_quote(nodes,inv,composing=True)
        bounds=control_bounds(nodes,PKG,'Send message')
        if previous==bounds:break
        previous=bounds
    else:raise RuntimeError('unsettled Element send control')
    x,y,r,b=bounds
    if time.monotonic()>=deadline:raise RuntimeError('stale Element draft')
    d.shell('input','tap',(x+r)//2,(y+b)//2)


def reply_checkpoint(d,inv,*,mark=lambda _:None):
    # The peer has seen a single encrypted event and verified the denial.
    # Two fresh trees must agree. Never wait out or hide a duplicate bubble.
    mark('reply-checkpoint')
    for _ in range(2):
        nodes,replies=reply_view(d,inv)
        if len(replies)!=1 or replies[0].get('class')=='android.widget.EditText':
            mark('reply-duplicate' if len(replies)>1 else 'reply-missing')
            raise RuntimeError('expected one visible Element reply')
        check_quote(nodes,inv,composing=False)
    d.review(PKG)


def focus_empty_field(d, deadline, *, recovery=False):
    """Only type into the current, focused native editor, never the old activity."""
    tapped=False
    while time.monotonic()<deadline:
        try:nodes=d.nodes()
        except RuntimeError as exc:
            if str(exc)!='Android accessibility tree unavailable':raise
            continue
        fields=[n for n in nodes if n.get('package')==PKG and n.get('class')=='android.widget.EditText']
        if len(fields)>1:raise RuntimeError('ambiguous Element editor')
        if fields and fields[0].get('enabled')=='true':
            field=fields[0]
            if field.get('text')!='' or (recovery and 'Enter your recovery key' not in labels(nodes,PKG)):
                raise RuntimeError('unexpected Element input state')
            node_bounds(field)
            if time.monotonic()>=deadline:break
            if field.get('focused')=='true':return
            if not tapped:
                edit_field(d,nodes);tapped=True
        time.sleep(.2)
    raise RuntimeError('Element editor did not receive focus')


def edit_field(d,nodes=None):
    if nodes is None:nodes=d.nodes()
    fields=[n for n in nodes if n.get('package')==PKG and n.get('class')=='android.widget.EditText']
    if len(fields)!=1: raise RuntimeError('expected a single Element X input')
    x,y,r,b=node_bounds(fields[0])
    if fields[0].get('focused')!='true':
        d.shell('input','tap',(x+r)//2,(y+b)//2)


def submit_server(d):
    # The IME can resize this form after address entry. A settled button is
    # actionable only on a tree still showing the exact intended homeserver.
    hide_keyboard(d)
    deadline=progress.horizon(16)
    previous=None
    while time.monotonic()<deadline:
        try:nodes=d.nodes()
        except RuntimeError as exc:
            if str(exc)!='Android accessibility tree unavailable':raise
            previous=None
            continue
        fields=[n for n in nodes if n.get('package')==PKG and n.get('class')=='android.widget.EditText']
        if len(fields)!=1 or fields[0].get('text')!=HOST:raise RuntimeError('unexpected Element homeserver')
        node_bounds(fields[0])
        bounds=control_bounds(nodes,PKG,'Continue')
        if time.monotonic()>=deadline:break
        if bounds==previous:
            d.tap('Continue',package=PKG,nodes=nodes)
            return
        previous=bounds
    raise RuntimeError('unsettled Element homeserver control')


def home(d,env,direct=False,device_key=None,*,mark=lambda _:None):
    mark('homeserver-entry')
    d.shell('am','start','-n',PKG+'/.MainActivity')
    d.tap('Sign in manually',package=PKG);d.tap('Clear',package=PKG)
    focus_empty_field(d,progress.horizon(16));d.type(HOST);submit_server(d)
    mark('secure-custom-tab')
    try:
        # This only locates the Custom Tab. The driver requires Chromium's
        # target-specific TLS security state before releasing credentials.
        wait_chrome(d,{host('matrix-auth' if direct else 'auth')},source=PKG)
    except ChromeRefusal as exc:
        if exc.stage!='chrome-no-tab':mark(exc.stage)
        raise
    mark('issuer-return')
    options=('--direct',) if direct else ()
    with tab_process(d,env,HERE/'custom-tab.cjs',*options) as proc:
        def note_tab_failure():
            failure=tab_failure('element',proc.poll())
            if failure is not None:mark(failure)
        end=progress.horizon(240); entered=False; reopened=False; launcher_since=None
        view='issuer-return'
        dismissed=set()
        def dismiss_once(prompt,button):
            if prompt not in dismissed:
                dismissed.add(prompt)
                d.tap(button,package=PKG,nodes=nodes)
        while time.monotonic()<end:
            try: nodes=d.nodes()
            except RuntimeError as err:
                if str(err)!='Android accessibility tree unavailable':raise
                view='return-no-tree';mark(view);continue
            if time.monotonic()>=end:break
            texts=labels(nodes,PKG)
            current=return_view(nodes)
            if current!=view:
                view=current;mark(view)
            if view!='return-launcher':launcher_since=None
            if {'Chats','Start chat'}<=texts:
                if proc.poll()!=0 and proc.wait(timeout=progress.bound(12))!=0:
                    note_tab_failure()
                    raise RuntimeError('native MAS authorization not confirmed')
                return
            if not entered and device_key and 'Confirm your digital identity' in texts and 'Use recovery key' in texts:
                mark('device-recovery')
                d.tap('Use recovery key',package=PKG,nodes=nodes);d.find('Enter your recovery key',package=PKG)
                focus_empty_field(d,min(end,progress.horizon(16)),recovery=True)
                d.type(device_key.replace(' ',''));entered=True
                hide_keyboard(d);d.tap('Continue',package=PKG)
            elif entered and 'Done' in texts: dismiss_once('recovery','Done')
            elif 'Not now' in texts:
                prompts=texts & {'Help improve Element X','Allow notifications and never miss a message','Choose how to receive notifications'}
                if len(prompts)>1:raise RuntimeError('ambiguous Element onboarding')
                if prompts:dismiss_once(prompts.pop(),'Not now')
            elif {'Error','OK'}<=texts and any(t.startswith('An error occurred, you may not receive notifications') for t in texts):dismiss_once('notifications-error','OK')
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


def stage(proc,phase,timeout,*,mark=None):
    # Do not print browser page bodies, exception payloads or auth handoffs.
    end=progress.horizon(timeout)
    steps={b'STEP '+s.encode('ascii')+b'\n':s for s in json.loads((HERE/'reply-stages.json').read_bytes())} if phase=='received' else {}
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout,selectors.EVENT_READ)
        while time.monotonic()<end and sel.select(progress.bound(max(0,end-time.monotonic()))):
            line=proc.stdout.readline(4096)
            if not line or len(line)>=4096 or time.monotonic()>=end:break
            if mark and line in steps:mark(steps[line])
            if line.startswith(b'PAIR '):
                data=json.loads(line[5:]);
                if data.get('phase')!=phase:raise RuntimeError('out-of-order browser evidence')
                return data
    raise RuntimeError('missing browser evidence: '+phase)


def accept_invitation(d,name,alice):
    required={name,f'{alice} (@{alice}:{HOST}) invited you','Accept'}
    end=progress.horizon(45);previous=None
    while time.monotonic()<end:
        nodes=d.nodes()
        if not required<=labels(nodes,PKG):
            previous=None
            continue
        position=control_bounds(nodes,PKG,'Accept')
        if previous==position:
            if time.monotonic()>=end:break
            d.tap('Accept',package=PKG,nodes=nodes)
            deadline=progress.horizon(16)
            while time.monotonic()<deadline:
                view=d.nodes()
                if {name,'Add attachment'}<=labels(view,PKG):
                    if any(len(ui_matches(view,PKG,key))!=1 for key in (name,'Add attachment')):
                        raise RuntimeError('ambiguous Element room composer')
                    if time.monotonic()<deadline:return
            raise RuntimeError('missing original Element room composer')
        previous=position
    raise RuntimeError('missing stable original invitation')


def inviter(env):
    rosters=json.loads((HERE/'case-actors.json').read_text())
    return rosters[env.get('PW_CASE_ROSTER','original')]['member-a']


def commission_phone(env, *, direct, verify_device):
    """First use of a fresh disposable member only. Never replace existing recovery."""
    site=Path(env['PW_SITE'])
    if any(os.path.lexists(site/name) for name in ('phone-device-key','phone-issuer','member-b-enrolled.json')):
        raise RuntimeError('refuse repeated phone commissioning')
    # The site is a disposable private handoff directory. An uncertain
    # submission is terminal even if the browser wrote no result files.
    with (site/'phone-commissioning').open('xb'):
        pass
    if verify_device:
        f=site/'phone-device-key'
        try:
            sp.run(['node',HERE/'phone-member.cjs',*(['--direct'] if direct else [])],env=env,check=True,timeout=progress.bound(240))
            with os.fdopen(os.open(f,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as handoff:
                meta=os.fstat(handoff.fileno())
                if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or meta.st_uid!=os.getuid() or
                        stat.S_IMODE(meta.st_mode)!=0o600 or meta.st_size>128):
                    raise RuntimeError('unsafe Element recovery handoff')
                key=handoff.read(129).decode('ascii')
            if not re.fullmatch('[1-9A-HJ-NP-Za-km-z]{46,50}',key.replace(' ','')):
                raise RuntimeError('invalid Element recovery handoff')
            return key
        finally:
            f.unlink(missing_ok=True)
    if not direct: sp.run(['node',HERE/'issuer-enroll.cjs'],env=env,check=True,timeout=progress.bound(200))
    return None


def retire(env,journey,room,mark,events=()):
    site=Path(env['PW_SITE'])
    if env.get('PW_CA_RETURN_PHONE')!=journey:raise PermissionError('wrong device retirement')
    def receipt(name,body):
        with os.fdopen(os.open(site/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as out:out.write(body.encode())
    mark('chat-paired');receipt('conversation' if events else 'call-room','\n'.join([room,*events,'']))
    receipt('chat-paired',journey+'\n');until=progress.horizon(25)
    while os.path.lexists(site/'chat-paired'):
        if time.monotonic()>=until:raise TimeoutError('no device witness')
        time.sleep(.2)
    mark('chat-account');sp.run(['node',HERE/'phone-member.cjs','retire'],env=env,check=True,timeout=progress.bound(200))
    receipt('observed',journey+'\n')


def run(env,scratch,apk,*,direct=False,verify_device=False,mark=lambda _:None):
    alice=inviter(env)
    start=time.monotonic()
    mark('issuer-enrollment')
    key=commission_phone(env,direct=direct,verify_device=verify_device)
    mark('emulator-start')
    with device(env,scratch,apk,'element-direct' if direct else 'element',boot_timeout=300,mark=mark) as d:
        # Keep low-information return states under the issuer handoff. Use
        # the bounded exit slots for the stages before and after the swipe.
        steps=progress.Journey('element.phone-reply')
        steps.once('login',home,d,env,direct,key,mark=lambda step:mark(signin_stage(step)))
        progress.verified('phone','server')
        mark('encrypted-room-invite')
        p=sp.Popen(['node',HERE/'paired-web.cjs',*(['--direct'] if direct else [])],env=env,stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0)
        try:
            inv=stage(p,'invited',180)
            steps.once('accept',accept_invitation,d,inv['name'],alice)
            progress.verified('phone','paired')
            p.stdin.write(b'joined\n');sent=stage(p,'sent',70)
            mark('message-decryption')
            inv['author']=alice
            steps.once('decrypt',wait_for_proposal,d,inv)
            progress.verified('phone','content')
            steps.once('reply',send_once,d,inv,mark=lambda step:mark(signin_stage(step)))
            mark('reply-and-denial')
            p.stdin.write(b'replied\n');res=stage(p,'received',80,mark=mark)
            mark('reply-receipt')
            if res['room']!=inv['room'] or res['webEvent']!=sent['webEvent'] or res['phoneEvent']==sent['webEvent']:raise RuntimeError('room/event acknowledgement mismatch')
            if res.get('outsider')!=403: raise RuntimeError('missing independent phone-room admission denial')
            mark('reply-close')
            p.stdin.close()  # No further phases: tell the browser peer to release its input pipe.
            if p.wait(timeout=progress.bound(20))!=0:raise RuntimeError('browser readback failed')
            steps.once('checkpoint',reply_checkpoint,d,inv,mark=mark);steps.finish()
            progress.verified('phone','readback')
            if 'PW_CA_RETURN_PHONE' in env:
                if direct or not verify_device:raise PermissionError('unexpected phone grant')
                retire(env,'element.phone-reply',res['room'],mark,(sent['webEvent'],res['phoneEvent']))
        finally:
            p.stdin.close();
            if p.poll() is None:p.terminate()
            try:p.wait(timeout=10)
            except sp.TimeoutExpired:p.kill();p.wait()
            p.stdout.close()
    print(json.dumps({'journey':'element-x-direct' if direct else 'element-x','outsider':res['outsider'],'result':'pass','room':res['room'],'webEvent':res['webEvent'],'phoneEvent':res['phoneEvent'],'seconds':round(time.monotonic()-start,1)}),flush=True)
