"""Stock Companion controls the trigger; a separate browser verifies recorder history."""
import json
from pathlib import Path
import re
import select
import subprocess as sp
import time

import progress
from android_device import device, stop
from signed_android import APK_DIGESTS, LAUNCHER, PERMISSIONS, verify_apk
from android_ui import deny_permission, node_bounds, tap_node

HERE = Path(__file__).resolve().parent
PKG = 'io.homeassistant.companion.android.minimal'
from journey_routes import origin
URL = origin('home-native')
SSO_URL = origin('home')
APK = APK_DIGESTS['homeassistant']
SIGNER = '11194ba809b42ddf0e1a7dec6842a59c7ff1119c5482e95febffd5c6014daa5a'


def check_apk(apk):
    verify_apk(apk, APK, SIGNER)


def labels(n):
    return {' '.join(s.split()).casefold() for k in ('text','content-desc') if (s := n.get(k))}


def labelled(nodes, *texts):
    keys = {s.casefold() for s in texts}
    return next((n for n in nodes if n.get('enabled') == 'true' and labels(n) & keys), None)


def bounds(n):
    return tuple(map(int, re.findall(r'-?\d+', n.get('bounds'))))


def tap(d,n):
    tap_node(d,n,PKG)


def launch(d):
    status=d.shell('am','start','-W','-a','android.intent.action.MAIN','-c','android.intent.category.LAUNCHER',
                   '-n',PKG+'/io.homeassistant.companion.android.launch.LaunchActivity')
    if not re.search(rb'(?m)^Status: ok\r?$',status):
        raise RuntimeError('Companion launcher activity refused')


def welcome_blocker(d,nodes):
    # Interpret only fixed system facts; never emit a dumpsys or UI tree.
    try: window=d.shell('dumpsys','window','policy')[:32768]
    except RuntimeError: window=b''
    if re.search(rb'\b(?:mShowingLockscreen|mKeyguardShowing|isStatusBarKeyguard|showingAndNotOccluded)=true\b',window):
        return 'welcome-keyguard'
    packages={n.get('package') for n in nodes}
    if LAUNCHER in packages: return 'welcome-launcher'
    if PERMISSIONS in packages: return 'welcome-permission'
    if 'com.android.systemui' in packages: return 'welcome-system-ui'
    return 'welcome-other-activity'


def sidebar_button(nodes):
    # The shipped frontend localizes ui.sidebar.sidebar_toggle as “Sidebar toggle”.
    button=labelled(nodes,'Sidebar toggle')
    return button if button is not None else labelled(nodes,'Open sidebar','Open menu')


def onboard(d,member,approve=None,*,mark=lambda _:None):
    mark('welcome-launch');launch(d)
    mark('welcome'); stage = previous = 'welcome'; started=time.monotonic(); end=progress.horizon(130)
    nodes=[]; saw_tree=False; reopened=False
    while time.monotonic()<end:
        if stage!=previous: mark(stage);previous=stage
        try: nodes=d.nodes()
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable': raise
            continue  # Wait for a fresh tree through stock activity transitions.
        if time.monotonic()>=end:break
        saw_tree=True
        app=[n for n in nodes if n.get('package')==PKG]
        editors=[n for n in app if n.get('class')=='android.widget.EditText' and n.get('enabled')=='true']
        if stage=='welcome':
            n=labelled(app,'Connect to my Home Assistant server')
            if n is not None: tap(d,n);stage='discovery'
            elif not reopened and not app and time.monotonic()-started>=5 and any(n.get('package')==LAUNCHER for n in nodes):
                # Launcher can regain focus after am reports a successful cold
                # start. Re-open only the stock activity, before any app input.
                mark('welcome-foreground-relaunch');reopened=True;launch(d);mark('welcome')
        elif stage=='discovery':
            n=labelled(app,'Enter address manually')
            if n is not None: tap(d,n);stage='address'
        elif stage in ('address','address-focus','address-confirm'):
            if not editors:continue
            if len(editors)!=1 or editors[0].get('password')=='true':
                raise RuntimeError('unexpected Companion address editor')
            field=editors[0];node_bounds(field)
            if stage=='address':
                address_id=field.get('resource-id')
                tap(d,field);stage='address-focus'
            elif field.get('resource-id')!=address_id:
                raise RuntimeError('changed Companion address editor')
            elif field.get('focused')=='true':
                address=SSO_URL if approve else URL
                if stage=='address-focus':
                    d.type(address);stage='address-confirm'
                elif field.get('text')==address:
                    d.shell('input','keyevent',66);stage='connect'
        elif stage in ('connect','authorize'):
            if len(editors)>=2 and any(n.get('password')=='true' for n in editors):
                if approve: raise RuntimeError('unexpected Companion password fallback')
                tap(d,editors[0]);d.type(member['username'])
                # Focusing the first field opens the IME and moves the second field.
                # Follow the form's focus order instead of tapping its old bounds.
                d.shell('input','keyevent',61)
                if not any(n.get('package')==PKG and n.get('focused')=='true' and n.get('password')=='true' for n in d.nodes()):
                    raise RuntimeError('password field did not receive focus')
                d.type(member['password']);d.shell('input','keyevent',66);stage='registration'
            elif approve and any(SSO_URL+'/auth/oidc/device' in labels(n) for n in app):
                codes={s for n in app for s in labels(n) if re.fullmatch(r'\d{6}',s)}
                if len(codes)>1:raise RuntimeError('ambiguous Companion device challenge')
                if len(codes)==1:
                    mark('device-confirmation')
                    if time.monotonic()>=end:break
                    progress.verified('phone','challenge')
                    approve(codes.pop());stage='registration';end=progress.horizon(75)
            elif stage=='connect':
                n=labelled(app,'Connect')
                if n is not None:tap(d,n);stage='authorize'
        elif stage=='registration':
            if labelled(app,'Overview') is not None or sidebar_button(app) is not None: return
            if any(n.get('package')==PERMISSIONS for n in nodes):
                if not deny_permission(d,nodes):raise RuntimeError('unexpected registration permission')
            else:
                n=labelled(app,'Save','Got it','Do not share my location','Do not allow','Continue','Finish','Next','Done',"Don’t allow","Don't allow")
                if n is not None: tap(d,n)
        time.sleep(.3)
    if stage=='welcome':
        if not saw_tree: mark('welcome-no-tree')
        elif not any(n.get('package')==PKG for n in nodes): mark(welcome_blocker(d,nodes))
        else: mark('welcome-no-button')
    raise RuntimeError('Companion did not complete '+stage)


def check_resident(d, title='House resident', *, mark=lambda _:None):
    # Keep the just-authorized WebView. The sidebar displays the resident too,
    # but only the actual profile contains both the name and Log out.
    started=time.monotonic();end=progress.horizon(55)
    linked=sidebar=selected=False
    issue='profile-no-tree';previous=None;candidate=None
    while time.monotonic()<end:
        if issue!=previous:
            mark(issue);previous=issue
        try:
            nodes=[n for n in d.nodes() if n.get('package')==PKG]
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            candidate=None
            continue
        member=labelled(nodes,title)
        signed_in=labelled(nodes,'Log out') is not None
        if member is not None and signed_in:
            return
        menu=sidebar_button(nodes)
        dashboard=labelled(nodes,'Overview','Hall switch','Phone house controls','House controls')
        # The drawer slides over the dashboard. A single tree may expose the
        # right label at a transient coordinate over a different destination.
        prior,candidate=candidate,None
        if signed_in:
            issue='profile-unconfirmed-member'
        elif member is not None:
            issue='profile-no-signout'
            if sidebar and not selected:
                candidate=('resident',bounds(member))
                if prior==candidate:
                    tap(d,member);selected=True
        elif not nodes:
            issue='profile-not-foreground'
        elif menu is not None or dashboard is not None:
            issue='profile-dashboard-retained'
            # Prefer the stock read-only profile route on a recognized dashboard.
            # Use the drawer only when the sidebar is the sole navigation cue.
            if not sidebar and not linked and menu is not None and dashboard is None:
                candidate=('menu',bounds(menu))
                if prior==candidate:
                    tap(d,menu);sidebar=True
            elif not linked and not selected and time.monotonic()-started>=10:
                # One supported navigation fallback, only from a known dashboard.
                mark('profile-dashboard-retained')
                status=d.shell('am','start','-W','-a','android.intent.action.VIEW','-d','homeassistant://navigate/profile','-p',PKG)
                if not re.search(rb'(?m)^Status: ok\r?$',status):
                    raise RuntimeError('Companion profile navigation refused')
                linked=True
        elif labelled(nodes,'Unable to connect','Error','Retry','Could not connect') is not None:
            issue='profile-connection-error'
        else:
            issue='profile-other-view'
        time.sleep(.3)
    mark(issue)
    raise RuntimeError('commissioned resident profile not visible in Companion')


def controls(nodes):
    """Both rows must have one distinct, visible switch in the Companion card."""
    if labelled(nodes,'House controls') is None:return None
    rows=[]
    for name in ('Hall switch','Porch lamp'):
        labels_=[n for n in nodes if labelled([n],name) is not None]
        if len(labels_)!=1:return None
        _,top,_,bottom=bounds(labels_[0])
        switches=[s for s in nodes if s.get('checkable')=='true' and s.get('enabled')=='true'
                  and top<=(bounds(s)[1]+bounds(s)[3])//2<=bottom]
        if len(switches)!=1:return None
        switch=switches[0]
        left,y,right,b=bounds(switch)
        if not (0<=left<right<=720 and 0<=y<b<=1280):return None
        rows.append(switch)
    if bounds(rows[0])[3]>bounds(rows[1])[1]:return None
    return rows


def trigger(d, dashboard_path='house-controls', dashboard_title='House controls', *, mark=lambda _:None,
            uncertain=lambda:None):
    # Choose the exact dashboard: the Web and phone fixtures deliberately
    # share their row labels. Never tap a switch on the default Overview.
    start=time.monotonic(); end=progress.horizon(60)
    opened_sidebar=selected_dashboard=linked=False; previous=None
    def foreground():
        try:return [n for n in d.nodes() if n.get('package')==PKG]
        except RuntimeError as err:
            if str(err)!='Android accessibility tree unavailable':raise
            return []
    while time.monotonic()<end:
        nodes=foreground()
        if selected_dashboard or linked:
            # While the drawer is closing the right control can already be in
            # the tree with transient coordinates. Require two settled reads.
            rows=controls(nodes)
            if rows and all(s.get('checked')=='false' for s in rows):
                current=tuple(map(bounds,rows))
                if current==previous:break
                previous=current
            else:previous=None
        else:
            dashboard=labelled(nodes,dashboard_title) if opened_sidebar else None
            menu=sidebar_button(nodes)
            if dashboard is not None:
                mark('dashboard-controls');tap(d,dashboard);selected_dashboard=True
            elif menu is not None and not opened_sidebar:
                mark('dashboard-navigation');tap(d,menu);opened_sidebar=True
            elif time.monotonic()-start>=10 and labelled(nodes,'Log out','Overview','Phone house controls','Web house controls') is not None:
                mark('dashboard-navigation')
                d.shell('am','start','-a','android.intent.action.VIEW','-d','homeassistant://navigate/'+dashboard_path+'/hall','-p',PKG)
                linked=True
        time.sleep(.3)
    else:
        raise RuntimeError('settled unchecked controls not visible in Companion')
    mark('phone-trigger')
    try:
        tap(d,rows[0])  # The only switch action. Even a lost adb receipt is final.
        for stage in ('phone-transition','phone-resume'):
            mark(stage)
            if stage=='phone-resume':
                d.shell('input','keyevent',3);launch(d)
            end=progress.horizon(30)
            while time.monotonic()<end:
                current=controls(foreground())
                if current and all(s.get('checked')=='true' for s in current):break
                time.sleep(.3)
            else:raise RuntimeError('automated result not shown: '+stage)
    except (RuntimeError,sp.TimeoutExpired):
        # A recorded write can diagnose a UI failure, never turn it into a pass.
        uncertain()
        raise


def paired(env,scratch,apk,*,mark=lambda _:None):
    mark('paired-browser')
    sso=env.get('PW_HA_MODE')=='sso'
    separate=sso and env.get('PW_CASE_ROSTER')=='home-phone'
    proc=sp.Popen(['node',HERE/('paired-sso.cjs' if sso else 'paired.cjs')],env=env,stdin=sp.PIPE,stdout=sp.PIPE,text=True)
    waiting=False
    def expect(line):
        if not select.select([proc.stdout],[],[],progress.bound(150))[0] or proc.stdout.readline().strip()!=line:
            raise RuntimeError('unexpected paired browser state')
    def approve(code):
        # This is the visible pairing challenge, not an OIDC/HA authorization code.
        nonlocal waiting
        waiting=False
        proc.stdin.write('pair '+code+'\n');proc.stdin.flush();expect('CONFIRMED device')
        waiting=True
    def uncertain():
        nonlocal waiting
        if not sso:return
        waiting=False
        try:
            out,_=proc.communicate('phone-uncertain\n',timeout=progress.bound(75))
            if proc.returncode==0 and out=='RECORDED transition\n':mark('phone-recorded')
        except (OSError,sp.TimeoutExpired):pass
    try:
        expect('READY resident')
        waiting=sso
        member=None
        if not sso:
            f=Path(env['PW_SITE'])/'resident-login.json'; member=json.loads(f.read_text());f.unlink()
        mark('emulator-start')
        with device(env,scratch,apk,'homeassistant-sso' if sso else 'homeassistant',mark=mark) as d:
            onboard(d,member,approve if sso else None,mark=mark);del member
            if sso:
                check_resident(d,'House phone resident' if separate else 'House resident',mark=mark)
                progress.verified('phone','paired')
            mark('dashboard-navigation')
            if separate: trigger(d,'phone-controls','Phone house controls',mark=mark,uncertain=uncertain)
            else: trigger(d,mark=mark,uncertain=uncertain)
            d.review(PKG)
            waiting=False
            mark('browser-readback');out,_=proc.communicate('phone-toggled\n',timeout=progress.bound(75))
            if proc.returncode or json.loads(out).get('journey')!='homeassistant-companion-to-web-history':
                raise RuntimeError('browser did not observe phone-triggered recorder transition')
            progress.verified('phone','readback')
            if 'PW_CA_RETURN_PHONE' in env:
                evidence=json.loads(out)
                if (not separate or evidence.get('deviceS256') is not True or evidence.get('deviceConfirmed') is not True
                        or evidence.get('trigger')!='input_boolean.phone_hall_switch'
                        or evidence.get('result')!='input_boolean.phone_porch_lamp'
                        or evidence.get('webUserList')!='unauthorized' or evidence.get('transition')!='off→on'):
                    raise RuntimeError('incomplete phone control evidence')
                with (Path(env['PW_SITE'])/'observed').open('xb') as receipt:
                    receipt.write(b'homeassistant.phone-trigger\n')
            else:print(out.strip(),flush=True)
    finally:
        try:
            if waiting and proc.poll() is None:
                # EOF while awaiting a challenge or switch is a refusal, not
                # a submission. Let the browser close and seal before stop.
                try:
                    proc.stdin.close()
                    proc.wait(timeout=progress.bound(15))
                except (OSError,sp.TimeoutExpired):pass
        finally:stop(proc)
