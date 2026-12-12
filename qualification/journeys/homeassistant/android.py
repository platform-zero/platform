"""Stock Companion controls the trigger; a separate browser verifies recorder history."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import subprocess as sp
import time

from android_vm import device, IMAGE, stop

HERE = Path(__file__).resolve().parent
PKG = 'io.homeassistant.companion.android.minimal'
URL = 'https://home-native.p0.home.arpa'
SSO_URL = 'https://home.p0.home.arpa'
APK = '0e8b7adc7430d3ff414b711d5ad25881c94df442fbce5952b70e580c7f208783'
SIGNER = '11194ba809b42ddf0e1a7dec6842a59c7ff1119c5482e95febffd5c6014daa5a'


def check_apk(apk):
    sdk = Path(os.environ['ANDROID_HOME'])
    if hashlib.sha256(apk.read_bytes()).hexdigest() != APK:
        raise ValueError('not the Home Assistant 2026.10.1 minimal release')
    info = sp.check_output([sdk/'build-tools/36.0.0/apksigner','verify','--print-certs',apk], text=True)
    if re.findall(r'^Signer #\d+ certificate SHA-256 digest: (\w+)$', info, re.M) != [SIGNER]:
        raise ValueError('unexpected Companion signer')
    if not (sdk/IMAGE/'system.img').is_file():
        raise ValueError('missing compatible AVD image')


def labels(n):
    return {s.replace('\u00a0', ' ').strip().casefold() for k in ('text','content-desc') if (s := n.get(k))}


def labelled(nodes, *texts):
    keys = {s.casefold() for s in texts}
    return next((n for n in nodes if n.get('enabled') == 'true' and labels(n) & keys), None)


def bounds(n):
    return tuple(map(int, re.findall(r'-?\d+', n.get('bounds'))))


def tap(d,n):
    x,y,r,b = bounds(n)
    d.shell('input','tap',(x+r)//2,(y+b)//2)


def launch(d):
    d.shell('am','start','-n',PKG+'/io.homeassistant.companion.android.launch.LaunchActivity')


def onboard(d,member,approve=None):
    launch(d)
    stage = 'welcome'; end = time.monotonic()+130
    while time.monotonic()<end:
        nodes=d.nodes(); editors=[n for n in nodes if n.get('class')=='android.widget.EditText' and n.get('enabled')=='true']
        if stage=='welcome':
            n=labelled(nodes,'Connect to my Home Assistant server')
            if n is not None: tap(d,n);stage='discovery'
        elif stage=='discovery':
            n=labelled(nodes,'Enter address manually');
            if n is not None: tap(d,n);stage='address'
        elif stage=='address' and len(editors)==1:
            tap(d,editors[0]);d.type(SSO_URL if approve else URL);d.shell('input','keyevent',66);stage='connect'
        elif stage in ('connect','authorize'):
            if len(editors)>=2 and any(n.get('password')=='true' for n in editors):
                if approve: raise RuntimeError('unexpected Companion password fallback')
                tap(d,editors[0]);d.type(member['username'])
                # Focusing the first field opens the IME and moves the second field.
                # Follow the form's focus order instead of tapping its old bounds.
                d.shell('input','keyevent',61)
                if not any(n.get('focused')=='true' and n.get('password')=='true' for n in d.nodes()):
                    raise RuntimeError('password field did not receive focus')
                d.type(member['password']);d.shell('input','keyevent',66);stage='registration'
            elif approve and any(SSO_URL+'/auth/oidc/device' in labels(n) for n in nodes):
                codes={s for n in nodes for s in labels(n) if re.fullmatch(r'\d{6}',s)}
                if len(codes)==1: approve(codes.pop());stage='registration';end=time.monotonic()+75
            elif stage=='connect':
                n=labelled(nodes,'Connect')
                if n is not None:tap(d,n);stage='authorize'
        elif stage=='registration':
            if labelled(nodes,'Overview','Open sidebar','Open menu') is not None: return
            n=labelled(nodes,'Save','Got it','Do not share my location','Do not allow','Continue','Finish','Next','Done',"Don’t allow","Don't allow")
            if n is not None: tap(d,n)
        time.sleep(.3)
    raise RuntimeError('Companion did not complete '+stage)


def check_resident(d, title='House resident'):
    d.shell('am','start','-a','android.intent.action.VIEW','-d','homeassistant://navigate/profile','-p',PKG)
    end=time.monotonic()+30
    while time.monotonic()<end:
        nodes=d.nodes()
        if labelled(nodes,title) is not None and labelled(nodes,'Log out') is not None:
            return
        time.sleep(.3)
    raise RuntimeError('commissioned resident profile not visible in Companion')


def trigger(d, dashboard_path='house-controls', dashboard_title='House controls'):
    # Supported Companion navigation URI opens the dashboard inside the stock app.
    d.shell('am','start','-a','android.intent.action.VIEW','-d','homeassistant://navigate/'+dashboard_path+'/hall','-p',PKG)
    start=time.monotonic(); end=start+60
    opened_sidebar=selected_dashboard=False; nodes=[]; row=[]
    while time.monotonic()<end:
        nodes=[n for n in d.nodes() if n.get('package')==PKG]
        n=labelled(nodes,'Hall switch');lamp=labelled(nodes,'Porch lamp')
        if n is not None and lamp is not None:
            _,y,_,b=bounds(n); row=[s for s in nodes if s.get('checkable')=='true' and y<=(bounds(s)[1]+bounds(s)[3])//2<=b]
            if len(row)==1 and row[0].get('checked')=='false':tap(d,row[0]);break
        elif not selected_dashboard and time.monotonic()-start>=8:
            # After a profile view, the existing WebView may retain that route.
            # Navigate through the stock sidebar if the deep link did not land.
            dashboard=labelled(nodes,dashboard_title) if opened_sidebar else None
            menu=labelled(nodes,'Open sidebar','Open menu')
            if dashboard is not None:
                tap(d,dashboard);selected_dashboard=True
            elif menu is not None and not opened_sidebar:
                tap(d,menu);opened_sidebar=True
        time.sleep(.3)
    else:
        visible=('Hall switch','Porch lamp','House controls','Open sidebar','Open menu','Overview','Log out')
        print('Companion dashboard observation:',{
            'controls':[s for s in visible if labelled(nodes,s) is not None],
            'hallRowControls':len(row),'openedSidebar':opened_sidebar,'selectedDashboard':selected_dashboard,
        },flush=True)
        raise RuntimeError('unchecked hall control not visible in Companion')
    def lamp_on():
        nodes=d.nodes();n=labelled(nodes,'Porch lamp')
        if n is None:return False
        _,y,_,b=bounds(n)
        return any(s.get('checked')=='true' and y<=(bounds(s)[1]+bounds(s)[3])//2<=b for s in nodes)

    # Let the stock WebView observe the state update before backgrounding it;
    # the only action is the single tap above. Independent recorder readback follows.
    for stage in ('before backgrounding','after Companion resumed'):
        end=time.monotonic()+30
        while time.monotonic()<end:
            if lamp_on():break
            time.sleep(.3)
        else:raise RuntimeError('automated result not shown '+stage)
        if stage=='before backgrounding':
            d.shell('input','keyevent',3);launch(d)


def paired(env,scratch,apk):
    sso=env.get('PW_HA_MODE')=='sso'
    separate=sso and env.get('PW_CASE_ROSTER')=='home-phone'
    proc=sp.Popen(['node',HERE/('paired-sso.cjs' if sso else 'paired.cjs')],env=env,stdin=sp.PIPE,stdout=sp.PIPE,text=True)
    def expect(line):
        if not select.select([proc.stdout],[],[],150)[0] or proc.stdout.readline().strip()!=line:
            raise RuntimeError('unexpected paired browser state')
    def approve(code):
        # This is the visible pairing challenge, not an OIDC/HA authorization code.
        proc.stdin.write('pair '+code+'\n');proc.stdin.flush();expect('CONFIRMED device')
    try:
        expect('READY resident')
        member=None
        if not sso:
            f=Path(env['PW_SITE'])/'resident-login.json'; member=json.loads(f.read_text());f.unlink()
        with device(env,scratch,apk,'homeassistant-sso' if sso else 'homeassistant') as d:
            onboard(d,member,approve if sso else None);del member
            if sso: check_resident(d,'House phone resident' if separate else 'House resident')
            if separate: trigger(d,'phone-controls','Phone house controls')
            else: trigger(d)
            out,_=proc.communicate('phone-toggled\n',timeout=75)
            if proc.returncode or json.loads(out).get('journey')!='homeassistant-companion-to-web-history':
                raise RuntimeError('browser did not observe phone-triggered recorder transition')
            print(out.strip(),flush=True)
    finally: stop(proc)
