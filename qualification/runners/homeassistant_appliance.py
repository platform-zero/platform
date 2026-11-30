"""v2 worker and phase reader for the disposable HA case. No resume or user-supplied input paths."""
from contextlib import ExitStack
from datetime import datetime
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import sys
import tempfile
from types import SimpleNamespace

HERE=Path(__file__).resolve().parent
P=SimpleNamespace(**runpy.run_path(str(HERE/'homeassistant_participation.py')))
need,raw,save,read,sha=P.need,P.raw,P.save,P.read,P.sha
KEY='homeassistant--workflow--web--browser'
HOSTS=('auth.p0.home.arpa','keycloak-auth.p0.home.arpa','home.p0.home.arpa')
ROLES={'owner':'labowner','regular':'homereader'}
PHASES=('install','reboot','restore')
HEX=r'[0-9a-f]{64}'
UUID=r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
CERT=rb'-----BEGIN CERTIFICATE-----\n(?:[a-zA-Z0-9+/=]+\n)+-----END CERTIFICATE-----\n'
ACTIONS=('owner-creation','core-settings','integration','analytics-choice','regular-account','regular-credential')
ISSUER=('initial-login','new-password','enroll-totp','redeem-mail')

def load(p): return P.json.loads(read(p),object_pairs_hook=P.unique)
def pin(v): return isinstance(v,str) and re.fullmatch(HEX,v) is not None


def unpack(data,phase,policy):
    need(phase in PHASES and pin(policy) and len(data)<=16384)
    site,pol,owner,regular,*tail=data.split(b'\n',7);leaves,rest=tail[:3],tail[3]
    need(pol.decode()==policy and all(re.fullmatch(UUID,x.decode('ascii')) for x in (site,owner,regular)) and owner!=regular and all(pin(x.decode()) for x in leaves))
    extra=b'((?:[0-9a-f]{64}\n){4})([0-9a-f]{64})\n('+CERT+b')' if phase=='install' else b''
    m=re.fullmatch(b'('+CERT+b')('+CERT+b')'+extra,rest);need(m)
    ca={'identity':m[1],'caddy':m[2]}; need(m[1]!=m[2])
    origins={h:{'authority':a,'caSha256':sha(ca[a]),'leafDerSha256':p.decode()} for h,a,p in zip(HOSTS,('identity','caddy','caddy'),leaves)}
    bind={'profile':P.PROFILE,'site':site.decode(),'policy':policy,'subjects':dict(zip(ROLES,(owner.decode(),regular.decode()))),'origins':origins}
    if phase!='install': return bind,ca,None
    values=m[3].splitlines();need(len(set(values))==4);return bind,ca,(values,m[4],m[5])


def actors(b,c):
    need(set(c)==set(ROLES)); out={}
    for role,login in ROLES.items():
        a=c[role];need(set(a)=={'haId','native','replacement','seed'} and re.fullmatch('[a-f0-9]{32}',a['haId']) and 8<=len(a['native'])<=512 and pin(a['replacement']) and re.fullmatch('[A-Z2-7]{16,128}',a['seed']))
        out[role]={'login':login,'subject':b['subjects'][role],'haLogin':login,'haId':a['haId']}
    need(len({v['haId'] for v in c.values()})==2 and len({a[k] for a in c.values() for k in ('native','replacement','seed')})==6)
    return out


def original_binding(b,people):
    return sha(raw(['ha-checklist-v1',b['site'],*[[r,a['login'],a['subject'],['operators','users'] if r=='owner' else ['home-web'],a['haLogin'],a['haId']] for r,a in people.items()]]))


def check_oracle(o,b,people):
    need(set(o)=={'binding','event'} and o['binding']==original_binding(b,people));e=o['event']
    need(set(e)=={'triggerTime','resultTime','ruleTime','triggerContext','resultContext'})
    t=[]
    for k in ('triggerTime','ruleTime','resultTime'):
        need(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)',e[k]));t.append(datetime.fromisoformat(e[k].replace('Z','+00:00')))
    need(t[0]<=t[1]<=t[2] and (t[2]-t[0]).total_seconds()<=30 and all(re.fullmatch('[0-7][0-9A-HJKMNP-TV-Z]{25}',e[k]) for k in ('triggerContext','resultContext')) and e['triggerContext']!=e['resultContext'])


def prior(root):
    return {p.name:sha(read(p)) for p in root.iterdir() if p.name!='display'}


def setup_binding(root):
    # Challenges are stage- and invocation-specific; no trust in a current target's own account listing as source.
    b=load(root.parent/'site-custody.json'); key=read(root.parent/'home-authority'); case=load(root.parent.parent/'case-intent.json')
    need(case['case']==KEY and case['policySha256']==b['policy'] and case['homeAuthoritySha256']==sha(key) and case['origin']=='https://home.p0.home.arpa/')
    return sha(raw([sha(read(root.parent.parent/'case-intent.json')),sha(raw(b))])),b,key


def checks(root,phase):
    bind,b,key=setup_binding(root);c=load(root/'custody');people=actors(b,c)
    opened=P.retained(root,'open',bind,key)
    for a in ACTIONS+('reading-check',): need(read(root/f'ha-{a}.intent')==f'ha-install-v1\n{a}\n'.encode())
    for r in ROLES:
        need(load(root/(r+'.issue'))=={'binding':bind,'nativeSha256':sha(c[r]['native'].encode())})
        for a in ISSUER: need(read(root/f'{r}-{a}.intent')==bind.encode())
    finish=sha(raw([bind,opened,sha(raw(c)),people]));closed=P.retained(root,'finish',finish,key)
    oracle=load(root/'original');check_oracle(oracle,b,people);p=sha(raw(oracle)); previous=None
    for n in PHASES[:PHASES.index(phase)+1]:
        intent=load(root/(n+'.intent'));need(intent=={'phase':n,'siteBinding':bind,'source':None if n=='install' else p,'previous':previous})
        r=root/(n+'.result');need(load(r)=={'phase':n,'intent':sha(raw(intent)),'source':p,'participation':closed});previous=sha(read(r))
    return p


def worker(phase,root,policy,module,browser,elfpin,data):
    identity=SimpleNamespace(**runpy.run_path(str(HERE/'guest_keycloak_browser.py'))); relay=SimpleNamespace(**runpy.run_path(str(HERE/'guest_https_relay.py')))
    mail=SimpleNamespace(**runpy.run_path(str(HERE/'guest_owner_mail.py')))
    identity.bind_namespace();relay.admit_browser(browser,elfpin,module)
    b,cas,initial=unpack(data,phase,policy);first=phase=='install';site=root.parent/'site-custody.json';need(root==root.resolve() and root.name=='homeassistant' and root.parent.name=='vm')
    if first: root.mkdir(mode=0o700);root.chmod(0o700);save(site,raw(b))
    else: need(read(site)==raw(b) and not os.path.lexists(root/'participant.sock'))
    bind,_,key=setup_binding(root)
    previous=None;original=None
    if not first:
        prev=PHASES[PHASES.index(phase)-1];checks(root,prev);previous=sha(read(root/(prev+'.result')));original=load(root/'original');c=load(root/'custody')
    intent={'phase':phase,'siteBinding':bind,'source':None if first else sha(raw(original)),'previous':previous};save(root/(phase+'.intent'),raw(intent))
    if first:
        display=root/'display';display.mkdir(mode=0o700);display.chmod(0o700)
        native={}
        def issue():
            for role,login in ROLES.items():
                native[role]=secrets.token_hex(32);save(root/(role+'.issue'),raw({'binding':bind,'nativeSha256':sha(native[role].encode())}))
            return {login:native[r] for r,login in ROLES.items()}
        opened=P.decision(root,'open',bind,key,on_open=issue)
        sock=display/'wayland-0';s=sock.lstat();need(sock.resolve()==sock and stat.S_ISSOCK(s.st_mode) and s.st_uid==os.getuid())
    # The v2 namespace has no host routes. Re-admit original TLS endpoints on each invocation before requesting credentials.
    script=HERE/'guest_homeassistant_driver.cjs'
    with tempfile.TemporaryDirectory(dir='/tmp') as scratch, ExitStack() as stack:
        d=Path(scratch);dbs=stack.enter_context(identity.isolated_environment(d));identity.empty_nss(dbs)
        trusts=relay.relay_trust(identity,d,b['origins'],cas);identity.issuer_discovery(trusts['identity'][1])
        with relay.driver(identity,script,module,browser,'untrusted') as pipe:need(pipe.receive(75)=={'untrusted':True})
        for ca,_ in trusts.values():
            for db in dbs:identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
        if first:
            os.environ['WAYLAND_DISPLAY']=str(sock);c={}
            try:
                with relay.driver(identity,script,module,browser,'attended') as pipe:
                    pipe.send({'phase':phase,'root':str(root),'site':b['site'],'subjects':b['subjects']});vals,mp,mc=initial
                    for i,(r,login) in enumerate(ROLES.items()):
                        mailbox=login+'@p0.home.arpa';recipient=login+('@p0.invalid' if r=='owner' else '@p0.home.arpa');replacement=secrets.token_hex(32)
                        with mail._inbox(mc,mp,vals[2*i+1],mailbox) as reader:
                            used=set();seed=None
                            for index in range(4):
                                msg=pipe.receive(600);a=msg.get('op');need(a not in used and (a=='initial-login' if index==0 else a=='redeem-mail' if index==3 else a in ('new-password','enroll-totp')));used.add(a)
                                need(msg.get('role')==r and set(msg)==({'role','op','seed'} if a=='enroll-totp' else {'role','op'}));save(root/f'{r}-{a}.intent',bind.encode())
                                if a=='initial-login': value=vals[2*i].decode()
                                elif a=='new-password':value=replacement
                                elif a=='enroll-totp':
                                    seed=msg['seed'];need(re.fullmatch('[A-Z2-7]{16,128}',seed));value=identity.browser_helper().totp(seed,'sha256')
                                else:value=mail._await_link(reader,90,lambda m:mail._verification_link(m,b['subjects'][r],recipient,'p0v3-edge'))
                                pipe.send({'value':value})
                        c[r]={'replacement':replacement,'seed':seed}
                    observed=pipe.receive(600);need(set(observed)=={'native'} and set(observed['native'])==set(ROLES))
                    for r in ROLES:
                        h=observed['native'][r];need(set(h)=={'haId'});c[r].update(haId=h['haId'],native=native[r])
            finally:os.environ.pop('WAYLAND_DISPLAY',None)
            people=actors(b,c)
            for a in ACTIONS:need(read(root/f'ha-{a}.intent')==f'ha-install-v1\n{a}\n'.encode())
            save(root/'custody',raw(c));closed=P.decision(root,'finish',sha(raw([bind,opened,sha(raw(c)),people])),key)
        else:closed=sha(read(root/'finish.receipt'));people=actors(b,c)
        with relay.driver(identity,script,module,browser,'workflow') as pipe:
            pipe.send({'phase':phase,'root':str(root),'site':b['site'],'actors':people,'original':original})
            for r in ROLES:
                for op in ('enrolled-issuer-password','original-otp','original-native-password'):
                    need(pipe.receive(90)=={'role':r,'op':op});a=c[r];v=a['replacement'] if op=='enrolled-issuer-password' else a['native'] if op=='original-native-password' else identity.browser_helper().totp(a['seed'],'sha256');pipe.send({'value':v})
            out=pipe.receive(180);need(set(out)=={'oracle'});o=out['oracle'];check_oracle(o,b,people)
    if first:save(root/'original',raw(o))
    else:need(o==original)
    save(root/(phase+'.result'),raw({'phase':phase,'intent':sha(raw(intent)),'source':sha(raw(o)),'participation':closed}));checks(root,phase)

if __name__=='__main__':
    try:
        need(sys.flags.isolated and len(sys.argv)==7);worker(sys.argv[1],Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]),sys.argv[6],sys.stdin.buffer.read(16385))
    except BaseException: sys.exit(1)
