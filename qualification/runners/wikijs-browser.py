#!/usr/bin/python3
"""Scoped Wiki.js v2 appliance worker; never consumes an activation-trial fixture."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import sys
import tempfile
import time
from contextlib import ExitStack
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROLES = dict(zip(('member-a','member-b','nonmember'), ('wikieditora','wikieditorb','wikivisitor')))
ACTIONS = {f'{r}-{a}' for r in ROLES for a in ('first-use','redeem')} | {'home','publish','improve'}
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'
HEX = rb'[a-f0-9]{64}'
SUB = rb'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
HOSTS = ('auth.p0.home.arpa','wiki.p0.home.arpa')
PHASES = ('install','reboot','restore')
OTP_STAGES = {'otp-before-submit','otp-return-2xx','otp-return-3xx','otp-return-4xx','otp-return-5xx','otp-return-other',
              'await-verify-location','await-verify-heading','await-verify-recipient'}

RECOVERY_OTP_STAGES = {'await-original-otp-form','await-original-otp-action','original-otp-form-ready','original-otp-routed',
                       *('original-otp-return-'+k for k in ('2xx','3xx','4xx','5xx','other'))}
RETURN_STAGES = {'callback-302','callback-403','callback-500','callback-other','return-committed'}
HOME_STAGES = {'await-home-title','await-home-body','neutral-home-read'}
DENIAL_STAGES = {'check-discovery','check-discovery-body','check-known','check-known-body'}

def observation_labels(role, first):
    if role == 'anonymous': return DENIAL_STAGES
    if role not in ROLES: return set()
    labels = RETURN_STAGES | (OTP_STAGES if first else RECOVERY_OTP_STAGES)
    if role == 'nonmember': return labels | DENIAL_STAGES | {'admission-no-session','admission-message'}
    labels |= {'home-response','member-session'}
    if role == 'member-a': labels |= HOME_STAGES | (set() if first else {'await-home-search'})
    return labels

def need(ok):
    if not ok: raise ValueError('wiki appliance contract refused')

def sha(b): return hashlib.sha256(b).hexdigest()
def record(d): return json.dumps(d,sort_keys=True,separators=(',',':')).encode()
def pin(x): return isinstance(x,str) and re.fullmatch('[0-9a-f]{64}',x)

def private(path):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno()); need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=65536)
        b=f.read(65537);need(len(b)==s.st_size);return b

def save(path,raw):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def unpack(raw,phase,policy):
    site,pol,auth,wiki,*rest=raw.split(b'\n',7); subs,tail=rest[:3],rest[3]
    need(re.fullmatch(SUB,site) and re.fullmatch(HEX,pol) and pol.decode()==policy and all(re.fullmatch(HEX,p) for p in (auth,wiki)) and all(re.fullmatch(SUB,s) for s in subs) and len(set(subs))==3)
    m=re.fullmatch(b'('+CERT+b')('+CERT+b')'+(b'((?:'+HEX+b'\n){6})('+HEX+b')\n('+CERT+b')' if phase=='install' else b''),tail);need(m)
    cas=dict(zip(('identity','wiki'),m.groups()[:2])); eps={h:{'authority':name,'caSha256':sha(cas[name]),'leafDerSha256':leaf.decode()} for h,name,leaf in zip(HOSTS,cas,(auth,wiki))}
    binding={'siteId':site.decode(),'policySha256':policy,'subjects':dict(zip(ROLES,(s.decode() for s in subs))),'origins':eps}
    if phase!='install': return binding,cas,None
    vals=m[3].splitlines();need(len(set(vals))==6);return binding,cas,(vals,m[4],m[5])

def checks(root,phase,sitepin):
    need(phase in PHASES and sha(private(root.parent/'site-custody.json'))==sitepin)
    for a in ACTIONS: need(private(root/(a+'.intent'))==f'wiki-install-v1\n{a}\n'.encode())
    for r in ROLES:
        need(re.fullmatch(HEX,private(root/(r+'.replacement'))) and re.fullmatch(rb'[A-Z2-7]{16,128}',private(root/(r+'.totp'))))
    oracle=private(root/'source-oracle').decode();need(pin(oracle))
    for p in PHASES[:PHASES.index(phase)+1]:
        intent=private(root/(p+'.intent.json')); need(intent==record({'phase':p,'siteSha256':sitepin,'originalOracle':None if p=='install' else oracle}))
        need(private(root/(p+'.result.json'))==record({'phase':p,'intentSha256':sha(intent),'originalOracle':oracle,'checked':['neutral-home','two-original-authors','unlinked-search','verified-nonmember-admission-denied','anonymous-denied']}))
    return oracle

def fingerprints(root): return {f.name:sha(private(f)) for f in root.iterdir()}

def execute_appliance_browser(*args):
    need(args[0]['case']=='wikijs--workflow--web--browser')
    return runpy.run_path(str(HERE/'appliance_keycloak_case.py'))['execute'](*args)

def worker(phase,root,policy,module,elf,browserpin):
    identity=SimpleNamespace(**runpy.run_path(str(HERE/'guest_keycloak_browser.py')))
    relay=SimpleNamespace(**runpy.run_path(str(HERE/'guest_https_relay.py')))
    mail=SimpleNamespace(**runpy.run_path(str(HERE/'guest_owner_mail.py')))
    identity.bind_namespace();relay.admit_browser(elf,browserpin,module)
    first=phase=='install';need(phase in PHASES and root.is_absolute() and root.resolve()==root and root.parent.stat().st_uid==os.getuid())
    binding,cas,initial=unpack(sys.stdin.buffer.read(16385),phase,policy)
    site=root.parent/'site-custody.json';sitepin=sha(record(binding)); oracle=None
    if first:
        root.mkdir(mode=0o700);root.chmod(0o700);save(site,record(binding))
    else:
        need(private(site)==record(binding));oracle=checks(root,PHASES[PHASES.index(phase)-1],sitepin)
    intent=record({'phase':phase,'siteSha256':sitepin,'originalOracle':oracle});save(root/(phase+'.intent.json'),intent)
    stage='tls'; role=None
    try:
        with tempfile.TemporaryDirectory(dir='/tmp',prefix='p0w-') as tmp, ExitStack() as stack:
            d=Path(tmp); dbs=stack.enter_context(identity.isolated_environment(d)); identity.empty_nss(dbs)
            trusts=relay.relay_trust(identity,d,binding['origins'],cas);identity.issuer_discovery(trusts['identity'][1]);script=HERE/'guest_wikijs_driver.cjs'
            with relay.driver(identity,script,module,elf,'untrusted') as pipe: need(pipe.receive(75)=={'untrusted':True})
            for ca,_ in trusts.values():
                for db in dbs: identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
            stage='entry'; intents=set();entered=[]; ops=set(); reader=None
            with relay.driver(identity,script,module,elf,'run') as pipe:
                pipe.send({'phase':phase,'root':str(root),'originalPin':oracle})
                for _ in range(96):
                    msg=pipe.receive(180)
                    if set(msg)=={'enter'}:
                        role=msg['enter'];need(role==[*ROLES,'anonymous'][len(entered)]);entered.append(role);stage=role+'-entry';continue
                    if set(msg)=={'role','observed'}:
                        need(msg['role']==role and msg['observed'] in observation_labels(role, first))
                        stage=role+'-'+msg['observed'];continue
                    if set(msg)=={'intent'}:
                        a=msg['intent'];need(first and a in ACTIONS-intents and private(root/(a+'.intent'))==f'wiki-install-v1\n{a}\n'.encode());intents.add(a);stage=a;pipe.send({'ok':True});continue
                    if set(msg)=={'pin'}:
                        observed=msg['pin'];need(entered==[*ROLES,'anonymous'] and pin(observed) and intents==(ACTIONS if first else set()) and (first or oracle==observed));break
                    op=msg.get('op');need(role in ROLES and msg.get('role')==role and (role,op) not in ops and set(msg)==({'role','op','seed'} if op=='enroll' else {'role','op'}));ops.add((role,op));stage=role+'-'+op
                    i=list(ROLES).index(role);name=ROLES[role]+'@p0.home.arpa'
                    if op=='password':
                        if first:
                            need(role+'-first-use' in intents); vals,mp,mc=initial
                            reader=stack.enter_context(mail.inbox(mc,mp,vals[2*i+1],mailbox=name)); value=vals[2*i].decode()
                        else: value=private(root/(role+'.replacement')).decode()
                    elif op=='replacement' and first:
                        value=secrets.token_hex(32);save(root/(role+'.replacement'),value.encode())
                    elif op in ('enroll','otp') and (op=='enroll')==first:
                        f=root/(role+'.totp')
                        if first:
                            need(re.fullmatch('[A-Z2-7]{16,128}',msg['seed']));save(f,msg['seed'].encode())
                        if time.time()%30>=24: time.sleep(31-time.time()%30)
                        value=identity.browser_helper().totp(private(f).decode(),'sha256')
                    elif op=='link' and first:
                        need(reader is not None);value=mail.await_link(reader,binding['subjects'][role],recipient=name);reader=None
                    else: need(False)
                    pipe.send({'value':value})
                else: need(False)
            need(ops=={(r,o) for r in ROLES for o in (('password','replacement','enroll','link') if first else ('password','otp'))})
        if first: save(root/'source-oracle',observed.encode())
        save(root/(phase+'.result.json'), record({'phase':phase,'intentSha256':sha(intent),'originalOracle':observed,'checked':['neutral-home','two-original-authors','unlinked-search','verified-nonmember-admission-denied','anonymous-denied']}));checks(root,phase,sitepin)
    except BaseException:
        # Never emit raw URLs, errors, credentials, mail or UI in diagnostics.
        allowed={'tls','entry','anonymous-entry',*ACTIONS}|{r+'-'+s for r in ROLES for s in {'entry','password','replacement','enroll','otp','link'}}
        allowed |= {r+'-'+s for r in (*ROLES, 'anonymous') for s in observation_labels(r, first)}
        save(root/(phase+'.stop'),(stage if stage in allowed else 'journey').encode());raise

if __name__=='__main__':
    try:
        need(sys.flags.isolated and len(sys.argv)==7);worker(sys.argv[1],Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]),sys.argv[6])
    except BaseException: sys.exit(1)
