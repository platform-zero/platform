"""Private Firefly v2 phase worker. No resume, selectable origins, or importer authority."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
DRIVER = HERE / 'guest_firefly_driver.cjs'
ROLES = ('holder', 'outsider')
PHASES = ('install', 'reboot', 'restore')
HEX = rb'[a-f0-9]{64}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'
HOSTS = ('auth.p0.home.arpa', 'firefly.p0.home.arpa')
ACTIONS = {'temporary-login', 'change-password', 'enroll-totp', 'redeem-mail', 'wallet'}

def need(ok):
    if not ok: raise ValueError('private finance contract refused')

def record(obj): return (json.dumps(obj, sort_keys=True, separators=(',', ':'))+'\n').encode()
def sha(raw): return hashlib.sha256(raw).hexdigest()

def private(path):
    with os.fdopen(os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK), 'rb') as f:
        st=os.fstat(f.fileno()); need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and
            stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=65536)
        raw=f.read(65537);need(st.st_size==len(raw));return raw

def sync(path):
    fd=os.open(path, os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def save(path, raw):
    with os.fdopen(os.open(path, os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY, 0o600),'wb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    sync(path.parent)

def fingerprints(root): return {p.name:sha(private(p)) for p in root.iterdir()}

def stock():
    # Exact same no-switch preflight as the phase body. Stops the proposed host
    # entry before opening paths/claiming a site or requesting any credentials.
    r=subprocess.run(['/usr/bin/node', DRIVER, '-', '-', 'stock'],stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
    need(r.returncode==0 and len(r.stdout)<=128)
    result=json.loads(r.stdout);reason='selected-r5-refuses-core-6.7.9-browser-autocomplete-and-withdrawal'
    if result=={'refused':reason}: raise ValueError(reason)
    need(result=={'compatible':True})

def unpack(raw, phase, policy):
    need(phase in PHASES and len(raw)<=16384)
    site,pol,identity,core,commission,realm,ack,tail=raw.split(b'\n',7)
    need(re.fullmatch(HEX,pol) and pol.decode()==policy and all(re.fullmatch(HEX,p) for p in (identity,core)))
    m=re.fullmatch(b'('+CERT+b')('+CERT+b')'+(b'((?:'+HEX+b'\n){4})('+HEX+b')\n('+CERT+b')' if phase=='install' else b''),tail);need(m)
    cas=dict(zip(('identity','finance'),m.groups()[:2])); endpoints={h:{'authority':k,'caSha256':sha(cas[k]),'leafDerSha256':p.decode()} for h,k,p in zip(HOSTS,cas,(identity,core))}
    source=dict(site=site.decode(),policy=commission.decode(),policySha256=policy,realm=json.loads(realm),ack=json.loads(ack))
    initial=None
    if phase=='install':
        vals=m[3].splitlines();need(len(set(vals))==4);initial=(vals,m[4],m[5])
    return source,cas,endpoints,initial

def projection(source):
    r=subprocess.run(['/usr/bin/node', DRIVER, '-', '-', 'project'],input=record(source),stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,timeout=10);need(r.returncode==0 and len(r.stdout)<=8192)
    obj=json.loads(r.stdout);need(set(obj)=={'projection','binding'} and re.fullmatch('[a-f0-9]{64}',obj['binding']));return obj

def checks(root,phase,sitepin):
    site=private(root.parent/'site-custody.json');need(sha(site)==sitepin and phase in PHASES)
    s=json.loads(site);binding=s['binding'];people=s['projection']['people']
    raw=private(root/'original.json');o=json.loads(raw);oracle=sha(raw)
    positive=lambda x:type(x) is int and 0<x<2**53
    need(raw==record(o) and set(o)=={'binding','nonce','wallets','withdrawal'} and o['binding']==binding and
         re.fullmatch('[a-f0-9]{24}',o['nonce']) and positive(o['withdrawal']) and set(o['wallets'])==set(ROLES) and
         o['wallets']['holder']['id']!=o['wallets']['outsider']['id'])
    original=dict(nonce=o['nonce'],binding=binding)
    need(json.loads(private(root/'firefly-first-use.intent'))==original)
    for role in ROLES:
        wallet=o['wallets'][role];person=people[role];nonce=o['nonce']
        need(positive(wallet['id']) and wallet==dict(id=wallet['id'],**{k:person[k] for k in ('subject','user','administration')}))
        label=('Private wallet ' if role=='holder' else 'Separate wallet ')+nonce
        for action in ACTIONS|({'withdrawal'} if role=='holder' else set()):
            intent=json.loads(private(root/f'firefly-{role}-{action}.intent'));detail=intent.pop('detail');need(intent==dict(original,role=role,action=action))
            if action=='wallet':
                need(re.fullmatch('[1-9][0-9]*',detail['currencyId']) and detail==dict(subject=person['subject'],administration=person['administration'],
                    label=label,opening='100.00' if role=='holder' else '50.00',currency='EUR',currencyId=detail['currencyId']))
            elif action=='withdrawal':
                need(re.fullmatch(r'\d{4}-\d\d-\d\dT12:00',detail['date']) and detail==dict(wallet=wallet,source=label,merchant='Local grocer '+nonce,
                    expense='Grocery expense '+nonce,currency='EUR',amount='12.34',date=detail['date']))
            else: need(detail is None)
        need(re.fullmatch(HEX,private(root/(role+'.replacement'))) and re.fullmatch(rb'[A-Z2-7]{16,128}',private(root/(role+'.totp'))))
    for p in PHASES[:PHASES.index(phase)+1]:
        intent=private(root/(p+'.intent.json'));need(intent==record({'site':sitepin,'phase':p,'source':None if p=='install' else oracle}))
        need(private(root/(p+'.result.json'))==record({'phase':p,'intent':sha(intent),'original':oracle,'binding':binding}))
    return oracle

def worker(phase,root,policy,module,elf,browserpin,sourcepin,raw):
    need(phase in PHASES and root.is_absolute() and root.resolve()==root and root.parent.stat().st_uid==os.getuid() and stat.S_IMODE(root.parent.stat().st_mode)==0o700)
    first=phase=='install'
    if first: need(sourcepin=='-');stock()
    else: need(re.fullmatch('[a-f0-9]{64}',sourcepin))
    source,cas,endpoints,initial=unpack(raw,phase,policy);bound=projection(source);p=bound['projection']
    site=record(dict(bound,origins=endpoints,commissionedSource=sha(record(source)))); sitepin=sha(site)
    if first:
        root.mkdir(mode=0o700);root.chmod(0o700);sync(root.parent);save(root.parent/'site-custody.json',site);o=None
    else:
        need(root.stat().st_uid==os.getuid() and stat.S_IMODE(root.stat().st_mode)==0o700 and private(root.parent/'site-custody.json')==site and
            checks(root,PHASES[PHASES.index(phase)-1],sitepin)==sourcepin);o=json.loads(private(root/'original.json'))
    intent=record(dict(phase=phase,site=sitepin,source=None if first else sourcepin)); save(root/(phase+'.intent.json'),intent)
    identity=SimpleNamespace(**runpy.run_path(str(HERE/'guest_keycloak_browser.py')))
    relay=SimpleNamespace(**runpy.run_path(str(HERE/'guest_https_relay.py')))
    identity.bind_namespace();relay.admit_browser(elf,browserpin,module)
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='p0f-') as tmp, ExitStack() as stack:
        d=Path(tmp);dbs=stack.enter_context(identity.isolated_environment(d));identity.empty_nss(dbs)
        trusts=relay.relay_trust(identity,d,endpoints,cas);identity.issuer_discovery(trusts['identity'][1])
        with relay.driver(identity,DRIVER,module,elf,'untrusted') as pipe: need(pipe.receive(75)=={'untrusted':True})
        for ca,_ in trusts.values():
            for db in dbs: identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
        links={}
        if first:
            vals,leaf,ca=initial;sys.path.insert(0,str(HERE))
            try: mail=runpy.run_path(str(HERE/'guest_firefly_mail.py'))
            finally: sys.path.pop(0)
            for i,r in enumerate(ROLES): links[r]=stack.enter_context(mail['verification_inbox'](phase,r,p,ca,sha(ca),leaf,vals[2*i+1]))
        with relay.driver(identity,DRIVER,module,elf,'run') as pipe:
            pipe.send(dict(phase=phase,root=str(root) if first else None,projection=p,original=o,sourcePin=None if first else sourcepin))
            for i,r in enumerate(ROLES):
                required={'password','replacement','enroll','link'} if first else {'password','otp'};seen=set()
                while seen!=required:
                    msg=pipe.receive(180);op=msg.get('op');need(msg.get('role')==r and op in required-seen and set(msg)==({'op','role','seed'} if op=='enroll' else {'op','role'}))
                    need(op=='password' if not seen else 'password' in seen);seen.add(op)
                    if first:
                        action={'password':'temporary-login','replacement':'change-password','enroll':'enroll-totp','link':'redeem-mail'}[op]
                        row=json.loads(private(root/f'firefly-{r}-{action}.intent'));need((row['binding'],row['role'],row['action'])==(bound['binding'],r,action))
                    if op=='password': value=(vals[i*2] if first else private(root/(r+'.replacement'))).decode()
                    elif op=='replacement':
                        value=secrets.token_hex(32);need(value.encode() not in vals);save(root/(r+'.replacement'),value.encode())
                    elif op=='link': need(seen==required);value=links[r]()
                    else:
                        f=root/(r+'.totp')
                        if op=='enroll': need(re.fullmatch('[A-Z2-7]{16,128}',msg['seed']));save(f,msg['seed'].encode())
                        if time.time()%30>=24: time.sleep(31-time.time()%30)
                        value=identity.browser_helper().totp(private(f).decode(),'sha256')
                    pipe.send({'value':value})
            msg=pipe.receive(180);need(set(msg)=={'original'});raw=record(msg['original']);need(first or raw==record(o))
    if first: save(root/'original.json',raw)
    save(root/(phase+'.result.json'),record(dict(phase=phase,intent=sha(intent),original=sha(raw),binding=bound['binding'])))
    checks(root,phase,sitepin)

if __name__=='__main__':
    try:
        need(sys.flags.isolated and len(sys.argv)==8)
        worker(sys.argv[1],Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]),sys.argv[6],sys.argv[7],sys.stdin.buffer.read(16385))
    except BaseException: sys.exit(1)
