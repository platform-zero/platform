"""MAS worker for the pinned appliance entry. No generic URL, SQL, policy or command on its wire."""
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
from contextlib import ExitStack
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
KEY = 'matrix-authentication-service--workflow--web--browser'
ROLES = ('member-a','member-b','nonmember')
LOGINS = ('chatfirst','chatsecond','chatoutside')
PHASES = ('install','reboot','restore')
HOSTS = ('auth.p0.home.arpa','matrix-auth.p0.home.arpa','chat.p0.home.arpa','matrix.p0.home.arpa')
UUID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
H = r'[a-f0-9]{64}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'
CLIENT = '01J00000000000000000000001'
PROVIDER = '018bf6bf-045a-a575-ed2f-68e2441a15ea'


def need(ok):
    if not ok: raise ValueError('MAS guest witness refused')


def module(name): return SimpleNamespace(**runpy.run_path(str(HERE/name)))
def sha(b): return hashlib.sha256(b).hexdigest()
def raw(x): return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def private(p):
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=65536)
        data=f.read(65537);need(len(data)==s.st_size);return data


def save(p,data):
    need(0<len(data)<=65536)
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


POLICY_FILE = 'mas-policy.original'


def policy(original):
    """Validate the complete original profile; never rebuild policy or legal choice."""
    need(type(original) is bytes and 0 < len(original) <= 49152)
    head = b'\n'.join([b'P0-COMMISSION-MAS1',b'owner-login=labowner',b'owner-email=labowner@p0.invalid',
        b'qbittorrent=not-accepted',b'owner-mail=private-delivery',*[f'mas-{r}={n}'.encode() for r,n in zip(ROLES,LOGINS)],b''])
    terms = original.removeprefix(head)
    need(original.startswith(head) and terms.strip() and terms.endswith(b'\n') and
         not re.search(rb'^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)',terms,re.M) and
         all(c=='\n' or c.isprintable() and c not in '<>' for c in terms.decode('utf-8')))
    return original


def retain_policy(case, work, original):
    """For the outer controller after first-use intent only, not a commission operation."""
    case.unchanged()
    need(work==case.root/'vm' and work.resolve(strict=True)==work and case.binding['case']==KEY and
         case.index==0 and case.pending==case.records.get('first-use-intent.json') and
         isinstance(case.pending,str) and re.fullmatch(H,case.pending))
    intent=private(case.root/'first-use-intent.json')
    need(sha(intent)==case.pending and json.loads(intent)=={'caseIntentSha256':case.records['case-intent.json'],'invocationId':case.id,'phase':'first-use'} and
         sha(policy(original))==case.binding['policySha256'])
    save(work/POLICY_FILE,original)


def unpack(data,phase,binding):
    need(len(data)<=16384 and phase in PHASES and binding['case']==KEY)
    lines=data.split(b'\n',9);need(len(lines)==10)
    site,policy_pin,*fields=(v.decode('ascii') for v in lines[:-1]); leaves,subs=fields[:4],fields[4:]
    need(re.fullmatch(UUID,site) and policy_pin==binding['policySha256'] and all(re.fullmatch(H,p) for p in leaves) and len(set(subs))==3 and all(re.fullmatch(UUID,s) for s in subs))
    # Private observer checks the original policy AND derives subjects from immutable UUID slots.
    roster={r:dict(login=n,email=n+'@p0.home.arpa',sub=sub) for r,n,sub in zip(ROLES,LOGINS,subs)}
    extra=rb'((?:[a-f0-9]{64}\n){6})([a-f0-9]{64})\n('+CERT+b')' if phase=='install' else b''
    m=re.fullmatch(b'('+CERT+b')('+CERT+b')'+extra,lines[-1]);need(m)
    cas=dict(zip(('identity','caddy'),m.groups()[:2]))
    endpoints={host:dict(authority=k,caSha256=sha(cas[k]),leafDerSha256=leaf) for host,k,leaf in zip(HOSTS,['identity','caddy','caddy','caddy'],leaves)}
    projection=dict(siteId=site,case=KEY,policySha256=policy_pin,imageSha256=binding['imageSha256'],roster=roster,origins=endpoints)
    if phase!='install':return projection,cas,None
    values=m[3].splitlines();need(len(set(values))==6);return projection,cas,(values,m[4],m[5])


def gate(root):
    b=json.loads(private(root.parent/'mas-gate.json'))
    need(b['case']==KEY and all(isinstance(b[k],str) and re.fullmatch(H,b[k]) for k in ('policySha256','imageSha256','manifestSha256','sourceClosureSha256','chromiumSha256')))
    need(sha(policy(private(root.parent/POLICY_FILE)))==b['policySha256'])
    return b


def cookies(value):
    need(isinstance(value,list) and 0<len(value)<=8)
    for c in value:
        need(set(c)<={'name','value','domain','path','expires','httpOnly','secure','sameSite','partitionKey','_crHasCrossSiteAncestor'} and c['secure'] is True and c['httpOnly'] is True and c['domain']==HOSTS[1] and c['path']=='/' and re.fullmatch(r'[\w.-]{1,100}',c['name'],re.ASCII) and isinstance(c['value'],str) and 0<len(c['value'])<=8192)
    return value


def worker(phase,root,payload,elf,module_path,browserpin):
    # Called inside the existing no-NIC child namespace, with store/relay authority
    # pinned by the v2 launcher. The only persistent files are owner-only custody.
    need(root.is_absolute() and root.resolve()==root and root.name=='mas' and root.parent.name=='vm')
    b=gate(root);need(b['chromiumSha256']==browserpin)
    site,cas,initial=unpack(payload,phase,b);first=phase=='install';data=raw(site);sitefile=root.parent/'site-custody.json'
    identity=module('guest_keycloak_browser.py'); relay=module('guest_https_relay.py'); mail=module('guest_owner_mail.py')
    fixture=module('guest_mas_fixture.py');identity.bind_namespace();relay.admit_browser(elf,browserpin,module_path)
    if first:
        root.mkdir(mode=0o700);root.chmod(0o700);save(sitefile,data);original=None
    else:
        need(private(sitefile)==data);prior=PHASES[PHASES.index(phase)-1];checks(root,prior,sha(data));original=json.loads(private(root/'install-ui.json'))
    save(root/(phase+'.intent'),raw([phase,sha(data),sha(private(root.parent/'mas-gate.json')),None if first else sha(private(root/'mas-chat-v1.json'))]))
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='p0mas-') as t,ExitStack() as stack:
        tmp=Path(t);dbs=stack.enter_context(identity.isolated_environment(tmp));identity.empty_nss(dbs)
        trusts=relay.relay_trust(identity,tmp,site['origins'],cas);identity.issuer_discovery(trusts['identity'][1]);script=HERE/'guest_mas_driver.cjs'
        with relay.driver(identity,script,module_path,elf,'untrusted') as pipe:need(pipe.receive(75)=={'untrusted':True})
        for cert,_ in trusts.values():
            for db in dbs:identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',cert.stem,'-t','C,,','-i',cert)
        with relay.driver(identity,script,module_path,elf,'run') as pipe:
            drive(pipe,fixture,mail,identity,root,phase,b,site,initial,original,stack)


def drive(pipe,fixture,mail,identity,root,phase,b,site,initial,original,stack):
    first=phase=='install';seen=set();entered=[];current=None;link=None
    pipe.send(dict(phase=phase,root=str(root),policyPin=b['policySha256'],roster=site['roster'],original=original))
    for _ in range(32):
        msg=pipe.receive(180)
        if set(msg)=={'enter'}:
            current=msg['enter'];need(current==ROLES[len(entered)]);entered.append(current);continue
        if set(msg)=={'observations'}: break
        need(set(msg)=={'role','op','data'} and current in ROLES and msg['role']==current)
        op=msg['op'];val=msg['data'];need((current,op) not in seen and (val is None or op in ('seed','seal-cookies')));seen.add((current,op));i=ROLES.index(current)
        def claimed(suffix):
            name='mas-'+current+suffix;need(private(root/(name+'.intent'))==f"mas-first-use-v1\n{b['policySha256']}\n{name}\n".encode())
        def cred(kind):return root/(current+'.'+kind)
        if first:
            claimed('');values,pin,ca=initial
            if op=='initial':
                link=stack.enter_context(fixture.first_mail(mail,phase,site['roster'],current,ca,sha(ca),pin.decode(),values[2*i+1]));reply=values[2*i].decode()
            elif op=='replacement':
                claimed('-update-password');reply=secrets.token_hex(32);need(reply.encode() not in values);save(cred('replacement'),reply.encode())
            elif op=='seed':
                claimed('-configure-totp');need(re.fullmatch('[A-Z2-7]{16,128}',val));save(cred('totp'),val.encode());reply=identity.browser_helper().totp(val,'sha256')
            elif op=='link':claimed('-redeem-mail');need(link is not None);reply=link();link=None
            elif op=='seal-cookies':need(current!='nonmember');save(cred('cookies'),raw(cookies(val)));reply=True
            else:raise ValueError('foreign install operation')
        elif op=='cookies' and current!='nonmember':reply=cookies(json.loads(private(cred('cookies'))))
        elif op=='original-password' and current=='nonmember':reply=private(cred('replacement')).decode()
        elif op=='original-otp' and current=='nonmember':reply=identity.browser_helper().totp(private(cred('totp')).decode(),'sha256')
        else:raise ValueError('foreign recovery operation')
        pipe.send({'value':reply})
    else:raise ValueError('MAS observation budget')
    need(tuple(entered)==ROLES and seen=={(r,op) for r in ROLES for op in
        (['initial','replacement','seed','link']+(['seal-cookies'] if r!='nonmember' else []) if first else
         ['original-password','original-otp'] if r=='nonmember' else ['cookies'])})
    ui=msg['observations'];validate_ui(ui);need(first or ui==original);save(root/(phase+'-ui.json'),raw(ui))


def validate_ui(ui):
    need(set(ui)==set(ROLES) and ui['nonmember']=={'status':'signed-in-MAS-refusal'})
    for r in ROLES[:2]:
        s=ui[r];need(set(s)=={'client','device','session'} and s['client']==CLIENT and re.fullmatch(r'[A-Za-z0-9_-]{1,80}',s['device']) and re.fullmatch('[0-7][0-9A-HJKMNP-TV-Z]{25}',s['session']))
    need(all(ui[ROLES[0]][k]!=ui[ROLES[1]][k] for k in ('device','session')))


def settle(root,phase,snapshot):
    # Snapshot is collected out-of-browser, after all UI operations by a fixed
    # disposable observer. No privileged query endpoint is exposed to Playwright.
    b=gate(root);sp=private(root.parent/'site-custody.json');site=json.loads(sp);roster=site['roster'];ui=json.loads(private(root/(phase+'-ui.json')));validate_ui(ui)
    lines=[line.split('\t') for line in snapshot.decode('ascii').splitlines()];need(len(lines)==5)
    issuer={x[1]:x[1:] for x in lines if len(x)==9 and x[0]=='I'}
    native={x[1]:x[1:] for x in lines if len(x)==6 and x[0]=='M'}
    need(len(issuer)==3 and len(native)==2);fixture=module('guest_mas_fixture.py');records={}
    need(all(len({private(root/(r+'.'+name)) for r in ROLES})==3 for name in ('replacement','totp')))
    need(private(root/'member-a.cookies')!=private(root/'member-b.cookies'))
    for r,a in roster.items():
        row=issuer[a['sub']];need(row[3:]==['t','t','0','1','1']);password=private(root/(r+'.replacement'));seed=private(root/(r+'.totp'))
        need(re.fullmatch(rb'[a-f0-9]{64}',password) and re.fullmatch(rb'[A-Z2-7]{16,128}',seed))
        enrollment=fixture.first_use_pin(lambda name:private(root/name),b['policySha256'],r,a,[*row[:3],row[3]=='t',row[4]=='t',*map(int,row[5:])],sha(raw([sha(password),sha(seed)])))
        rec=records[r]=dict(subject=a['sub'],firstUseSha256=enrollment)
        if r=='nonmember':need(a['login'] not in native);continue
        login,sub,provider,mas,admin=native[a['login']];need(sub==a['sub'] and provider==PROVIDER and admin=='f' and re.fullmatch(UUID,mas))
        rec.update(masUserId=mas,mxid='@'+login+':matrix.p0.home.arpa',**ui[r]);cookies(json.loads(private(root/(r+'.cookies'))))
    need(records['member-a']['masUserId']!=records['member-b']['masUserId'])
    contract=raw(dict(schema='mas-chat-v1',siteId=site['siteId'],policySha256=b['policySha256'],imageSha256=b['imageSha256'],siteSha256=sha(sp),issuer='https://auth.p0.home.arpa/realms/p0v3',providerId=PROVIDER,actors=records));f=root/'mas-chat-v1.json'
    if phase=='install':save(f,contract)
    else:need(private(f)==contract)
    save(root/(phase+'.result'),raw([phase,sha(private(root/(phase+'.intent'))),sha(contract),sha(raw(ui)),sha(snapshot)]));return sha(contract)


def chat_principals(data, expected_digest, *, site_id, policy_pin, image_pin, subjects):
    """Read-only MAS→chat contract. The owner supplies the independently retained
    INSTALL digest and slot-derived subjects; never authorize a login by display name.
    No mailbox, bearer, browser state or encryption key crosses this boundary.
    """
    need(isinstance(data,bytes) and 0<len(data)<=8192 and sha(data)==expected_digest)
    c=json.loads(data); need(raw(c)==data and set(c)=={'schema','siteId','policySha256','imageSha256','siteSha256','issuer','providerId','actors'} and
        (c['schema'],c['siteId'],c['policySha256'],c['imageSha256'],c['issuer'],c['providerId'])==('mas-chat-v1',site_id,policy_pin,image_pin,'https://auth.p0.home.arpa/realms/p0v3',PROVIDER) and
        re.fullmatch(UUID,site_id) and all(re.fullmatch(H,x) for x in (policy_pin,image_pin,c['siteSha256'])))
    people=c['actors'];need(set(people)==set(subjects)==set(ROLES) and len(set(subjects.values()))==3)
    for r,p in people.items():
        need(p['subject']==subjects[r] and re.fullmatch(UUID,p['subject']) and re.fullmatch(H,p['firstUseSha256']))
        common={'subject','firstUseSha256'}
        if r=='nonmember':need(set(p)==common); continue
        need(set(p)==common|{'masUserId','mxid','client','device','session'} and re.fullmatch(UUID,p['masUserId']) and
             p['mxid']=='@'+LOGINS[ROLES.index(r)]+':matrix.p0.home.arpa')
    validate_ui({**{r:{k:people[r][k] for k in ('client','device','session')} for r in ROLES[:2]},'nonmember':{'status':'signed-in-MAS-refusal'}})
    need(people['member-a']['masUserId']!=people['member-b']['masUserId']);return people


def checks(root,phase,sitepin):
    src=private(root/'mas-chat-v1.json');need(json.loads(src)['siteSha256']==sitepin);pin=sha(src)
    site=json.loads(private(root.parent/'site-custody.json'));b=gate(root)
    chat_principals(src,pin,site_id=site['siteId'],policy_pin=b['policySha256'],image_pin=b['imageSha256'],subjects={r:a['sub'] for r,a in site['roster'].items()})
    for p in PHASES[:PHASES.index(phase)+1]:
        intent=private(root/(p+'.intent'));need(json.loads(intent)==[p,sitepin,sha(private(root.parent/'mas-gate.json')),None if p=='install' else pin]);result=json.loads(private(root/(p+'.result')))
        need(len(result)==5 and result[:4]==[p,sha(intent),pin,sha(private(root/(p+'-ui.json')))] and re.fullmatch(H,result[-1]))
    return pin


def fingerprints(root):return {f.name:sha(private(f)) for f in root.iterdir()}


if __name__=='__main__':
    try:
        need(sys.flags.isolated and len(sys.argv)==7);phase,root,policy_pin,pw,elf,digest=sys.argv[1:];root=Path(root);need(gate(root)['policySha256']==policy_pin)
        worker(phase,root,sys.stdin.buffer.read(16385),Path(elf),Path(pw),digest)
    except BaseException:sys.exit(1)
