"""Owner of the scoped Element browser pipe. No browser-provided links, shell, or CLI to import a result."""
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
from contextlib import ExitStack, contextmanager
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
CASE = 'element--workflow--web--browser'
ROLES = ('creator', 'member', 'nonmember')
NAMES = ('chalkcreator', 'chalkmember', 'chalkvisitor')
PEERS = ('member-a', 'member-b', 'nonmember')
PHASES = ('install', 'reboot', 'restore')
HOSTS = ('auth', 'chat', 'matrix-auth', 'matrix')
HEX = r'[a-f0-9]{64}'
UUID = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'
BASE58 = r'[1-9A-HJ-NP-Za-km-z]{40,60}'
PROVIDER = '01HFVBY12TMNTYTBV8W921M5FA'
REG = dict(issuer='https://auth.p0.home.arpa/realms/p0v3', upstreamClient='matrix-mas',providerId=PROVIDER,
           masIssuer='https://matrix-auth.p0.home.arpa/', elementClient='01J00000000000000000000001')
ACTIONS = ('phase','create-room','invite-member','join-room','send-original',*(p+r for r in ROLES for p in ('login-','key-')))

def need(ok):
    if not ok: raise ValueError('Element owner binding refused')

def module(name): return SimpleNamespace(**runpy.run_path(str(HERE/name)))
def sha(b): return hashlib.sha256(b).hexdigest()
def record(v): return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def pin(v): return sha(record(v))
def hexpin(v): return isinstance(v,str) and re.fullmatch(HEX,v) is not None

def private(p):
    need(p.parent.resolve()==p.parent)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and st.st_uid==os.getuid() and 0<st.st_size<=65536)
        raw=f.read(65537);need(len(raw)==st.st_size);return raw

def save(p,data):
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    fd=os.open(p.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def unpack(raw,phase,policy):
    need(phase in PHASES and len(raw)<=16384 and hexpin(policy));fields=raw.split(b'\n',9);need(len(fields)==10)
    site,pol,*rest=[v.decode('ascii') for v in fields[:-1]];leaves,subs=rest[:4],rest[4:]
    need(re.fullmatch(UUID,site) and pol==policy and all(hexpin(v) for v in leaves) and len(set(subs))==3 and all(re.fullmatch(UUID,s) for s in subs))
    m=re.fullmatch(b'('+CERT+b')('+CERT+b')'+(b'((?:[a-f0-9]{64}\n){6})([a-f0-9]{64})\n('+CERT+b')' if phase=='install' else b''),fields[-1]);need(m)
    cas={'identity':m[1],'caddy':m[2]};origins={}
    for h,leaf in zip(HOSTS,leaves):
        ca='identity' if h=='auth' else 'caddy';origins[h+'.p0.home.arpa']=dict(authority=ca,caSha256=sha(cas[ca]),leafDerSha256=leaf)
    roster={role:dict(login=name,email=name+'@p0.home.arpa',sub=sub) for role,name,sub in zip(ROLES,NAMES,subs)}
    initial=None
    if phase=='install':
        vals=m[3].splitlines();need(len(set(vals))==6);initial=(vals,m[4],m[5])
    return dict(site=site,policy=policy,roster=roster,origins=origins),cas,initial

def native(raw,site,empty=False):
    # Two fixed, observer-owned metadata SELECTs. Include unlinked MAS users; do not
    # infer sub, MAS id or verified status from login names or browser assertions.
    need(isinstance(raw,bytes) and len(raw)<=4096);k,m=raw.decode('ascii').split('--mas--\n')
    rows=[r.split('\t') for r in k.splitlines()];links=[r.split('\t') for r in m.splitlines()];need(len(rows)==3 and len(links)==(0 if empty else 3))
    provider=f"{sum('0123456789ABCDEFGHJKMNPQRSTVWXYZ'.index(c)*32**i for i,c in enumerate(PROVIDER[::-1])):032x}"
    actors={};issuer={}
    for role,a in site['roster'].items():
        row,=(r for r in rows if r[:3]==[a['sub'],a['login'],a['email']]);need(len(row)==8 and row[3:] == (['t','f','2','1','0'] if empty else ['t','t','0','1','1']))
        issuer[role]=[row[0],row[1],row[2],True,row[4]=='t',*map(int,row[5:])]
        if not empty:
            l,=(r for r in links if r[:2]==[a['login'],a['sub']]);need(len(l)==5 and re.fullmatch(UUID,l[2]) and l[2].replace('-','')==provider and re.fullmatch(UUID,l[3]) and l[4]=='f')
            actors[role]={**REG,'upstreamSub':a['sub'],'mxid':'@'+a['login']+':matrix.p0.home.arpa','masSub':l[3]}
    need(empty or len({v['masSub'] for v in actors.values()})==3);return actors,issuer

def fingerprints(root): return {p.name:sha(private(p)) for p in root.iterdir()}


def original_witness(w,binding,site,actors):
    need(set(w)=={'bindings','accounts','members','post','execution'} and set(w['accounts'])==set(ROLES))
    need(w['execution']==pin([binding[k] for k in ('case','manifestSha256','sourceClosureSha256','imageSha256','chromiumSha256')]))
    need(w['bindings']=={r:pin([site['site'],r,REG,a['upstreamSub'],a['masSub'],a['mxid']]) for r,a in actors.items()})
    p=w['post'];need(set(p)=={'room','event','sender','algorithm','session','cipher'} and hexpin(w['members']) and hexpin(p['cipher']) and
        re.fullmatch(r'![A-Za-z0-9_-]+(?::matrix\.p0\.home\.arpa)?',p['room']) and re.fullmatch(r'\$[A-Za-z0-9_+/-]{1,254}',p['event']) and
        p['sender']==actors['creator']['mxid'] and p['algorithm']=='m.megolm.v1.aes-sha2' and re.fullmatch(r'[A-Za-z0-9+/]{43}=?',p['session']))
    for field in ('curve','devicePin','keyHash','masterPin','backupPin','accountPin'):
        vals=[w['accounts'][r][field] for r in ROLES];need(len(set(vals))==3 and all((re.fullmatch(r'[A-Za-z0-9+/]{43}=?',v) if field=='curve' else hexpin(v)) for v in vals))

def checks(root,phase,sitepin):
    need(phase in PHASES and sha(private(root.parent/'site-custody.json'))==sitepin)
    o=json.loads(private(root/'source-oracle'));h=pin(o);pub=json.loads(private(root/'actor-projection'));need(set(pub)==set(ROLES))
    for r in ROLES:
        acct=o['accounts'][r];k=private(root/(r+'.key')).decode().replace(' ','');need(re.fullmatch(BASE58,k) and sha(k.encode())==acct['keyHash'])
        need(pub[r]['device']==acct['device'] and pub[r]['keyPin']==acct['keyHash'] and pub[r]['client']==REG['elementClient'] and hexpin(pub[r]['firstUsePin']))
    for a in ACTIONS: need(private(root/('element-'+a+'.intent'))==('element-install-v1\n'+a+'\n').encode())
    for p in PHASES[:PHASES.index(phase)+1]:
        intent=private(root/(p+'.intent'));need(intent==record([sitepin,p,None if p=='install' else h]))
        need(private(root/(p+'.result'))==record([sha(intent),pin(pub),h]))
    return h

def run_worker(root,phase,policy,binding,raw,read_native,external):
    """external supplies only the admitted browser process, TLS/mail and OTP I/O."""
    need(phase in PHASES and binding['case']==CASE and all(hexpin(binding[k]) for k in ('imageSha256','manifestSha256','sourceClosureSha256','chromiumSha256')))
    need(root.resolve()==root and root.parent.stat().st_uid==os.getuid() and stat.S_IMODE(root.parent.stat().st_mode)==0o700)
    site,cas,initial=unpack(raw,phase,policy);sitepin=pin(site);first=phase=='install';original=h=None
    if first:
        root.mkdir(mode=0o700);root.chmod(0o700);save(root.parent/'site-custody.json',record(site))
    else:
        h=checks(root,PHASES[PHASES.index(phase)-1],sitepin);original=json.loads(private(root/'source-oracle'))
    intent=record([sitepin,phase,h]);save(root/(phase+'.intent'),intent)
    initial_actors,_=native(read_native(),site,empty=first)
    fixture=module('guest_mas_fixture.py');done=set();readers={};pub={};actors=None
    with ExitStack() as stack:
        pipe=stack.enter_context(external.browser(site,cas));pipe.send(dict(phase=phase,site=site['site'],roster=site['roster'],policy=policy,root=str(root),binding=binding,original=original,originalPin=h))
        for _ in range(72):
            msg=pipe.receive(180);op=msg['op'];role=msg.get('role');key=(role,op);need(key not in done);done.add(key)
            if op=='links':
                need(set(msg)=={'op'});actors,issuer=native(read_native(),site);need(first or actors==initial_actors)
                for r,peer in zip(ROLES,PEERS):
                    a=site['roster'][r];fpin=fixture.first_use_pin(lambda n:private(root/n),policy,peer,a,issuer[r],pin([sha(private(root/(r+'.replacement'))),sha(private(root/(r+'.otp')))]))
                    pub[r]=dict(login=a['login'],sub=a['sub'],masId=actors[r]['masSub'],mxid=actors[r]['mxid'],provider=PROVIDER,issuer=REG['issuer'],firstUsePin=fpin,client=REG['elementClient'])
                if not first:
                    original_witness(original,binding,site,actors)
                    old=json.loads(private(root/'actor-projection'));need(all(all(old[r][k]==v for k,v in pub[r].items()) for r in ROLES))
                value=actors
            elif op=='witness':
                need(actors is not None and set(msg)=={'op','witness'});w=msg['witness'];need(set(w)=={'bindings','accounts','members','post','execution'})
                need(native(read_native(),site)[0]==actors and (first or w==original));original_witness(w,binding,site,actors)
                for r in ROLES:
                    a=w['accounts'][r];need(set(a)=={'device','curve','devicePin','accountPin','masterPin','backupPin','keyHash'}|({'sessionBackup'} if r!='nonmember' else set()))
                    need(re.fullmatch('[A-Za-z0-9_-]{1,128}',a['device']) and all(hexpin(v) for k,v in a.items() if k not in ('device','curve')) and sha(private(root/(r+'.key')).decode().replace(' ','').encode())==a['keyHash'])
                    pub[r].update(device=a['device'],keyPin=a['keyHash'])
                break
            else:
                need(role in ROLES and set(msg)==({'op','role','value'} if op in ('enroll','seal') else {'op','role'}));i=ROLES.index(role);peer=PEERS[i];a=site['roster'][role]
                if op in ('initial','replacement','enroll','verify'):
                    need(first and actors is None);label={'initial':'','replacement':'-update-password','enroll':'-configure-totp','verify':'-redeem-mail'}[op];name='mas-'+peer+label
                    need(private(root/(name+'.intent'))==('mas-first-use-v1\n'+policy+'\n'+name+'\n').encode());vals,mp,mc=initial
                    if op=='initial':
                        readers[role]=stack.enter_context(external.inbox(mc,mp,vals[2*i+1],a));value=vals[2*i].decode()
                    elif op=='replacement': value=secrets.token_hex(32);save(root/(role+'.replacement'),value.encode())
                    elif op=='enroll':
                        seed=msg['value'];need(re.fullmatch('[A-Z2-7]{16,128}',seed));save(root/(role+'.otp'),seed.encode());value=external.otp(seed)
                    else: value=external.link(readers.pop(role),a)
                else:
                    need(actors is not None and op in ('password','otp','seal','recover'))
                    if first: need(private(root/('element-login-'+role+'.intent'))==('element-install-v1\nlogin-'+role+'\n').encode())
                    if op=='password': value=private(root/(role+'.replacement')).decode()
                    elif op=='otp': value=external.otp(private(root/(role+'.otp')).decode())
                    elif op=='seal':
                        need(first and private(root/('element-key-'+role+'.intent'))==('element-install-v1\nkey-'+role+'\n').encode());v=msg['value'];need(len(v)<=80 and re.fullmatch(BASE58,v.replace(' ','')));save(root/(role+'.key'),v.encode());value=True
                    else:
                        need(not first);value=private(root/(role+'.key')).decode();need(sha(value.replace(' ','').encode())==original['accounts'][role]['keyHash'])
            pipe.send({'value':value})
        else: need(False)
        need(done=={(None,'links'),(None,'witness')}|{(r,o) for r in ROLES for o in (('initial','replacement','enroll','verify','password','otp','seal') if first else ('password','otp','recover'))})
    if first: save(root/'source-oracle',record(w));save(root/'actor-projection',record(pub))
    else: need(pub==json.loads(private(root/'actor-projection')))
    save(root/(phase+'.result'),record([sha(intent),pin(pub),pin(w)]));return checks(root,phase,sitepin)


class External:
    def __init__(self, elf, browserpin, pw):
        self.identity=module('guest_keycloak_browser.py');self.relay=module('guest_https_relay.py');self.mail=module('guest_owner_mail.py')
        self.identity.bind_namespace();self.relay.admit_browser(elf,browserpin,pw);self.elf,self.pw=elf,pw
        self.last={}

    @contextmanager
    def browser(self,site,cas):
        with tempfile.TemporaryDirectory(prefix='p0e-',dir='/tmp') as tmp, ExitStack() as stack:
            d=Path(tmp);dbs=stack.enter_context(self.identity.isolated_environment(d));self.identity.empty_nss(dbs)
            trusts=self.relay.relay_trust(self.identity,d,site['origins'],cas);self.identity.issuer_discovery(trusts['identity'][1]);script=HERE/'guest_element_driver.cjs'
            with self.relay.driver(self.identity,script,self.pw,self.elf,'untrusted') as pipe: need(pipe.receive(75)=={'untrusted':True})
            for ca,_ in trusts.values():
                for db in dbs: self.identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
            with self.relay.driver(self.identity,script,self.pw,self.elf,'run') as pipe: yield pipe

    def inbox(self,ca,leaf,pw,actor): return self.mail._inbox(ca,leaf,pw,actor['email'])
    def link(self,box,actor): return self.mail._await_link(box,90,lambda msg:self.mail._verification_link(msg,actor['sub'],actor['email'],'matrix-mas'))
    def otp(self,seed):
        now=time.time();step=int(now)//30
        if self.last.get(seed)==step or now%30>=24: time.sleep(31-now%30)
        self.last[seed]=int(time.time())//30;return self.identity.browser_helper().totp(seed,'sha256')


def read_frame(f,limit):
    line=f.readline(10);need(re.fullmatch(rb'[1-9][0-9]{0,4}\n',line));n=int(line);need(n<=limit);b=f.read(n);need(len(b)==n);return b


def entry(argv):
    phase,root,policy,pw,elf,chromium=argv;root=Path(root);need(root.name=='element' and root.parent.name=='vm')
    claim=json.loads(private(root.parent.parent/'case-intent.json'));binding={k:claim[k] for k in ('case','imageSha256','chromiumSha256','manifestSha256','sourceClosureSha256')}
    need(claim['policySha256']==policy and binding['chromiumSha256']==chromium and claim['origin']=='https://chat.p0.home.arpa/' and claim['mode']=='scoped-appliance-browser')
    ext=External(Path(elf),chromium,Path(pw));wire=sys.stdin.buffer
    def snapshot():
        sys.stdout.buffer.write(b'links\n');sys.stdout.buffer.flush();return read_frame(wire,4096)
    return run_worker(root,phase,policy,binding,read_frame(wire,16384),snapshot,ext)
