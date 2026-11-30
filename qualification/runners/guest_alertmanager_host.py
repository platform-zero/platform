"""Host half of the scoped v2 phase. No receipt-import mode or caller-selected origin.
The independent native completion digest is projected by the original guest handoff;
never infer that a historical C1 generation ran on this P0SITE disk.
"""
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
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
PHASES = ('install','reboot','restore')
KEY = 'alertmanager--workflow--web--browser'
NATIVE = 'alertmanager--workflow--headless--native'
ROLES = ('operator','excluded')
PEOPLE = ('labowner','alertsvisitor')
HOSTS = ('auth.p0.home.arpa','keycloak-auth.p0.home.arpa','alerts.p0.home.arpa')
HEX = rb'[0-9a-f]{64}'
UUID = rb'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n'


def need(ok):
    if not ok: raise ValueError('Alertmanager host contract refused')


def sibling(name): return SimpleNamespace(**runpy.run_path(str(HERE/name)))
def sha(data): return hashlib.sha256(data).hexdigest()
def record(obj): return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def unique(pairs):
    obj=dict(pairs); need(len(obj)==len(pairs)); return obj

def private(path,limit=65536):
    need(path.is_absolute() and path.parent.resolve()==path.parent)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as f:
        s=os.fstat(f.fileno()); need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=limit)
        data=f.read(limit+1); need(len(data)==s.st_size); return data

def load(path): return json.loads(private(path),object_pairs_hook=unique)

def save(path,data):
    need(0<len(data)<=65536 and path.parent.resolve()==path.parent)
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
    return sha(data)

def unpack(data,phase,policy):
    need(phase in PHASES and 0<len(data)<=16384)
    sid,pol,native,*rest=data.split(b'\n',8)
    leaves,subjects,tail=rest[:3],rest[3:5],rest[5]
    need(re.fullmatch(UUID,sid) and re.fullmatch(HEX,pol) and pol.decode()==policy and re.fullmatch(HEX,native) and
         all(re.fullmatch(HEX,v) for v in leaves) and all(re.fullmatch(UUID,v) for v in subjects) and len(set(subjects))==2)
    initial=phase=='install'
    pattern=b'('+CERT+b')('+CERT+b')'+(b'((?:'+HEX+b'\n){4})('+HEX+b')\n('+CERT+b')' if initial else b'')
    m=re.fullmatch(pattern,tail); need(m)
    roots={'identity':m[1],'caddy':m[2]}; ep={host:{'authority':name,'caSha256':sha(roots[name]),'leafDerSha256':leaf.decode()}
        for host,name,leaf in zip(HOSTS,('identity','caddy','caddy'),leaves)}
    actors={r:{'login':u,'subject':s.decode(),'email':u+('@p0.invalid' if r=='operator' else '@p0.home.arpa')}
            for r,u,s in zip(ROLES,PEOPLE,subjects)}
    b={'siteId':sid.decode(),'policySha256':policy,'nativeResultSha256':native.decode(),'actors':actors,'endpoints':ep}
    if not initial: return b,roots,None
    vals=m[3].splitlines(); need(len(set(vals))==4)
    return b,roots,(vals,m[4],m[5])

def native_witness(root,b):
    """Pin -> completed result -> intent/context + observation -> original oracle/artifacts.
    No write client. A bare oracle, same UUID on a different site, or asserted siteId
    attached after the native case finished is not an authenticated predecessor.
    """
    source=root.parent/NATIVE
    result=private(source/'result.json'); need(sha(result)==b['nativeResultSha256'])
    done=json.loads(result,object_pairs_hook=unique); intent=load(source/'intent.json'); obs=private(source/'native-result.json')
    ctx=private(source/'context.json'); binding=intent['binding']; artifacts=done['artifactHashes']
    case=root.parent.parent/'case-intent.json'; gate=load(case)
    need(gate['case']==KEY and gate['policySha256']==b['policySha256'] and gate['origin']=='https://alerts.p0.home.arpa/')
    # This must be present *in the original authenticated native context*. Never
    # manufacture this relation from a pair of caller-supplied generation/site IDs.
    need(sha(ctx)==intent['contextSha256'] and json.loads(ctx,object_pairs_hook=unique).get('applianceSource')=={
        'caseIntentSha256':sha(private(case)),'siteId':b['siteId'],'policySha256':b['policySha256'],
        'operatorSubject':b['actors']['operator']['subject'],'alertsLeafSha256':b['endpoints'][HOSTS[2]]['leafDerSha256']})
    n=json.loads(obs,object_pairs_hook=unique)
    need(done['invocation']==intent and done['finished'] is True and done['passed'] is True and
        type(done['exitCode']) is int and done['exitCode']==0 and done.get('failureType') is None and
        done['observationSha256']==sha(obs) and binding['phase']=='INSTALL' and
        intent['variant']=='NATIVE' and intent['surface']=='HEADLESS' and intent['serviceId']=='alertmanager' and
        n['invocationId']==intent['invocationId'] and n['journey']==intent['journey']=='workflow' and
        set(n['assertions'])==set(intent['requiredAssertions']) and n['artifacts']==artifacts and
        set(artifacts)=={'oracle.json','alert-open.intent.json','alert-resolve.intent.json','silence-create.intent.json','alertmanager-original-proof.json'})
    for name,pin in artifacts.items(): need(sha(private(source/name))==pin)
    shared=sibling('prometheus-browser.py')
    o=shared.native_source({'context':{'sourceNativeOracleFile':str(source/'oracle.json'),'sourceNativeOracleSha256':artifacts['oracle.json'],
        'sourceNativeObservationFile':str(source/'native-result.json'),'sourceNativeObservationSha256':sha(obs)},'invocation':intent},'alertmanager','INSTALL')
    proof=load(source/'alertmanager-original-proof.json'); need(proof['phase']=='INSTALL' and proof['sourceGenerationId']==binding['generationId'] and
        proof['silenceId']==o['silenceId'] and proof['originalAlertFingerprint']==o['fingerprint'] and proof['configSha256']==o['configSha256'])
    return record({'kind':'alertmanager-original-silence','siteId':b['siteId'],'operatorSubject':b['actors']['operator']['subject'],
        **{k:v for k,v in o.items() if k.startswith('silence')}})

def original_pin(site,actors,witness):
    return sha(record(['guest-alertmanager-silence-v1',site,sha(witness),*[[r,actors[r]['subject'],actors[r]['login'],actors[r]['email'],actors[r]['firstUseSha256']] for r in ROLES]]))

def get_actors(root,b):
    actors={}
    for r,a in b['actors'].items():
        raw=private(root/(r+'.identity')); need(raw==record({'actor':a,'siteSha256':sha(record(b)),
            'firstUseIntentSha256':sha(private(root/(r+'.first-use.intent'))),
            'factorPins':[sha(private(root/(r+s))) for s in ('.replacement','.totp')]}))
        actors[r]=dict(a,firstUseSha256=sha(raw))
    return actors

def checks(root,phase,sitepin):
    site=private(root.parent/'site-custody.json'); need(sha(site)==sitepin)
    b=json.loads(site,object_pairs_hook=unique); w=native_witness(root,b); actors=get_actors(root,b)
    pin=original_pin(b['siteId'],actors,w); need(private(root/'source-oracle')==pin.encode())
    for i,p in enumerate(PHASES[:PHASES.index(phase)+1]):
        intent=record({'phase':p,'siteSha256':sitepin,'witnessSha256':sha(w),'originalPin':None if not i else pin})
        need(private(root/(p+'.intent.json'))==intent)
        spends={r+'-'+slot:sha(private(root/(p+'-'+r+'-'+slot+'.intent'))) for r in ROLES for slot in ('enrolled-password','original-otp')}
        need(all(h==sha(intent) for h in spends.values()) and private(root/(p+'.result.json'))==record({'intentSha256':sha(intent),'originalPin':pin,'spent':spends}))
    return pin

def fingerprints(root): return {p.name:sha(private(p)) for p in root.iterdir()}


def enroll(root,b,initial,identity,trust,module,browser,mail):
    vals,leaf,ca=initial
    for index,role in enumerate(ROLES):
        actor=b['actors'][role]; mailbox=actor['login']+'@p0.home.arpa'
        intent=save(root/(role+'.first-use.intent'),record({'actor':actor,'siteSha256':sha(record(b)),'action':'first-use-once'}))
        old,reader=vals[2*index:2*index+2]; replacement=secrets.token_hex(32); need(replacement.encode() not in vals)
        save(root/(role+'.replacement'),replacement.encode())
        with mail._inbox(ca,leaf,reader,mailbox) as box, identity.browser_pipe(module,browser,'login') as pipe:
            # The selected stock account-console flow submits both required actions,
            # then redeems the single same-subject mail. No outsider profile grant.
            pipe.send({'username':actor['login'],'email':actor['email'],'password':old.decode(),
                'replacement':replacement,'verifyDelivery':True})
            prompt=pipe.receive(130); need(set(prompt)=={'seed'} and re.fullmatch(identity.SEED,prompt['seed']))
            seed=prompt['seed']; save(root/(role+'.totp'),seed.encode())
            pipe.send({'otp':identity.browser_helper().totp(seed,'sha256')})
            need(pipe.receive(125)=={'verificationPrompt':True})
            save(root/(role+'.redeem.intent'),intent.encode())
            link=mail._await_link(box,90,lambda raw:mail._verification_link(raw,actor['subject'],actor['email'],'account-console'))
            pipe.send({'link':link}); reply=pipe.receive(125)
            need(set(reply)=={'bearer','ownerUi','anonymousUi'} and reply['anonymousUi']=='denied' and
                (role!='operator' or reply['ownerUi']=='rendered') and isinstance(reply['bearer'],str) and 16<=len(reply['bearer'])<=32768)
        status,raw=identity.native_get(trust,identity.USERINFO,reply.pop('bearer')); info=identity.read_json(raw)
        need(status==200 and info.get('email_verified') is True and (info.get('sub'),info.get('preferred_username'),info.get('email'))==
            (actor['subject'],actor['login'],actor['email']))
        status,raw=identity.native_get(trust,identity.USERINFO); need(status in (401,403) and all(x.encode() not in raw for x in actor.values()))
        save(root/(role+'.identity'),record({'actor':actor,'siteSha256':sha(record(b)),'firstUseIntentSha256':intent,
            'factorPins':[sha(private(root/(role+s))) for s in ('.replacement','.totp')]}))


def browser_phase(root,phase,b,w,previous,intent,pipe,otp):
    actors=get_actors(root,b); expected=original_pin(b['siteId'],actors,w)
    need(phase=='install' or previous==expected)
    pipe.send({'siteId':b['siteId'],'actors':actors,'witness':w.decode(),'expectedSha256':sha(w),'phase':phase,'originalPin':previous})
    spent={}
    for r in ROLES:
        for slot in ('enrolled-password','original-otp'):
            key=f'{phase}-{r}-{slot}'
            need(pipe.receive(120)=={'intent':key}); spent[r+'-'+slot]=save(root/(key+'.intent'),intent)
            pipe.send({'reserved':key}); need(pipe.receive(15)=={'role':r,'slot':slot})
            value=private(root/(r+('.replacement' if slot=='enrolled-password' else '.totp'))).decode()
            if slot=='original-otp': value=otp(value)
            pipe.send({'value':value})
    need(pipe.receive(180)=={'pin':expected})
    return expected,spent


def host_phase(phase,root,policy,handoff,effects):
    """The same entry runs inside the v2 private runner for all three boots."""
    need(phase in PHASES and root.name=='alertmanager' and root.resolve()==root)
    b,cas,initial=unpack(handoff,phase,policy); sitepin=sha(record(b)); first=phase=='install'
    # No identity/factor access, not even first use, before the actual selected native edge.
    w=native_witness(root,b); previous=None
    if first:
        root.mkdir(mode=0o700); root.chmod(0o700); save(root.parent/'site-custody.json',record(b))
    else:
        need(private(root.parent/'site-custody.json')==record(b)); previous=checks(root,PHASES[PHASES.index(phase)-1],sitepin)
    intent=record({'phase':phase,'siteSha256':sitepin,'witnessSha256':sha(w),'originalPin':previous})
    save(root/(phase+'.intent.json'),intent)
    with effects.transport(b,cas) as (identity,trust,module,browser,relay):
        if first: enroll(root,b,initial,identity,trust,module,browser,sibling('guest_owner_mail.py'))
        with relay.driver(identity,HERE/'guest_alertmanager_driver.cjs',module,browser,'silence') as pipe:
            pin,spent=browser_phase(root,phase,b,w,previous,intent,pipe,effects.otp)
    if first: save(root/'source-oracle',pin.encode())
    save(root/(phase+'.result.json'),record({'intentSha256':sha(intent),'originalPin':pin,'spent':spent}))
    return checks(root,phase,sitepin)


class Effects:
    def __init__(self,module,browser,browserpin): self.args=(module,browser,browserpin)

    @staticmethod
    def otp(seed):
        # Never reuse the step redeemed by first use or an immediately preceding boot.
        time.sleep(31-time.time()%30)
        return sibling('guest_keycloak_browser.py').browser_helper().totp(seed,'sha256')

    from contextlib import contextmanager
    @contextmanager
    def transport(self,b,cas):
        module,browser,browserpin=self.args
        identity=sibling('guest_keycloak_browser.py'); relay=sibling('guest_https_relay.py')
        identity.bind_namespace(); relay.admit_browser(browser,browserpin,module)
        with tempfile.TemporaryDirectory(prefix='am-',dir='/tmp') as name:
            scratch=Path(name)
            with identity.isolated_environment(scratch) as dbs:
                trusts=relay.relay_trust(identity,scratch,b['endpoints'],cas); trust=trusts['identity'][1]
                identity.issuer_discovery(trust); identity.empty_nss(dbs)
                with relay.driver(identity,HERE/'guest_alertmanager_driver.cjs',module,browser,'untrusted') as pipe:
                    need(pipe.receive(90)=={'untrusted':['https://'+h for h in HOSTS]})
                for ca,_ in trusts.values():
                    for db in dbs: identity.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
                yield identity,trust,module,browser,relay


def main(args):
    need(sys.flags.isolated and len(args)==6); phase,folder,policy,module,browser,browserpin=args
    host_phase(phase,Path(folder),policy,sys.stdin.buffer.read(16385),Effects(Path(module),Path(browser),browserpin))

if __name__=='__main__':
    try: main(sys.argv[1:])
    except Exception: raise SystemExit('Alertmanager guest phase refused; never replay') from None
