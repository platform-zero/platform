"""Private NTFY1 worker under the existing no-NIC v2 relay. Only fixed code
and a bounded guest frame, never an activation fixture or a URL from the form.
"""
from contextlib import contextmanager, nullcontext
from hashlib import sha256
from pathlib import Path
import json
import os
import re
import runpy
import secrets
import stat
import sys
import tempfile
import time
from types import SimpleNamespace
import zlib

HERE=Path(__file__).resolve().parent; PHASES=('install','reboot','restore'); ROLES=('subscriber','nonsubscriber'); NATIVE=('ntfy-subscriber','ntfy-visitor'); LOGINS=('ntfyreader','ntfyvisitor')
HOSTS=tuple(n+'.p0.home.arpa' for n in ('auth','keycloak-auth','ntfy','ntfy-native')); CERT=r'-----BEGIN CERTIFICATE-----\n(?:[\w+/=]+\n)+-----END CERTIFICATE-----\n?'
STOP_STAGES = frozenset(('ntfy-identity','ntfy-inputs','ntfy-original-publish','ntfy-original-oracle',
    'ntfy-nonsubscriber-recheck','ntfy-anonymous-history-denial','ntfy-anonymous-context')) | frozenset(
    f'ntfy-{role}-{step}' for role in ROLES for step in ('context','s256-group','reader','native-self','poll'))
UUID=r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
# Coordinator-owned independent image/compiled route-pair admission. No CLI or environment override.
# Release admission belongs to the outer appliance case, never the worker.
sha=lambda b:sha256(b).hexdigest()
raw=lambda d:json.dumps(d,sort_keys=True,separators=(',',':')).encode('ascii')
pin=lambda s:isinstance(s,str) and re.fullmatch('[a-f0-9]{64}',s)


def need(b):
    if not b:raise ValueError('ntfy-host-refused')


def read(p):
    need(p.parent.resolve(strict=True)==p.parent)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o600 and s.st_uid==os.getuid() and s.st_nlink==1 and 0<s.st_size<=65536);b=f.read(65537);need(len(b)==s.st_size);return b


def save(p,b):
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_NOFOLLOW|os.O_EXCL|os.O_CREAT,0o600),'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
    fd=os.open(p.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    return sha(b)


def receive(pipe, root, phase):
    message=pipe.receive(timeout=120)
    if isinstance(message,dict) and 'failureStage' in message:
        label=message['failureStage']
        if set(message)=={'failureStage'} and isinstance(label,str) and label in STOP_STAGES:
            save(root/(phase+'.failure-stage'),(label+'\n').encode('ascii'))
        need(False)  # Neither valid nor unknown failure packets may release another grant.
    return message


def parse(frame,phase,policy,route):
    first=phase=='install';need(phase in PHASES and 0<len(frame)<=16384 and pin(policy) and pin(route));dec=zlib.decompressobj();buf=dec.decompress(frame,65537)
    need(len(buf)<=65536 and not dec.unused_data and dec.eof and not dec.unconsumed_tail);p=json.loads(buf);need(raw(p)==buf)
    need(set(p)=={'phase','site','policy','seal','pins','publisherPin','actors','ca','endpoints','pair','cache'} | ({'publisher','grants','mail'} if first else set()))
    need(p['phase']==('first-use' if first else phase) and p['policy']==policy and re.fullmatch(UUID,p['site']) and pin(p['seal']) and pin(p['publisherPin']) and sha(p['pair'].encode())==route)
    need(set(p['pins'])==set(NATIVE) and all(pin(v) for v in p['pins'].values()) and len(set(p['pins'].values()))==2 and set(p['actors'])==set(ROLES))
    for role,login in zip(ROLES,LOGINS):
        a=p['actors'][role];need(a=={'login':login,'email':login+'@p0.home.arpa','subject':a['subject']} and re.fullmatch(UUID,a['subject']))
    need(p['actors'][ROLES[0]]['subject']!=p['actors'][ROLES[1]]['subject']);need(set(p['ca'])=={'identity','caddy'} and set(p['endpoints'])==set(HOSTS))
    for i,h in enumerate(HOSTS):
        ep=p['endpoints'][h];a='caddy' if i else 'identity';ca=p['ca'][a];need(re.fullmatch(CERT,ca) and ep=={'authority':a,'caSha256':sha(ca.encode()),'leafDerSha256':ep['leafDerSha256']} and pin(ep['leafDerSha256']))
    if first:
        need(not p['cache'] and pin(p['publisher']) and sha(p['publisher'].encode())==p['publisherPin'] and set(p['grants'])==set(ROLES))
        need(set(p['mail'])=={'leaf','ca'} and pin(p['mail']['leaf']) and re.fullmatch(CERT,p['mail']['ca']));slots=[]
        for role,native in zip(ROLES,NATIVE):
            g=p['grants'][role];need(set(g)=={'issuer','mailbox','token'} and pin(g['issuer']) and pin(g['mailbox']) and re.fullmatch(r'tk_[A-Za-z0-9]{29}',g['token']) and sha(g['token'].encode())==p['pins'][native]);slots.extend(g.values())
        need(len(set([*slots,p['publisher']]))==7)
    else:need(len(p['cache'])==1)
    return p


def fingerprints(root):
    return {str(p.relative_to(root)):sha(read(p)) for p in root.rglob('*') if not p.is_dir()}


def validate_cache(cache,held):
    e=held['original'];need(cache==[[e['id'],e['event'],e['topic'],e['message'],e['time'],e['expires'],1]] and e['event']=='message' and e['topic']=='webservices-alerts' and e['expires']-e['time']==604800 and e['expires']>time.time())


def actors_digest(site,actors):
    return sha(raw([site,*[[r,actors[r]['subject'],actors[r]['login'],actors[r]['email']] for r in ROLES]]))


def check_publish_intent(reader, site, install_intent, roster, message):
    # Independently reproduce the JS writer's fixed ASCII record. No output or
    # recovery action: this only binds the original journal to the saved event.
    expected = dict(schemaVersion=1, case='ntfy--workflow--web--browser', phase='install',
                    operation='POST_ONCE', installIntentSha256=install_intent, siteId=site,
                    rosterSha256=roster, host=HOSTS[-1], topic='webservices-alerts',
                    bodySha256=sha(message.encode('ascii')))
    need(read(reader/'ntfy-publish.intent') == json.dumps(expected, separators=(',', ':')).encode('ascii'))


def checks(root,phase,outer):
    first=json.loads(read(root/'install.result'));data=json.loads(read(root/(phase+'.result')));pin0=sha(read(root/'reader/source-oracle.json'))
    need(data['source']==first['source']==pin0 and data['phase']==phase and data['outer']==outer and data['site']==sha(read(root.parent/'site-custody.json')) and data['ui']==sha(read(root/'reader'/(phase+'.witness.json'))))
    base=json.loads(read(root.parent/'site-custody.json'));intent=json.loads(read(root/(phase+'.intent')))
    need(intent==[phase,data['site'],outer,None if phase=='install' else pin0])
    for i,r in enumerate(ROLES):
        blob=read(root/(phase+'-'+r+'.issuer'));need(data['issuer'][r]==sha(blob))
        a,b,role,actorpin,cred=json.loads(blob);need((a,b,role)==(outer,data['site'],r) and actorpin==actors_digest(base['site'],base['actors']) and cred==sha(read(root/(r+'.custody'))))
        need(token_digest(root,r)==base['pins'][NATIVE[i]])
        for op in (('temporary-password','change-password','enroll-totp','redeem-mail') if phase=='install' else ('enrolled-password','original-otp')):
            need(read(root/(phase+'-'+r+'-'+op+'.intent'))==raw([outer,b,r,op]))
    lane=read(root/'reader'/(phase+'.intent.json'));w=json.loads(read(root/'reader'/(phase+'.witness.json')));o=json.loads(read(root/'reader/source-oracle.json'));e=o['original']
    need(w['intentSha256']==sha(lane) and w['observedOracleSha256']==pin0 and w['phase']==phase and w['subscriber']=='shipped-reader-original-event' and w['nonsubscriber']=='verified-native-person-topic-403' and w['anonymous']=='empty-edge-401')
    need(e['topic']=='webservices-alerts' and e['event']=='message' and re.fullmatch('[A-Za-z0-9]{12}',e['id']) and re.fullmatch(r'Private handover notice \[ntfy-[a-f0-9]{32}\]',e['message']) and e['expires']-e['time']==604800 and e['time']-60<=w['observedAt']<e['expires'])
    native=base['endpoints'][HOSTS[-1]]
    install_intent=json.loads(read(root/'install.intent'))[2]
    install_roster=sha(raw([data['site'],*[sha(read(root/('install-'+r+'.issuer'))) for r in ROLES]]))
    need(o['siteId']==base['site'] and o['readerRouteSha256']==base['route'] and o['nativeCaSha256']==native['caSha256'] and
         o['nativeLeafSha256']==native['leafDerSha256'] and o['installIntentSha256']==install_intent and o['rosterSha256']==install_roster)
    need(all(o[r+'TokenSha256']==base['pins'][n] for r,n in zip(ROLES,NATIVE)))
    check_publish_intent(root/'reader',base['site'],install_intent,install_roster,e['message'])
    return pin0


def token_digest(root,r):
    return sha(json.loads(read(root/(r+'.custody')))['token'].encode())


class External:
    """Exclusive TLS/Playwright/IMAPS I/O; state machine and receipts live below."""
    def __init__(self,module,elf,elfpin):
        load=lambda s:SimpleNamespace(**runpy.run_path(str(HERE/s)))
        self.id=load('guest_keycloak_browser.py');self.relay=load('guest_https_relay.py');self.m=load('guest_owner_mail.py');self.helper=self.id.browser_helper();self.module,self.elf,self.elfpin=module,elf,elfpin

    @contextmanager
    def admitted(self,p):
        self.id.bind_namespace();self.relay.admit_browser(self.elf,self.elfpin,self.module)
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp,self.id.isolated_environment(Path(tmp)) as dbs:
            trusts=self.relay.relay_trust(self.id,Path(tmp),p['endpoints'],{k:v.encode() for k,v in p['ca'].items()});self.trust=trusts['identity'][1];self.id.issuer_discovery(self.trust);self.id.empty_nss(dbs)
            with self.driver('untrusted') as pipe:need(pipe.receive(timeout=90)=={'status':'untrusted-refused'})
            for ca,_ in trusts.values():
                for db in dbs:self.id.local_command('/usr/bin/certutil','-A','-d',f'sql:{db}','-n',ca.stem,'-t','C,,','-i',ca)
            yield

    def driver(self,mode):return self.relay.driver(self.id,HERE/'guest_ntfy_driver.cjs',self.module,self.elf,mode)
    def mailbox(self,p,r):
        return self.m._inbox(p['mail']['ca'].encode(),p['mail']['leaf'].encode(),p['grants'][r]['mailbox'].encode(),p['actors'][r]['email'])
    def link(self,box,a):return self.m._await_link(box,90,lambda msg:self.m._verification_link(msg,a['subject'],a['email'],'p0v3-edge'))
    def otp(self,seed,new=False):
        if not new:time.sleep(31-time.time()%30)
        return self.helper.totp(seed,'sha256')
    def userinfo(self,a,bearer):
        status,body=self.id.native_get(self.trust,self.id.USERINFO,bearer);need(status==200);v=self.id.read_json(body);need(v.get('email_verified') is True and all(v.get(k)==a[f] for k,f in [('sub','subject'),('email','email'),('preferred_username','login')]))
        status,body=self.id.native_get(self.trust,self.id.USERINFO);need(status in (401,403) and all(s.encode() not in body for s in a.values()))


def worker(ext,phase,root,policy,route,outer,source,frame):
    # outer and source are independently pinned BEFORE this guest starts, not supplied by this frame.
    first=phase=='install';need(pin(outer) and (source is None if first else pin(source)) and root.resolve()==root)
    p=parse(frame,phase,policy,route);base={k:p[k] for k in ('site','policy','actors','seal','pins','publisherPin','ca','endpoints')};base['route']=route;site=root.parent/'site-custody.json';sitepin=sha(raw(base));reader=root/'reader'
    if first:root.mkdir(mode=0o700);reader.mkdir(mode=0o700);save(site,raw(base))
    else:
        need(read(site)==raw(base) and sha(read(reader/'source-oracle.json'))==source);validate_cache(p['cache'],json.loads(read(reader/'source-oracle.json')))
    save(root/(phase+'.intent'),raw([phase,sitepin,outer,source]));creds={};issuer={};actors=p['actors'];actorpin=actors_digest(p['site'],actors)
    with ext.admitted(p):
        for role in ROLES:
            a=actors[role];path=root/(role+'.custody');c={'password':secrets.token_hex(32),'token':p['grants'][role]['token']} if first else json.loads(read(path));need(pin(c['password']) and all(prev['password']!=c['password'] for prev in creds.values()));creds[role]=c
            native=NATIVE[ROLES.index(role)];need(sha(c['token'].encode())==p['pins'][native]);
            with (ext.mailbox(p,role) if first else nullcontext()) as box, ext.driver('identity') as pipe:
                pipe.send(dict(phase=phase,role=role,site=p['site'],actors=actors));seen=set()
                for i in range(4 if first else 2):
                    msg=receive(pipe,root,phase);op=msg['op'];need(msg['role']==role and set(msg)==({'role','op','seed'} if op=='enroll-totp' else {'role','op'}) and op not in seen)
                    need(op in ((('temporary-password',),('change-password','enroll-totp'),('change-password','enroll-totp'),('redeem-mail',))[i] if first else (('enrolled-password',),('original-otp',))[i]));seen.add(op)
                    save(root/(phase+'-'+role+'-'+op+'.intent'),raw([outer,sitepin,role,op]))
                    if op=='temporary-password':v=p['grants'][role]['issuer']
                    elif op in ('enrolled-password','change-password'):v=c['password']
                    elif op=='enroll-totp':
                        c['seed']=msg['seed'];need(re.fullmatch('[A-Z2-7]{16,128}',c['seed']) and all(other.get('seed')!=c['seed'] for k,other in creds.items() if k!=role));save(path,raw(c));v=ext.otp(c['seed'],True)
                    elif op=='redeem-mail':v=ext.link(box,a)
                    else:v=ext.otp(c['seed'])
                    pipe.send({'value':v})
                done=receive(pipe,root,phase);need(set(done)=={'role','binding','bearer'} and done['role']==role and done['binding']==actorpin and re.fullmatch('[A-Za-z0-9_.-]{16,32768}',done['bearer']))
            ext.userinfo(a,done['bearer']);issuer[role]=save(root/(phase+'-'+role+'.issuer'),raw([outer,sitepin,role,actorpin,sha(read(path))]));del done
        initial=json.loads(read(root/'install.intent'))[2];b=dict(siteId=p['site'],installIntentSha256=initial,rosterSha256=sha(raw([sitepin,*[sha(read(root/('install-'+r+'.issuer'))) for r in ROLES]])),readerRouteSha256=route,nativeCaSha256=p['endpoints'][HOSTS[-1]]['caSha256'],nativeLeafSha256=p['endpoints'][HOSTS[-1]]['leafDerSha256'],subscriberTokenSha256=p['pins'][NATIVE[0]],nonsubscriberTokenSha256=p['pins'][NATIVE[1]])
        config=dict(phase=phase,root=str(reader),binding=b,subject={r:actors[r]['subject'] for r in ROLES},nativeCaPem=p['ca']['caddy'],selectedRoutesJson=p['pair'],installOracleSha256=source)
        if first:config['publisher']=dict(username='ntfy-publisher',password=p['publisher'],caPem=p['ca']['caddy'],caSha256=b['nativeCaSha256'],leafDerSha256=b['nativeLeafSha256'])
        with ext.driver('journey') as pipe:
            pipe.send(config)
            for r in ROLES:
                for op in ('issuer-password','otp','personal-token'):
                    need(receive(pipe,root,phase)=={'role':r,'op':op});pipe.send({'value':creds[r]['password'] if op=='issuer-password' else creds[r]['token'] if op=='personal-token' else ext.otp(creds[r]['seed'])})
            need(receive(pipe,root,phase)=={'status':'phase-witness-written'})
    pin0=sha(read(reader/'source-oracle.json'));need(first or pin0==source);ui=json.loads(read(reader/(phase+'.witness.json')));need(ui['observedOracleSha256']==pin0)
    save(root/(phase+'.result'),raw(dict(phase=phase,outer=outer,site=sitepin,source=pin0,ui=sha(read(reader/(phase+'.witness.json'))),issuer=issuer)));return checks(root,phase,outer)


def main():
    phase,root,policy,route,outer,source,module,elf,elfpin=sys.argv[1:];worker(External(Path(module),Path(elf),elfpin),phase,Path(root),policy,route,outer,None if source=='-' else source,sys.stdin.buffer.read(16385))


if __name__=='__main__':
    try:main()
    except Exception:sys.exit('ntfy phase stopped; no replay')
