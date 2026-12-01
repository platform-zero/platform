"""One inherited socket between the v2 owner and the non-root relay worker. No listener,
case discovery, caller-selected origin, session import, resume or stand-alone controller.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
import importlib.util
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import sys


def load(name):
    src = Path(__file__).resolve().with_name(name + '.py')
    spec = importlib.util.spec_from_file_location(name, src)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


core = load('guest_prometheus_case'); transport = load('guest_prometheus_transport')
need = core.need
HEX = rb'[a-f0-9]{64}'
UUID = rb'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
CERT = rb'-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n?'


def raw(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def sha(data): return sha256(data).hexdigest()


def private(path):
    with os.fdopen(os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK), 'rb') as f:
        st=os.fstat(f.fileno()); need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid() and
            stat.S_IMODE(st.st_mode) in (0o400,0o600) and 0 < st.st_size <= 16384)
        b=f.read(16385); need(len(b)==st.st_size); return b


def accept(root, phase, policy_pin, pins, extra, save):
    """Check guest P/Q frames; only the isolated child receives first-use secrets."""
    first=phase=='first-use'; need(phase in core.PHASES and pins[:2]==(b'P',0) and extra[:2]==(b'Q',0))
    identity, edge, app, ca=pins[2].split(b'\n',3)
    need(all(re.fullmatch(HEX,v) for v in (identity,edge,app)) and re.fullmatch(CERT,ca) and len(ca)<=8192)
    fields=extra[2].splitlines(); need(len(fields)==(6 if first else 4) and fields[3].decode('ascii')==transport.CONFIG and extra[2]==b'\n'.join(fields)+b'\n' and
        re.fullmatch(UUID,fields[0]) and all(re.fullmatch(HEX,v) for v in fields[1:]))
    held=json.loads(private(root/'site-custody.json')); site=held['site']
    need(held['policySha256']==policy_pin and held['leafDerSha256']==identity.decode() and
         site['subject']!=fields[0].decode() and site['ownerLogin']=='labowner' and site['ownerEmail']=='labowner@p0.invalid')
    endpoints={host:{'authority':auth,'caSha256':capin,'leafDerSha256':leaf.decode()} for (host,auth),capin,leaf in
        zip(transport.HOSTS.items(),(site['caSha256'],sha(ca),sha(ca)),(identity,edge,app))}
    projection={'site':held['siteId'],'policySha256':policy_pin,'configSha256':fields[3].decode(),'actors':{
        'operator':{'login':site['ownerLogin'],'email':site['ownerEmail'],'subject':site['subject']},
        'excluded':{'login':'metricsvisitor','email':'metricsvisitor@p0.home.arpa','subject':fields[0].decode()}},
        'endpoints':endpoints,'mail':{'caSha256':fields[2].decode(),'leafDerSha256':fields[1].decode()}}
    if first:
        need(len(set(fields[4:])) == 2 and not any(os.path.lexists(root/name) for name in
            ('metrics-projection.json','metrics-caddy.pem','prometheus-custody')))
    for name,data in [('metrics-projection.json',raw(projection)),('metrics-caddy.pem',ca)]:
        if first: save(root/name,data)
        else: need(private(root/name)==data)
    return fields[4:]  # first-use only; consumed by isolate(), not retained on original site


class Channel:
    def __init__(self,s):
        need(s.family==socket.AF_UNIX and s.type==socket.SOCK_STREAM); self.s=s
    def send(self,x):
        b=raw(x);need(0<len(b)<=16384);self.s.sendall(struct.pack('!I',len(b))+b)
    def read(self,n):
        out=bytearray()
        while len(out)<n:
            b=self.s.recv(n-len(out));need(b);out.extend(b)
        return bytes(out)
    def receive(self):
        n,=struct.unpack('!I',self.read(4));need(0<n<=16384);b=self.read(n);v=json.loads(b);need(raw(v)==b);return v


def checked_inputs(root, policy_pin):
    """Reopen the original projection, actual CA bytes and owner proof on the owner side."""
    identity=load('guest_keycloak_browser'); search=load('guest_searxng')
    p=identity.read_json(private(root/'metrics-projection.json')); s=identity.read_json(private(root/'site-custody.json'))
    need(set(p)=={'site','policySha256','configSha256','actors','endpoints','mail'} and
         core.hexpin(policy_pin) and policy_pin==s['policySha256']==p['policySha256'] and
         re.fullmatch(UUID,p['site'].encode('ascii')) and p['site']==s['siteId'] and p['configSha256']==transport.CONFIG)
    need(set(p['actors'])=={'operator','excluded'} and set(p['endpoints'])==set(transport.HOSTS) and
         set(p['mail'])=={'caSha256','leafDerSha256'} and all(core.hexpin(v) for v in p['mail'].values()))
    excluded=p['actors']['excluded']
    need(excluded=={'login':'metricsvisitor','email':'metricsvisitor@p0.home.arpa','subject':excluded['subject']} and
         re.fullmatch(UUID,excluded['subject'].encode('ascii')) and excluded['subject']!=s['site']['subject'])
    with identity.fixture(root/'keycloak') as fd:
        site, ca=identity.site_inputs(fd)
        need(site==s['site'] and p['actors']['operator']=={'login':site['ownerLogin'],'email':site['ownerEmail'],'subject':site['subject']})
        certs={'identity':ca,'caddy':private(root/'metrics-caddy.pem')}
        for host, authority in transport.HOSTS.items():
            ep=p['endpoints'][host]
            need(ep=={'authority':authority,'caSha256':sha(certs[authority]),'leafDerSha256':ep['leafDerSha256']} and
                 core.hexpin(ep['leafDerSha256']))
        need(p['endpoints'][identity.HOST]['leafDerSha256']==s['leafDerSha256'])
        anchor, _, _=search.original_owner(identity,fd,site,enrolled=True)
        need(identity.read_json(identity.private(fd,'first-use.intent.json')).get('accountUiReadback') is True)
        mi=identity.private(fd,'owner-mail.intent.json'); mr=identity.private(fd,'owner-mail.result.json')
        need(identity.read_json(mi)=={'firstUseIntentSha256':anchor,'ownerSubject':site['subject'],
              'leafSha256':p['mail']['leafDerSha256'],'caSha256':p['mail']['caSha256'],'action':'receive-and-redeem-once'} and
             identity.read_json(mr)=={'intentSha256':sha(mi),'sameSubjectNativeAccountReturn':True,'ownerInboxVerificationRedeemed':True})
        owner_pin=core.pin([anchor,sha(mr),sha(identity.private(fd,'enrolled-totp.json')),sha(identity.private(fd,'replacement.txt'))])
    return p, owner_pin, sha(raw(p))


def recovery_inputs(case, root):
    """Recheck retained commitments; outer lifecycle must call before allocation and under its lease."""
    need(case.binding['case']==core.KEY and case.binding.get('privateOwnerDelivery') is True and case.index in (1,2))
    case.unchanged()
    need(sha(private(root/'site-custody.json'))==case.original)
    p, owner, trust=checked_inputs(root,case.binding['policySha256'])
    def held(name):
        data=private(case.root/name); need(sha(data)==case.records.get(name)); return json.loads(data)
    meta=held('prometheus-excluded-custody.json')
    install=held('install-result.json')
    need(install['case']==core.KEY and install['phase']=='INSTALL' and
         install['siteOracleSha256']==case.original and install['phaseIntentSha256']==case.records['first-use-intent.json'] and
         install['originalPrometheusWindowSha256']==case.records[core.WINDOW] and
         meta['installIntent']==case.records['first-use-intent.json'] and core.hexpin(meta['enrolledSha256']))
    need(excluded_pin(root,p['actors']['excluded']['subject'],meta['installIntent'])==meta['enrolledSha256'])
    rows=[[role,p['actors'][role]['subject'],p['actors'][role]['login'],p['actors'][role]['email']] for role in ('operator','excluded')]
    binding=core.pin([core.KEY,core.ORIGIN,p['site'],case.records['case-intent.json'],owner,trust,*rows])
    core.checked_oracle(held(core.WINDOW),binding,meta['installIntent'])
    return p, owner, trust


def excluded_pin(root, subject, install_intent):
    identity=load('guest_keycloak_browser')
    with identity.fixture(root/'prometheus-custody') as fd:
        need(set(os.listdir(fd))=={'excluded-enrolled.json'})
        custody=identity.private(fd,'excluded-enrolled.json')
    excluded=identity.read_json(custody)
    need(set(excluded)=={'subject','installIntent','password','seed'} and excluded['subject']==subject and
         excluded['installIntent']==install_intent and core.hexpin(excluded['password']) and
         re.fullmatch(identity.SEED,excluded['seed']))
    return sha(custody)


def serve(case,phase,root,channel):
    need(case.binding['case']==core.KEY and phase in core.PHASES and core.PHASES.index(phase)==case.index and
         core.hexpin(case.pending) and case.records.get(phase+'-intent.json')==case.pending)
    if phase=='first-use':
        p, owner, trust=checked_inputs(root,case.binding['policySha256'])
    else:
        p, owner, trust=recovery_inputs(case,root)
    need(channel.receive()=={'ready':phase})
    def run(packet,ack):
        channel.send(packet)
        if ack:
            seen=set()
            for allowed in ({'temporary-password'},{'change-password','enroll-totp'},{'change-password','enroll-totp'},{'redeem-mail'}):
                msg=channel.receive();action=msg.get('action');need(action in allowed and action not in seen and
                    msg=={'action':action,'role':'excluded','intent':case.pending});seen.add(action)
                channel.send({'ack':ack('excluded',action,case.pending)})
        out=channel.receive();need(set(out)=={'observation'} and not channel.s.recv(1))
        need(checked_inputs(root,case.binding['policySha256'])==(p,owner,trust) and
             out['observation']['excludedCustodyPin']==excluded_pin(root,p['actors']['excluded']['subject'],case.records['first-use-intent.json']))
        return out['observation']
    return core.run_phase(case,phase,p['site'],p['actors'],owner,trust,run)


@contextmanager
def supervise(case,phase,root,timeout):
    need(core.KEY==case.binding['case'] and core.hexpin(case.pending) and phase in core.PHASES)
    output=[]
    with _pair() as (parent,child), ThreadPoolExecutor(max_workers=1) as pool:
        parent.settimeout(timeout);child.settimeout(timeout)
        def work():
            try: return serve(case,phase,root,Channel(parent))
            finally:
                with suppress(OSError): parent.shutdown(socket.SHUT_RDWR)
        future=pool.submit(work)
        try:
            yield child.fileno(),output
            child.close();output.extend(future.result(timeout=timeout))
        finally:
            with suppress(OSError): parent.shutdown(socket.SHUT_RDWR)


@contextmanager
def _pair():
    a,b=socket.socketpair()
    with a,b: yield a,b


def worker(channel,root,phase,chromium,module,chromium_sha,first_handoff):
    identity=load('guest_keycloak_browser'); search=load('guest_searxng'); relay=load('guest_https_relay')
    first=phase=='first-use';need(phase in core.PHASES and first==(first_handoff is not None))
    p=json.loads(private(root/'metrics-projection.json'))
    roots={'identity':private(root/'keycloak/identity-ca.pem'),'caddy':private(root/'metrics-caddy.pem')}
    initial=None
    if first:
        temp,box,mailca=first_handoff.split(b'\n',2);need(re.fullmatch(HEX,temp) and re.fullmatch(HEX,box) and re.fullmatch(CERT,mailca))
        roots['mail']=mailca;initial={'temporary':temp.decode(),'mailbox':box.decode(),'replacement':secrets.token_hex(32)}
    channel.send({'ready':phase});packet=channel.receive();need(packet['phase']==phase)
    def ack(role,action,intent):
        channel.send({'role':role,'action':action,'intent':intent});msg=channel.receive();need(set(msg)=={'ack'} and core.hexpin(msg['ack']));return msg['ack']
    with identity.fixture(root/'keycloak') as fd:
        r=transport.observe(core,packet,ack if first else None,identity=identity,search=search,relay=relay,
            mail=load('guest_owner_mail') if first else None,owner_fd=fd,projection=p,roots=roots,browser=chromium,
            browser_sha=chromium_sha,module=module,records=root/'prometheus-custody',initial=initial)
    channel.send({'observation':r});channel.s.shutdown(socket.SHUT_WR)


if __name__=='__main__':
    try:
        need(len(sys.argv)==7 and os.getuid()!=0 and not sys.stdin.isatty());phase,root,elf,module,digest,fd=sys.argv[1:]
        payload=sys.stdin.buffer.read(16385);need(len(payload)<=16384 and bool(payload)==(phase=='first-use'))
        with socket.socket(fileno=int(fd)) as s:
            s.set_inheritable(False)  # never inherited by Node/Chromium
            s.settimeout(180)
            worker(Channel(s),Path(root),phase,Path(elf),Path(module),digest,payload or None)
    except Exception: raise SystemExit('Prometheus isolated phase refused; no replay') from None
