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
    """Parse *guest-produced* P/N frames before any service browser sees the namespace.
    Only the excluded's two first-use inputs go to private tmpfs; never to the host broker.
    """
    first=phase=='first-use'; need(phase in core.PHASES and pins[:2]==(b'P',0) and extra[:2]==(b'N',0))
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


def owner_pin(root):
    k=root/'keycloak'
    return core.pin([sha(private(k/n)) for n in ('first-use.intent.json','owner-mail.result.json','enrolled-totp.json','replacement.txt')])


def serve(case,phase,root,channel):
    need(channel.receive()=={'ready':phase})
    # Independent of the browser's result packet. These were compared to newly
    # observed guest frames and the completed original Keycloak predecessor.
    p=json.loads(private(root/'metrics-projection.json')); s=json.loads(private(root/'site-custody.json'))
    need(case.binding['policySha256']==s['policySha256']==p['policySha256'] and p['site']==s['siteId'] and
         p['actors']['operator']['subject']==s['site']['subject'])
    def run(packet,ack):
        channel.send(packet)
        if ack:
            seen=set()
            for allowed in ({'temporary-password'},{'change-password','enroll-totp'},{'change-password','enroll-totp'},{'redeem-mail'}):
                msg=channel.receive();action=msg.get('action');need(action in allowed and action not in seen and
                    msg=={'action':action,'role':'excluded','intent':case.pending});seen.add(action)
                channel.send({'ack':ack('excluded',action,case.pending)})
        out=channel.receive();need(set(out)=={'observation'} and not channel.s.recv(1));return out['observation']
    return core.run_phase(case,phase,p['site'],p['actors'],owner_pin(root),sha(raw(p)),run)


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
