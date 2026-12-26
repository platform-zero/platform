"""Injected only on a disposable NIC-free boot. Synthetic custody, not human custody.

The fixture operator initializes once and retires the exact bootstrap token.
Each share lives in a different short-lived process. The CA reader receives
neither bootstrap authority nor shares. Cold runs use a dedicated volatile
fixture disk outside the archived site. No credentials enter the report.
"""
import contextlib
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess as sp
import sys
import time
from uuid import uuid4

sys.path.insert(0,'/opt/ca/qualification/journey_core')
import openbao_restore as bao
from journey_registry import unique
import provider_guard as guard

SITE=Path('/var/lib/p0')
UNIT='p0v3-vm-bao'
ROOT=SITE/'volumes/bao-data'
MOUNT='keykeeper-team-example'
POLICY='458da715f394c12426384e08d98c1ac7da455830d869352fb505042bedc73e30'
KEY=b'rehearsal.openbao'


def need(ok):
    if not ok:raise PermissionError('disposable OpenBao rehearsal refused')


def quiet(*args,timeout=20):
    return sp.check_output(args,stdin=sp.DEVNULL,stderr=sp.DEVNULL,timeout=guard.bound(timeout)).strip()


def pin():
    need(os.getuid()==0 and not any(Path('/sys/class/net').glob('*/device')) and
         not os.path.lexists('/usr/share/p0/domain.json'))
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    need((creds/'p0-ca-journey').read_bytes()==(creds/'p0-ca-disruptive').read_bytes()==KEY and
         (creds/'p0-ca-disposable').read_bytes()==b'fresh-v1' and (creds/'p0-ca-mode').read_bytes()==b'sso' and
         (SITE/'site-id').read_bytes()==Path('/run/p0-ca-first-boot').read_bytes() and
         hashlib.sha256((SITE/'commission.policy').read_bytes()).hexdigest()==POLICY)
    plan=json.loads(Path('/usr/share/p0/assurance.json').read_bytes(),object_pairs_hook=unique)
    need([r for r in plan['functional'] if r['id']==bao.PROVIDER]==[bao.CONTRACT])
    return (SITE/'site-id').read_text().strip(),Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def target():
    fmt='{{.Id}} {{.Image}} {{(index .NetworkSettings.Networks "p0v3-vm-net-bao-private").IPAddress}}'
    cid,image,addr=quiet('podman','inspect','--type','container','--format',fmt,UNIT).decode().split()
    need(re.fullmatch('[0-9a-f]{64}',cid) and image=='2c755623159d92d5249a3553583ac48c3ebf53e2f4bf0c887384ae8c940df83e'
         and ipaddress.IPv4Address(addr) in ipaddress.IPv4Network('10.0.0.0/8'))
    return cid,addr


def request(method,path,body,token=None,expected=(200,204)):
    _,addr=target()
    ctx=ssl.create_default_context(cafile=str(SITE/'inputs/bao-ca.pem'))
    headers={'Content-Type':'application/json'}
    if token:headers['X-Vault-Token']=token
    with socket.create_connection((addr,8200),timeout=guard.bound(12)) as raw:
        client=http.client.HTTPSConnection('bao',8200,context=ctx,timeout=guard.bound(12))
        try:
            client.sock=ctx.wrap_socket(raw,server_hostname='bao')
            client.request(method,'/v1/'+path,json.dumps(body).encode() if body is not None else None,headers)
            # One request only. Allow durable initialization to finish under disk pressure.
            if method=='PUT' and path=='sys/init':client.sock.settimeout(guard.bound(90))
            reply=client.getresponse();data=reply.read(65537)
            need(reply.status in expected and len(data)<=65536)
            return json.loads(data,object_pairs_hook=unique) if data else {}
        finally:client.close()


def send(peer,data):
    raw=json.dumps(data).encode();need(len(raw)<=8192 and peer.send(raw)==len(raw))


def receive(peer):
    raw=peer.recv(8193);need(0<len(raw)<=8192)
    return json.loads(raw,object_pairs_hook=unique)


def child(stack,role):
    left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    with right:
        stack.enter_context(left);left.settimeout(guard.bound(240))
        proc=stack.enter_context(sp.Popen([sys.executable,'-IB',__file__,role,str(right.fileno())],
            pass_fds=(right.fileno(),),stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL))
        def stop():
            if proc.poll() is None:proc.kill()
        stack.callback(stop)
    return left,proc


def share(peer):
    slot,part=receive(peer);identity=str(uuid4())
    need(isinstance(part,str) and 16<=len(part)<=1024)
    for phase in {0:('initial','component'),1:('initial',),2:('component',)}[slot]:
        need(receive(peer)==phase)
        request('PUT','sys/unseal',dict(key=part),expected=(200,))
        send(peer,dict(custodian=identity))


def reader(peer,site,boot):
    def owner(action,fields):
        send(peer,dict(action=action,**fields))
        return receive(peer)
    def witness(path,token=None):
        if token:
            stage={'auth/token/lookup-self':'lookup','sys/auth':'restricted'}.get(path,'secret')
            send(peer,{'stage':stage})
        return bao.api(path,token)
    original=bao.exercise('initial',site,boot,owner,witness)
    need(owner('cut',original)=={'copied':True})
    recovered=bao.component_readback(site,boot,owner,witness)
    need(recovered==original)
    send(peer,dict(action='verified',**recovered))


def phase(label):
    # Only fixed stage names, never response content or custody metadata.
    print('P0_CA_BAO',label,flush=True)


def active(cluster):
    # Seal status changes before single-node Raft leadership is guaranteed.
    # Poll only public health, never retry a write or a credential exchange.
    deadline=float('inf') if guard.bound(45) is None else time.monotonic()+45
    while True:
        status,row=bao.api('sys/health')
        need(row.get('cluster_id')==cluster and row.get('initialized') is True and row.get('sealed') is False)
        if status==200:
            need(row.get('standby') is False)
            return
        need(status==429 and row.get('standby') is True and time.monotonic()<deadline)
        time.sleep(1)


def seed(root,*,cold=False):
    def put(path,doc):return request('POST',path,doc,root)
    record='demos/journey-'+uuid4().hex
    path=MOUNT+'/data/'+record
    phase('mount')
    put('sys/mounts/'+MOUNT,dict(type='kv',options={'version':'2'}))
    phase('policy')
    put('sys/policies/acl/'+bao.READER,dict(policy='path "auth/token/lookup-self" { capabilities = ["read"] }\n'
        +'path "auth/token/revoke-self" { capabilities = ["update"] }\n'
        +'path "'+path+'" { capabilities = ["read"] }\n'))
    pins=[]
    phase('versions')
    for cas in (0,1):
        value=secrets.token_hex(32)
        result=put(path,dict(options=dict(cas=cas),data=dict(value=value)))
        need(result['data']['version']==cas+1)
        pins.append(hashlib.sha256(value.encode()).hexdigest())
    phase('reader')
    token=put('auth/token/create',dict(policies=[bao.READER],no_default_policy=True,no_parent=True,
                                        renewable=False,ttl='4h' if cold else '15m'))['auth']['client_token']
    need(token and token!=root)
    phase('retire')
    put('auth/token/revoke-self',{})
    return record,pins,token


def cut():
    before,_=target()
    quiet('systemctl','stop',UNIT+'.service',timeout=150)
    need(not quiet('podman','ps','-q','--filter','name=^'+UNIT+'$') and ROOT.resolve(strict=True)==ROOT)
    # The application encrypts Raft state. Keep the untouched original and
    # restore a byte-exact, independent tree without any custody inputs.
    def inventory(directory):
        out={}
        for p in directory.rglob('*'):
            need(not p.is_symlink())
            if p.is_dir():continue
            need(p.is_file() and p.stat().st_nlink==1)
            with p.open('rb') as f:out[p.relative_to(directory)]=hashlib.file_digest(f,'sha256').hexdigest()
        need(out);return out
    original=SITE/'.ca-bao-stopped'
    need(not os.path.lexists(original))
    ROOT.rename(original);pins=inventory(original)
    quiet('cp','-a','--reflink=never',original,ROOT,timeout=100)
    quiet('sync','-f',ROOT)
    need(inventory(ROOT)==pins and all(not (ROOT/name).samefile(original/name) for name in pins))
    phase('restart')
    quiet('systemctl','start',UNIT+'.service',timeout=180)
    need(target()[0]!=before and inventory(original)==pins)
    return original,pins,inventory


def run():
    phase('admission')
    site,boot=pin()
    phase('target')
    target()
    with contextlib.ExitStack() as stack:
        lock=stack.enter_context(open(os.open('/run/p0-ca.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_CREAT,0o600),'r+b'))
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        Path('/run/p0-ca-bao-once').mkdir(mode=0o700)
        phase('custody')
        peer,worker=child(stack,'reader')
        holders=[child(stack,'share') for _ in range(3)]
        ids={};oracle=None
        for attempt,indices in [('initial',(0,1)),('component',(0,2))]:
            initial=attempt=='initial'
            phase('sealed' if initial else 'recovered')
            need(receive(peer)==dict(action='commission' if initial else 'original-cut',site=site,boot=boot))
            if initial:
                phase('initialize')
                payload=request('PUT','sys/init',dict(secret_shares=3,secret_threshold=2),expected=(200,))
                root=payload['root_token'];parts=payload['keys_base64']
                need(root and len(parts)==len(set(parts))==3)
                for index in range(3):send(holders[index][0],[index,parts[index]])
                del parts,payload
                send(peer,{'commissioned':True})
            else:
                need(oracle is not None)
                send(peer,oracle)
            phase('threshold')
            for step,index in enumerate(indices,1):
                need(receive(peer)==dict(action='custodian',step=step,threshold=2,shares=3))
                channel=holders[index][0];send(channel,attempt);receipt=receive(channel)
                identity=receipt['custodian']
                need(ids.setdefault(index,identity)==identity and len(set(ids.values()))==len(ids))
                send(peer,receipt)
            phase('unsealed')
            ask=receive(peer);cluster=ask['cluster']
            need(ask==dict(action='retire-and-read' if initial else 'read-only',cluster=cluster))
            phase('leader')
            active(cluster)
            if initial:
                record,versions,token=seed(root)
                oracle=dict(site=site,boot=boot,cluster=cluster,threshold=2,shares=3,retired=True,record=record,versions=versions)
            else:need(cluster==oracle['cluster'])
            phase('denial')
            denied=request('GET','auth/token/lookup-self',None,root,expected=(403,))
            need('permission denied' in denied['errors'])
            phase('readback')
            send(peer,dict(cluster=cluster,retiredStatus=403,reader=token,record=record))
            for stage in ('lookup','restricted','secret','secret'):
                need(receive(peer)=={'stage':stage})
                phase(stage)
            phase('compare')
            need(receive(peer)==dict(action='cut' if initial else 'verified',**oracle))
            if initial:
                phase('cut')
                original,pins,inventory=cut()
                send(peer,{'copied':True})
        phase('cleanup')
        need(worker.wait(timeout=10)==0 and inventory(original)==pins)
        request('POST','auth/token/revoke-self',{},token)
        request('GET','auth/token/lookup-self',None,token,expected=(403,))
        need(all(proc.wait(timeout=10)==0 for _,proc in holders) and pin()==(site,boot))
        quiet('systemctl','stop',UNIT+'.service',timeout=150)


def cold_share(peer):
    # One worker, one original share, one submission. No automatic retry.
    identity,part=receive(peer)
    need(isinstance(part,str) and 16<=len(part)<=1024)
    request('PUT','sys/unseal',dict(key=part),expected=(200,))
    send(peer,dict(custodian=identity))


def cold_pin(attempt):
    need(attempt in ('initial','returning') and os.getuid()==0 and
         not any(Path('/sys/class/net').glob('*/device')) and not os.path.lexists('/usr/share/p0/domain.json'))
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    need((creds/'p0-ca-disruptive').read_bytes()==('provider.openbao:synthetic:'+attempt).encode())
    first=Path('/run/p0-ca-first-boot')
    site=(SITE/'site-id').read_bytes()
    need(site==Path('/run/p0-ca-site').read_bytes() and not os.path.lexists(SITE/'ca-claims'))
    if attempt=='initial':
        need(first.read_bytes()==site and (creds/'p0-ca-disposable').read_bytes()==b'fresh-v1' and
             (creds/'p0-commission-v1').read_bytes()==(SITE/'commission.policy').read_bytes())
    else:
        need(not any(os.path.lexists(p) for p in (first,creds/'p0-ca-disposable',creds/'p0-commission-v1')))
    plan=Path('/usr/share/p0/assurance.json').read_bytes()
    need([r for r in json.loads(plan,object_pairs_hook=unique)['functional'] if r['id']==bao.PROVIDER]==[bao.CONTRACT])
    return dict(journey=bao.PROVIDER,site=site.decode().strip(),phase=attempt,
                boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),planSha256=hashlib.sha256(plan).hexdigest())


def cold(attempt):
    op=guard.procedure(7,attempt)
    auth=op.once('bind',cold_pin,attempt);initial=attempt=='initial';before=target()
    device='/dev/disk/by-id/virtio-p0-bao-synthetic'
    need(quiet('blockdev','--getsize64',device)==b'1048576' and
         quiet('blockdev','--getro',device)==(b'0' if initial else b'1'))
    Path('/run/p0-ca-bao-once').mkdir(mode=0o700)
    with contextlib.ExitStack() as stack:
        media=stack.enter_context(open(device,'r+b' if initial else 'rb',buffering=0))
        raw=media.read(1048576);need(len(raw)==1048576)
        if initial:need(not any(raw))
        else:
            state=json.loads(raw.rstrip(b'\0'),object_pairs_hook=unique)
            oracle=state['oracle'];holders=state['holders'];root=state['retired'];token=state['reader']
            need(state['auth']==dict(auth,phase='initial',boot=oracle['boot']) and oracle['boot']!=auth['boot'] and
                 oracle['site']==auth['site'] and len(holders)==2 and oracle['retired'] is True)
        peer,worker=child(stack,'cold-'+attempt)
        need(receive(peer)==dict(action='authorize',**auth))
        send(peer,dict(auth,isolated=True,syntheticShares=True,coldRestore=not initial))
        need(receive(peer)==dict(action='commission' if initial else 'original-cut',site=auth['site'],boot=auth['boot']))
        guard.publish(7,1)
        if initial:
            phase('initialize')
            payload=op.once('commission',request,'PUT','sys/init',dict(secret_shares=3,secret_threshold=2),expected=(200,))
            root=payload['root_token'];parts=payload['keys_base64']
            need(root and len(parts)==len(set(parts))==3)
            holders=[(str(uuid4()),part) for part in parts];del payload,parts
            send(peer,{'commissioned':True})
        else:op.once('original-cut',send,peer,oracle)
        phase('threshold')
        workers=[child(stack,'share-'+attempt) for _ in range(2)]
        for step,(channel,proc) in enumerate(workers,1):
            need(receive(peer)==dict(action='custodian',step=step,threshold=2,shares=3))
            if step==1:guard.publish(7,2)
            with op.step('first-share' if step==1 else 'second-share'):
                send(channel,holders[step-1]);receipt=receive(channel)
                need(receipt==dict(custodian=holders[step-1][0]) and proc.wait(timeout=guard.bound(10))==0)
            guard.publish(7,2+step)
            send(peer,receipt)
        ask=receive(peer);cluster=ask['cluster']
        need(ask==dict(action='retire-and-read' if initial else 'read-only',cluster=cluster))
        op.once('active',active,cluster)
        guard.publish(7,5)
        if initial:
            record,versions,token=op.once('seed',seed,root,cold=True)
            oracle=dict(site=auth['site'],boot=auth['boot'],cluster=cluster,threshold=2,shares=3,
                        retired=True,record=record,versions=versions)
        else:op.once('compare',need,cluster==oracle['cluster'])
        phase('denial')
        with op.step('retired'):
            denied=request('GET','auth/token/lookup-self',None,root,expected=(403,))
            need('permission denied' in denied['errors'])
        guard.publish(7,6)
        send(peer,dict(cluster=cluster,retiredStatus=403,reader=token,record=oracle['record']))
        phase('compare')
        need(receive(peer)==dict(action='retain',**dict(oracle,boot=auth['boot'])))
        if initial:
            # Return with the original first and third shares, not the initial pair.
            data=json.dumps(dict(auth=auth,oracle=oracle,holders=holders[::2],retired=root,reader=token)).encode()
            with op.step('retain'):
                need(len(data)<65536);media.seek(0);need(media.write(data)==len(data));os.fsync(media.fileno())
        else:
            with op.step('revoke'):
                request('POST','auth/token/revoke-self',{},token)
                request('GET','auth/token/lookup-self',None,token,expected=(403,))
        need(before==target() and cold_pin(attempt)==auth)
        send(peer,{'retained':True});need(worker.wait(timeout=guard.bound(15))==0)
        report=json.loads(Path('/run/p0-ca-bao/report.json').read_bytes(),object_pairs_hook=unique)
        op.once('report',need,report==dict(auth,checks={bao.PROVIDER:'awaiting-restore' if initial else 'passed'}))
        op.finish();guard.publish(7,7)
        return hashlib.sha256(json.dumps(oracle,sort_keys=True).encode()).hexdigest()


if __name__=='__main__':
    os.umask(0o077)
    need(guard.bound(1) is None)
    if len(sys.argv)==2:print('BAOCUT oracle',cold(sys.argv[1]),flush=True)
    elif len(sys.argv)==1:raise PermissionError('cold rehearsal only')
    else:
        role,fd=sys.argv[1:]
        with socket.socket(fileno=int(fd)) as peer:
            need(peer.family==socket.AF_UNIX and peer.type==socket.SOCK_SEQPACKET and not peer.getpeername() and not peer.getsockname())
            peer.settimeout(guard.bound(300))
            if role in ('share-initial','share-returning'):
                cold_pin(role.removeprefix('share-'))
                cold_share(peer);sys.exit(0)
            if role in ('cold-initial','cold-returning'):
                attempt=role.removeprefix('cold-');cold_pin(attempt)
                os.dup2(peer.fileno(),3,inheritable=True);os.set_inheritable(3,True)
                os.execv(sys.executable,[sys.executable,'-IB','/opt/ca/qualification/journey_core/fresh.py','--controlled',bao.PROVIDER,attempt])
            site,boot=pin()
            if role=='reader':reader(peer,site,boot)
            elif role=='share':share(peer)
            else:raise PermissionError('unknown rehearsal role')
