"""Services-side threshold and scoped KV witness. No init, unseal or root credential API.

Run by the synthetic fixture on an isolated installation and its cold copy.
FD 3 is a private Unix socketpair, not a listening service. Only the fixture
handles share submission, bootstrap retirement and the original oracle.
"""
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
from uuid import UUID

from journey_registry import unique

PROVIDER='provider.openbao'
CONTRACT=dict(id=PROVIDER,client='provider',witnesses=['ordinary-boot-sealed','synthetic-share-submission',
    'threshold-unseal','recovery-unseal-binding','scoped-access','root-retirement'])
READER='qualification-bao-record-reader'


def require(ok):
    if not ok: raise PermissionError('custody witness refused')


def api(path,token=None):
    from provider_guard import bound
    address=subprocess.check_output(['podman','inspect','--type','container','--format',
        '{{(index .NetworkSettings.Networks "p0v3-vm-net-bao-private").IPAddress}}','p0v3-vm-bao'],
        text=True,timeout=bound(10)).strip()
    require(ipaddress.IPv4Address(address) in ipaddress.IPv4Network('10.0.0.0/8'))
    ctx=ssl.create_default_context(cafile='/var/lib/p0/inputs/bao-ca.pem')
    with socket.create_connection((address,8200),timeout=bound(10)) as sock:
        client=http.client.HTTPSConnection('bao',8200,context=ctx,timeout=bound(10))
        try:
            client.sock=ctx.wrap_socket(sock,server_hostname='bao')
            client.request('GET','/v1/'+path,headers={'X-Vault-Token':token} if token else {})
            response=client.getresponse(); raw=response.read(65537)
            require(len(raw)<=65536)
            return response.status,json.loads(raw,object_pairs_hook=unique)
        finally:
            client.close()


def readback(call,record,token):
    require(re.fullmatch('demos/journey-[0-9a-f]{32}',record) and re.fullmatch('[a-zA-Z0-9._-]{16,1024}',token))
    status,body=call('auth/token/lookup-self',token)
    require(status==200 and body['data']['policies']==[READER] and not body['data'].get('identity_policies'))
    status,body=call('sys/auth',token)
    # Same exact single-error forms as the stock OpenBao contract.cjs.
    require(status==403 and body['errors'] in (['permission denied'],['1 error occurred:\n\t* permission denied\n\n']))
    versions=[]
    for n in (1,2):
        status,body=call(f'keykeeper-team-example/data/{record}?version={n}',token)
        doc=body['data'];meta=doc['metadata'];value=doc['data']['value']
        require(status==200 and type(meta['version']) is int and meta['version']==n and
                meta['destroyed'] is False and meta['deletion_time']=='' and
                isinstance(value,str) and value)
        versions.append(hashlib.sha256(value.encode()).hexdigest())
    require(versions[0]!=versions[1])
    return versions


def exercise(phase,site,boot,owner,call=api):
    require(phase in ('initial','returning'))
    return _exercise(phase,site,boot,owner,call)


def component_readback(site,boot,owner,call=api):
    # A stopped component restored on the SAME boot is deliberately ineligible
    # for the independent cold installation path or its controlled report.
    return _exercise('component',site,boot,owner,call)


def _exercise(phase,site,boot,owner,call):
    def status():
        code,row=call('sys/seal-status')
        require(code==200 and row['type']=='shamir' and row.get('migration',False) is False and
                type(row['progress']) is int and type(row['initialized']) is bool and type(row['sealed']) is bool)
        if row['initialized']:
            require(type(row['t']) is int and type(row['n']) is int and 2<=row['t']<=row['n']<=255)
        return row
    initial=phase=='initial'
    row=status()
    require(row['sealed'] is True and row['initialized'] is (not initial) and row['progress']==0)
    original=owner('commission' if initial else 'original-cut',dict(site=site,boot=boot))
    if initial:
        require(original=={'commissioned':True} and original['commissioned'] is True)
    else:
        require(original['site']==site and (original['boot']==boot)==(phase=='component') and original['retired'] is True and
                str(UUID(original['boot']))==original['boot'] and type(original['threshold']) is int and
                type(original['shares']) is int and (row['t'],row['n'])==(original['threshold'],original['shares']))
    row=status(); t,n=row['t'],row['n']
    require(row['initialized'] is True and row['sealed'] is True and row['progress']==0)
    # Refuse a substituted threshold before requesting even the first share.
    if not initial:require((t,n)==(original['threshold'],original['shares']))
    custodians=[]
    for step in range(t):
        receipt=owner('custodian',dict(step=step+1,threshold=t,shares=n))
        require(set(receipt)=={'custodian'} and str(UUID(receipt['custodian']))==receipt['custodian'] and
                UUID(receipt['custodian']).int!=0 and receipt['custodian'] not in custodians)
        custodians.append(receipt['custodian'])
        row=status()
        require(row['initialized'] and row['t']==t and row['n']==n and row['sealed'] is (step+1<t) and row['progress']==(step+1)%t)
    cluster=str(UUID(row['cluster_id']))
    require(cluster==row['cluster_id'] and UUID(cluster).int!=0)
    if not initial:
        require((cluster,t,n)==(original['cluster'],original['threshold'],original['shares']))
    # Only the fixture probes the retired bootstrap token. Bind its denial to
    # this cluster; never accept that token in the CA reader.
    grant=owner('retire-and-read' if initial else 'read-only',dict(cluster=cluster))
    require(set(grant)=={'cluster','retiredStatus','reader','record'} and grant['cluster']==cluster and
            type(grant['retiredStatus']) is int and grant['retiredStatus']==403)
    versions=readback(call,grant['record'],grant['reader'])
    oracle=dict(site=site,boot=boot,cluster=cluster,threshold=t,shares=n,retired=True,
                record=grant['record'],versions=versions)
    if not initial: require(oracle==dict(original,boot=boot))
    return oracle


def authorize(phase,auth,approval):
    require(phase in ('initial','returning') and auth['phase']==phase and
            approval==dict(auth,isolated=True,syntheticShares=True,coldRestore=phase=='returning') and
            approval['isolated'] is True and approval['syntheticShares'] is True and
            approval['coldRestore'] is (phase=='returning'))


def run(phase,peer):
    require(os.getuid()==0 and not any(Path('/sys/class/net').glob('*/device')) and
            peer.family==socket.AF_UNIX and peer.type==socket.SOCK_SEQPACKET and not peer.getsockname() and not peer.getpeername())
    pid,uid,_=struct.unpack('3i',peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    require(pid!=os.getpid() and uid==0)
    from provider_guard import bound
    peer.settimeout(bound(900))
    def owner(action,fields):
        out=json.dumps(dict(action=action,**fields)).encode()
        require(peer.send(out)==len(out))
        answer=peer.recv(8193);require(len(answer)<=8192)
        return json.loads(answer,object_pairs_hook=unique)
    with open(os.open('/run/p0-ca.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_CREAT,0o600),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        plan=Path('/usr/share/p0/assurance.json').read_bytes()
        require([r for r in json.loads(plan,object_pairs_hook=unique)['functional'] if r['id']==PROVIDER]==[CONTRACT])
        site=Path('/var/lib/p0/site-id').read_text().strip()
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        auth=dict(journey=PROVIDER,site=site,boot=boot,phase=phase,planSha256=hashlib.sha256(plan).hexdigest())
        if phase=='initial':
            require(Path('/run/p0-ca-first-boot').read_text().strip()==site)
        else:
            require(not os.path.lexists('/run/p0-ca-first-boot'))
        authorize(phase,auth,owner('authorize',auth))
        work=Path('/run/p0-ca-bao');work.mkdir(mode=0o700)
        oracle=exercise(phase,site,boot,owner)
        retained=owner('retain',oracle)
        require(retained=={'retained':True} and retained['retained'] is True)
        status='passed' if phase=='returning' else 'awaiting-restore'
        (work/'report.json').write_text(json.dumps(dict(auth,checks={PROVIDER:status}))+'\n')

