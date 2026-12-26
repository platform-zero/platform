"""Controlled, Services-local domain-edge reload. No ACME, leaf handoff or external DNS."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE.parents[1]/'image/domain'),str(HERE.parent/'journeys/seafile')]
import policy
from domain_crl import checked_snapshot

PROVIDER='provider.caddy'
CONTRACT=dict(id=PROVIDER,client='provider',witnesses=['approved-authorities','tls-chain-and-crl','private-exclusions','reload'])
ROOT=Path('/usr/share/p0')
CREDENTIALS=Path('/run/p0-ca-caddy')


def target():
    import provider_guard as guard
    fmt='{{.Id}} {{.Image}} {{(index .NetworkSettings.Networks "p0v3-vm-net-domain-link").IPAddress}}'
    cid,image,addr=subprocess.check_output(['podman','inspect','--type','container','--format',fmt,'p0-domain-edge'],
                                           text=True,timeout=guard.bound(10)).split()
    if (len(cid)!=64 or bytes.fromhex(cid).hex()!=cid or image!=policy.CADDY_ID or
            ipaddress.IPv4Address(addr) not in ipaddress.IPv4Network('10.0.0.0/8')):
        raise PermissionError('wrong edge')
    return cid,addr


def handshake(ctx,addr,name):
    import provider_guard as guard
    with socket.create_connection((addr,8443),timeout=guard.bound(5)) as tcp,ctx.wrap_socket(tcp,server_hostname=name) as tls:
        return b''.join(ssl.DER_cert_to_PEM_cert(cert).encode() for cert in tls.get_unverified_chain())


def observe(addr,mode,crl):
    ctx=ssl.create_default_context()
    chains={host:handshake(ctx,addr,host) for host in policy.hosts_for(mode)}
    chain,=set(chains.values())
    with tempfile.TemporaryDirectory(dir='/run') as work:
        checked_snapshot(Path(work),chain,crl,profile=mode)
    exclusions(addr)
    return hashlib.sha256(chain).hexdigest()


def exclusions(addr):
    # Disable client-side hostname checks *only* on the negative path. A
    # wildcard certificate or any successful handshake is an exposure.
    reject=ssl.create_default_context()
    reject.check_hostname=False
    for name in [*(label+'.'+policy.ZONE for label in sorted(policy.PRIVATE)),'unlisted.invalid']:
        try:
            handshake(reject,addr,name)
        except ssl.SSLError as exc:
            if exc.reason not in ('TLSV1_ALERT_INTERNAL_ERROR','TLSV1_UNRECOGNIZED_NAME','SSLV3_ALERT_HANDSHAKE_FAILURE'):
                raise
        else:
            raise RuntimeError('unapproved authority accepted')


def reload_edge(cid,addr,witness):
    import provider_guard as guard
    op=guard.procedure(6,'edge')
    before=op.once('before',witness,addr)
    guard.publish(6,1)
    op.once('reload',subprocess.run,['podman','exec',cid,'/usr/bin/caddy','reload','--force','--config','/etc/p0-edge.json'],
                   check=True,capture_output=True,timeout=guard.bound(30))
    with op.step('unchanged'):
        if target()!=(cid,addr) or witness(addr)!=before:
            raise RuntimeError('edge changed on reload')
    op.finish()
    guard.publish(6,2)
    return before


def exercise(mode,crl):
    return reload_edge(*target(),lambda addr:observe(addr,mode,crl))


def run():
    if os.getuid(): raise PermissionError('root operator only')
    with open(os.open('/run/p0-ca.lock',os.O_RDWR|os.O_NOFOLLOW),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        raw=(ROOT/'assurance.json').read_bytes()
        plan=hashlib.sha256(raw).hexdigest()
        manifest=json.loads((ROOT/'domain.json').read_bytes())
        mode,=[m for m in policy.PROFILES if manifest==policy.manifest(m)]
        if [r for r in json.loads(raw)['functional'] if r['id']==PROVIDER]!=[CONTRACT]:
            raise PermissionError('missing edge contract')
        auth=CREDENTIALS/'authorization.json'
        crl=CREDENTIALS/'issuer.crl'
        for p,expected in ((CREDENTIALS,stat.S_IFDIR|0o700),(auth,stat.S_IFREG|0o400),(crl,stat.S_IFREG|0o400)):
            meta=p.lstat()
            if meta.st_uid or meta.st_mode!=expected or (p!=CREDENTIALS and meta.st_nlink!=1):
                raise PermissionError('untrusted deployment input')
        grant=json.loads(auth.read_bytes())
        if grant!=dict(journey=PROVIDER,planSha256=plan,site=Path('/var/lib/p0/site-id').read_text().strip(),
                       boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),operation='reload-once'):
            raise PermissionError('wrong reload authorization')
        claim=CREDENTIALS/'inflight'
        if os.path.lexists(CREDENTIALS/'completed'): raise PermissionError('already exercised')
        claim.mkdir(mode=0o700)
        auth.rename(claim/auth.name)
        chain=exercise(mode,crl)
        result=dict(mode='controlled',planSha256=plan,chainSha256=chain,checks={PROVIDER:'passed'})
        (claim/'report.json').write_text(json.dumps(result)+'\n')
        claim.rename(CREDENTIALS/'completed')

