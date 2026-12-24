"""Disposable synthetic CRL and reload rehearsal. Never a production domain receipt."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess as sp
import tempfile
import time

import caddy_case as edge
from caddy_case import policy

KEY='rehearsal.caddy'
NAME='p0-domain-edge'
SITE=Path('/var/lib/p0')


def require(ok):
    if not ok:raise PermissionError('disposable edge rehearsal refused')


def quiet(*args,cwd=None):
    return sp.check_output(args,stdin=sp.DEVNULL,stderr=sp.DEVNULL,cwd=cwd,timeout=40).strip()


def fixture(root):
    # Neither the CA key nor its database is mounted in the edge. The CRL
    # distribution point is inert: validation uses only the signed local bytes.
    directory=root/'edge';directory.mkdir(mode=0o755);directory.chmod(0o755)
    current=directory/'current';current.mkdir(mode=0o755);current.chmod(0o755)
    (root/'index').touch();(root/'serial').write_text('1000\n')
    (root/'ca.cnf').write_text('''[ca]
default_ca=issuer
[issuer]
certificate=ca.pem
private_key=ca.key
database=index
serial=serial
new_certs_dir=.
default_md=sha256
default_days=1
default_crl_hours=1
policy=subject
[subject]
commonName=supplied
[server]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
crlDistributionPoints=URI:http://issuer.invalid/disposable.crl
subjectAltName='''+','.join('DNS:'+host for host in policy.HOSTS)+'\n')
    def openssl(*args):quiet('/usr/bin/openssl',*args,cwd=root)
    common=('-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc')
    openssl('req',*common,'-x509','-days','1','-subj','/CN=Disposable edge rehearsal',
            '-addext','basicConstraints=critical,CA:true','-addext','keyUsage=critical,keyCertSign,cRLSign',
            '-out','ca.pem','-keyout','ca.key')
    cert=current/'fullchain.pem';key=current/'privkey.pem'
    openssl('req',*common,'-subj','/CN='+policy.HOSTS[0],'-out','request','-keyout',key)
    ca=('ca','-batch','-config','ca.cnf')
    openssl(*ca,'-extensions','server','-in','request','-notext','-out',cert)
    openssl(*ca,'-gencrl','-out','valid.crl')
    openssl(*ca,'-revoke',cert)
    openssl(*ca,'-gencrl','-out','revoked.crl')
    for name in ('valid','revoked'):
        (root/(name+'.pem')).write_bytes((root/'ca.pem').read_bytes()+(root/(name+'.crl')).read_bytes())
    for name in {'edge',*policy.ROOTS.values()}:
        path=directory/(name+'-ca.pem');path.write_bytes((root/'ca.pem').read_bytes());path.chmod(0o444)
    config=root/'config.json';config.write_text(json.dumps(policy.edge_config('sso')));config.chmod(0o444)
    cert.chmod(0o444)
    return cert.read_bytes()


def context(root,name):
    ctx=ssl.create_default_context(cafile=str(root/(name+'.pem')))
    ctx.verify_flags|=ssl.VERIFY_CRL_CHECK_LEAF
    return ctx


def witness(root,leaf,addr):
    valid=context(root,'valid')
    for host in policy.HOSTS:require(edge.handshake(valid,addr,host)==leaf)
    try:edge.handshake(context(root,'revoked'),addr,policy.HOSTS[0])
    except ssl.SSLCertVerificationError as error:require(error.verify_code==23)
    else:raise RuntimeError('revoked synthetic leaf accepted')
    edge.exclusions(addr)
    return hashlib.sha256(leaf).hexdigest()


def run():
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    require(os.getuid()==0 and not any(Path('/sys/class/net').glob('*/device')) and
            not os.path.lexists(edge.ROOT/'domain.json') and not os.path.lexists('/run/p0-domain') and
            (creds/'p0-ca-journey').read_bytes()==(creds/'p0-ca-disruptive').read_bytes()==KEY.encode() and
            (creds/'p0-ca-disposable').read_bytes()==b'fresh-v1' and (creds/'p0-ca-mode').read_bytes()==b'sso' and
            Path('/run/p0-ca-first-boot').read_bytes()==(SITE/'site-id').read_bytes())
    plan=json.loads((edge.ROOT/'assurance.json').read_bytes())
    require([row for row in plan['functional'] if row['id']==edge.PROVIDER]==[edge.CONTRACT])
    with open(os.open('/run/p0-ca.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_CREAT,0o600),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        Path('/run/p0-ca-edge-once').mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir='/run') as tmp:
            root=Path(tmp);leaf=fixture(root)
            key=root/'edge/current/privkey.pem';os.chown(key,1000,1000);key.chmod(0o400)
            quiet('podman','network','create','--internal',policy.LINK)
            try:
                network,=json.loads(quiet('podman','network','inspect',policy.LINK))
                require(network['internal'] is True and not quiet('podman','ps','-aq','--filter','network='+policy.LINK))
                cid=quiet('podman','run','-d','--name',NAME,'--pull=never','--user=1000:1000','--cap-drop=all',
                          '--security-opt=no-new-privileges','--network='+policy.LINK,'--http-proxy=false',
                          '--read-only','--image-volume=ignore','--log-driver=none','--memory=256m','--pids-limit=128',
                          '--tmpfs=/tmp:rw,noexec,nosuid,nodev,mode=1777,size=16m','--env=HOME=/tmp',
                          '--env=XDG_CONFIG_HOME=/tmp/config','--env=XDG_DATA_HOME=/tmp/data',
                          f'--volume={root}/edge:/edge:ro,rprivate',f'--volume={root}/config.json:/etc/p0-edge.json:ro,rprivate',
                          '--entrypoint=/usr/bin/caddy',policy.CADDY_ID,'run','--config','/etc/p0-edge.json').decode('ascii')
                require(re.fullmatch('[a-f0-9]{64}',cid))
                try:
                    current,addr=edge.target();require(current==cid)
                    deadline=time.monotonic()+20
                    while True:
                        try:
                            with socket.create_connection((addr,8443),timeout=2):break
                        except ConnectionRefusedError:
                            if time.monotonic()>=deadline:raise
                            time.sleep(.2)
                    edge.reload_edge(cid,addr,lambda host:witness(root,leaf,host))
                finally:quiet('podman','rm','--force',cid)
            finally:quiet('podman','network','rm',policy.LINK)
