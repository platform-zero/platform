"""Disposable peer: real HTTPS edge plus local TLS mail only for Stalwart."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import ssl
import struct
import subprocess as sp

NS = 'p0-ca-peer'
TAP = 'ca-peer'
TUNSETIFF = 0x400454ca
TUNGETIFF = 0x800454d2
FLAGS = 0x0002 | 0x1000  # IFF_TAP | IFF_NO_PI
RULES = b'''table inet peer {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname ca-peer ip saddr 10.77.0.2 ip daddr 10.77.0.1 tcp dport 443 accept
    }
    chain output {
        type filter hook output priority 0; policy drop;
        oifname ca-peer ip saddr 10.77.0.1 ip daddr 10.77.0.2 tcp sport 443 ct state established accept
    }
    chain forward { type filter hook forward priority 0; policy drop; }
}
'''


def configure(ns, *, mail=False):
    if ns!=NS:
        raise PermissionError('unexpected peer namespace')
    def run(*args,data=None):
        sp.run(['ip','netns','exec',ns,*args],input=data,check=True,timeout=10)
    rules = RULES.replace(b'port 443 ',b'port { 443, 2465, 2993 } ') if mail else RULES
    run('nft','-f','-',data=rules)
    run('ip','tuntap','add','dev',TAP,'mode','tap')
    run('ip','link','set',TAP,'address','52:54:00:50:00:03')
    run('ip','addr','add','10.77.0.1/30','dev',TAP)
    run('ip','link','set',TAP,'up')


def verify(fd):
    name,flags=struct.unpack_from('16sH',fcntl.ioctl(fd,TUNGETIFF,bytes(40)))
    if name.rstrip(b'\0')!=TAP.encode() or flags & FLAGS != FLAGS:
        raise PermissionError('unexpected peer descriptor')


@contextmanager
def peer(mode, private):
    from workplace_plan import GROUPS, LANE_FIXTURES
    grouped=mode in GROUPS
    if not grouped and mode not in ('linked','isolation') and mode not in LANE_FIXTURES:
        yield sp.DEVNULL
        return
    from installed import SITE, transport
    # Copy only the required public trust anchors. No CA key, cookie, mailbox
    # or application password can enter the nested work disk through this file.
    roots=[SITE/'inputs/identity-ca.pem']
    if grouped or mode in LANE_FIXTURES:
        roots.append(SITE/'volumes/caddy-data/caddy/pki/authorities/local/root.crt')
    if grouped or mode=='seafile':
        roots.append(SITE/'inputs/seafile-ca.pem')
    if grouped or mode=='ledger':
        roots.append(SITE/'inputs/finance-ingress-ca.pem')
    if grouped or mode in ('delivery','organizer'):
        roots.append(SITE/'inputs/sogo-ca.pem')
    if grouped or mode=='delivery':
        roots.append(SITE/'inputs/mail-ca.pem')
    anchors=[]
    for path in roots:
        cert=path.read_text('ascii')
        if not re.fullmatch(r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?',cert):
            raise ValueError('expected one public CA')
        ssl.PEM_cert_to_DER_cert(cert)
        anchors.append(cert.strip()+'\n')
    ca=private/'peer-ca.pem'
    ca.write_text(''.join(anchors))
    ca.chmod(0o444)
    with transport(workplace=True,mail=grouped or mode=='delivery') as ns, open('/proc/self/ns/net','rb') as original, open('/run/netns/'+ns,'rb') as isolated:
        # The single-threaded root controller opens the TAP, then returns to
        # its own namespace before starting the unprivileged, loopback-only unit.
        # tun takes its network namespace at open, not at TUNSETIFF.
        os.setns(isolated.fileno(),os.CLONE_NEWNET)
        try:
            tap=open('/dev/net/tun','r+b',buffering=0)
        finally:
            os.setns(original.fileno(),os.CLONE_NEWNET)
        with tap:
            fcntl.ioctl(tap,TUNSETIFF,struct.pack('16sH22x',TAP.encode(),FLAGS))
            verify(tap)
            yield tap
