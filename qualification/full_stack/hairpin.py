"""Ordinary LAN clients, real DNS and a server-side, one-connection ingress ACL.

Only the appliance side of the connection forwards to the guest. The clients
use their normal TCP stack; neither TLS nor DNS is sent through a test proxy.
"""
import asyncio
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess as sp
import tempfile
import threading
import time

from domain_mux import LOCAL, PUBLIC, split
from hairpin_lan import BIND, ORIGIN, ROUTER, resolve_crl
from verify import verify_edge

ADDRESSES = (BIND, ORIGIN, ROUTER)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def offer_listener(window, sock, stopped):
    """Host DNS custodian. Loan one bound, not-yet-listening server socket, not a data channel."""
    require((window.bind,window.origin,window.peer)==ADDRESSES, 'unexpected hairpin addresses')
    asyncio.run(window.public_dns(time.monotonic()+390))
    if stopped.is_set() or (window.root/'stop').exists():
        return
    sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_SAVE_SYN,1)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as control:
        control.settimeout(5)
        control.connect(str(window.root/'guest'))
        _, uid, _ = struct.unpack('3i',control.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        require(uid==os.getuid(), 'foreign diagnostic control socket')
        socket.send_fds(control,[b'H'],[sock.fileno()])
        end=time.monotonic()+180*60
        try:
            while not stopped.is_set() and not (window.root/'stop').exists():
                require(time.monotonic()<end,'hairpin window expired')
                if select.select([control],[],[],.5)[0]:
                    break
        finally:
            try:sock.shutdown(socket.SHUT_RDWR)
            except OSError:pass


def tcp_witness(header):
    """Extract just the kernel's original SYN sequence and timestamp, no payload."""
    if len(header)<40 or header[0]>>4!=4 or header[9]!=6:
        return None
    tcp=(header[0]&15)*4
    if tcp<20 or len(header)<tcp+20 or header[tcp+13]&0x17!=2:
        return None
    end=tcp+(header[tcp+12]>>4)*4
    if end!=len(header) or end<tcp+20:
        return None
    sequence=struct.unpack_from('!I',header,tcp+4)[0]
    pos=tcp+20
    while pos<end:
        field=header[pos]
        if not field:break
        if field==1:
            pos+=1
            continue
        if pos+2>end or header[pos+1]<2 or pos+header[pos+1]>end:
            return None
        if field==8 and header[pos+1]==10:
            return sequence,struct.unpack_from('!I',header,pos+2)[0]
        pos+=header[pos+1]
    return None


@contextmanager
def client_lan():
    from shared_vm import verify_private_lan
    verify_private_lan()
    proc=sp.Popen(['/usr/bin/sudo','-n','/usr/bin/python3','-IB',str(Path(__file__).with_name('hairpin_lan.py'))],
                  stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0)
    try:
        require(select.select([proc.stdout],[],[],40)[0] and proc.stdout.readline(32)==b'ready\n',
                'isolated DHCP client not ready')
        require(resolve_crl(),'CA revocation endpoint unavailable')
        yield proc
    finally:
        proc.stdin.close()
        require(proc.wait(timeout=30)==0,'disposable client interface did not close cleanly')
        proc.stdout.close()
        verify_private_lan()


class Ingress:
    def __init__(self,listener,lan,daemon,port):
        self.listener,self.lan,self.daemon,self.port=listener,lan,daemon,port
        self.lock=threading.Lock()
        self.counts=Counter()

    def check(self):
        require(self.lan.poll() is None and self.daemon.poll() is None,'hairpin controls stopped')

    def consume(self, fields):
        with self.lock:
            self.check()
            self.lan.stdin.write(('%d %d\n'%fields).encode('ascii'))
            require(select.select([self.lan.stdout],[],[],5)[0], 'ingress check timed out')
            answer=self.lan.stdout.readline(8)
            require(answer in (b'yes\n',b'no\n'),'lost ingress check')
            return answer==b'yes\n'

    async def admit(self, writer):
        peer=writer.get_extra_info('peername')
        if not peer or peer[0]!=ROUTER:
            self.counts['other-peer']+=1
            return False
        saved=writer.get_extra_info('socket').getsockopt(socket.IPPROTO_TCP,socket.TCP_SAVED_SYN,160)
        fields=tcp_witness(saved)
        if not fields or not await asyncio.to_thread(self.consume,fields):
            self.counts['not-matched']+=1
            return False
        self.counts['matched']+=1
        return True

    @contextmanager
    def routes(self,web,fingerprint):
        with split(self.port,web,ingress=self) as (port,snapshot,stop):
            require(port==443,'private route address mismatch')
            for name in LOCAL:
                require(socket.gethostbyname(name)=='127.0.0.1','private operator origin not isolated')
            # This is client-side resolution and normal public port 443, not a loopback probe.
            verify_edge(443,ssl.create_default_context(),fingerprint,public=ORIGIN)
            require(PUBLIC<=snapshot().keys(),'direct public transport missing a return flight')
            yield port,snapshot,stop


@contextmanager
def gateway(bind,origin,peer,port,fingerprint,log_directory):
    from domain_gateway import daemon_command, private_probe, publish_status
    require((bind,origin,peer)==ADDRESSES, 'unreviewed diagnostic LAN')
    require(private_probe(port,fingerprint)=='verified','private guest TLS failed before DNS')
    require(not any(os.environ.get(key) for key in ('SSLKEYLOGFILE','SSL_CERT_FILE','SSL_CERT_DIR')),
            'ordinary clients need unmodified system trust')
    names={word.rstrip('.') for word in Path('/etc/hosts').read_text().lower().split()}
    require(not PUBLIC.intersection(names) and LOCAL<=names,'public hosts override or missing private addresses')
    dns=[line.split()[1] for line in Path('/etc/resolv.conf').read_text().splitlines()
         if line.split()[:1]==['nameserver']]
    require(dns==[ROUTER], 'unexpected LAN DNS resolver')
    with (client_lan() as lan, tempfile.TemporaryDirectory(prefix='p0-hp-',dir='/dev/shm') as directory,
          socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as broker):
        root=Path(directory)
        broker.bind(str(root/'guest'))
        broker.listen(1)
        unit='p0-journey-domain-'+root.name
        argv=[*daemon_command(unit,root,*ADDRESSES),'--ordinary']
        with (log_directory/(unit+'.log')).open('xb') as log:
            child=sp.Popen(argv,stdin=sp.DEVNULL,stdout=log,stderr=log)
        try:
            end=time.monotonic()+650
            while not select.select([broker],[],[],.5)[0]:
                require(child.poll() is None and time.monotonic()<end,'ordinary domain window not ready')
            with broker.accept()[0] as control:
                control.settimeout(6)
                data,fds,flags,_=socket.recv_fds(control,1,1,socket.MSG_CMSG_CLOEXEC)
                require(data==b'H' and len(fds)==1 and not flags&socket.MSG_CTRUNC,'invalid server descriptor')
                with socket.socket(fileno=fds[0]) as listener:
                    require(listener.getsockname()==(BIND,443) and not listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)
                            and listener.getsockopt(socket.IPPROTO_TCP,socket.TCP_SAVE_SYN)==1,'wrong server socket')
                    ingress=Ingress(listener,lan,child,port)
                    try:
                        yield ingress
                    finally:
                        print('Direct hairpin connection counts:',json.dumps(dict(ingress.counts),sort_keys=True),flush=True)
        finally:
            if child.poll() is None:
                publish_status(root/'stop','stop')
                child.wait(timeout=980)
            require(child.returncode==0 and (root/'clean').read_text().strip()=='p0-domain-dns-clean-v1',
                    'failed to close the ordinary domain window')
