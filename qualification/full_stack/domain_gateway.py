#!/usr/bin/python3
"""One site in an isolated client namespace, with a one-use same-link HTTPS relay.

The domain data plane is byte-transparent. Only a ClientHello from the
owner-only Unix socket can authorize one reflected connection on TCP 443.
Credentials, private routes, mail, and RTC never traverse this relay unless
part of the selected public HTTPS protocol; it does not terminate TLS.
"""
import argparse
import asyncio
from collections import Counter
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import resource
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from domain_mux import PUBLIC, first_record, hello_host, split
from cloud import Cloud, Leases, require
from serve import reserve
from verify import AUTH, connect, verify_edge

HERE=Path(__file__).resolve()


def private_dir(path):
    st=path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077,
            'domain gateway requires owner-only control directory')
    return path


def publish_status(path,text):
    with path.open('x') as f: f.write(text+'\n')


async def measured_pipe(reader, writer, counts, direction):
    """Aggregate socket progress only; never store a payload, SNI, or ticket."""
    try:
        while data := await asyncio.wait_for(reader.read(65536), 180):
            counts[direction+'-read'] += len(data)
            writer.write(data)
            await asyncio.wait_for(writer.drain(), 15)
            counts[direction+'-drained'] += len(data)
        counts[direction+'-eof'] += 1
        writer.write_eof()
    except (OSError, TimeoutError):
        counts[direction+'-io-ended'] += 1
        # This side can no longer transfer data. Do not keep the same socket
        # alive for new HTTP requests while the opposite direction is idle.
        writer.close()


class Window:
    def __init__(self,root,bind,origin,peer,*,tcp_port=443):
        self.root,self.bind,self.origin,self.peer=root,bind,origin,peer
        self.tcp_port=tcp_port
        self.pending={}
        self.counts=Counter()
        self.tasks=set()
        self.stop=asyncio.Event()

    async def work(self,r,w,*,internet):
        peer=w.get_extra_info('peername')
        if len(self.tasks)>=192 or self.stop.is_set() or (internet and (not peer or peer[0]!=self.peer)):
            w.close();return
        task=asyncio.current_task();self.tasks.add(task)
        other=None;offer=None
        stage='inbound-hello' if internet else 'dispatch-hello'
        self.counts[stage]+=1
        try:
            record=await first_record(r)
            name=hello_host(record)
            if name not in PUBLIC:return
            token=hashlib.sha256(record).digest()
            if internet:
                until=self.pending.pop(token,0)
                if until<time.monotonic():
                    self.counts['inbound-not-admitted']+=1
                    return
                stage='guest-connect';self.counts['admitted-hello']+=1
                reader,other=await asyncio.wait_for(asyncio.open_unix_connection(self.root/'guest'),5)
                self.counts['guest-connected']+=1
            else:
                stage='resolve-origin';loop=asyncio.get_running_loop()
                answers=await asyncio.wait_for(loop.getaddrinfo(name,443,type=socket.SOCK_STREAM),6)
                if {row[4][0] for row in answers}!={self.origin}:return
                if token in self.pending:return
                stage='connect-origin'
                reader,other=await asyncio.wait_for(asyncio.open_connection(self.origin,self.tcp_port,local_addr=(self.bind,0)),5)
                self.counts['origin-connected']+=1
                if self.stop.is_set():return
                offer=token
                self.pending[token]=time.monotonic()+7
            stage='guest-write' if internet else 'origin-write'
            other.write(record)
            await asyncio.wait_for(other.drain(),5)
            self.counts['guest-hello-written' if internet else 'origin-hello-written']+=1
            async with asyncio.TaskGroup() as g:
                hop = 'guest' if internet else 'origin'
                g.create_task(measured_pipe(r,other,self.counts,'to-'+hop))
                g.create_task(measured_pipe(reader,w,self.counts,'from-'+hop))
        except (OSError,TimeoutError,ValueError,asyncio.IncompleteReadError):
            self.counts[stage+'-refused']+=1
        finally:
            if offer is not None:self.pending.pop(offer,None)
            if other is not None:other.close()
            w.close();self.tasks.discard(task)

    async def public_dns(self,until):
        loop=asyncio.get_running_loop()
        while time.monotonic()<until and not self.stop.is_set() and not (self.root/'stop').exists():
            async def answer(name):
                try:
                    rows=await asyncio.wait_for(loop.getaddrinfo(name,443,type=socket.SOCK_STREAM),8)
                    return {row[4][0] for row in rows}=={self.origin}
                except (OSError,TimeoutError):return False
            if all(await asyncio.gather(*(answer(name) for name in sorted(PUBLIC)))):return
            await asyncio.sleep(3)
        raise RuntimeError('public resolver did not see the reviewed A leases')

    async def run(self,sock,seconds):
        loop=asyncio.get_running_loop()
        for sig in (signal.SIGINT,signal.SIGTERM):loop.add_signal_handler(sig,self.stop.set)
        await self.public_dns(time.monotonic()+390)
        socket_path=self.root/'out'
        require(not os.path.lexists(socket_path),'stale domain relay')
        front=await asyncio.start_server(lambda r,w:self.work(r,w,internet=True),sock=sock,backlog=64)
        movement=None
        try:
            movement=await asyncio.start_unix_server(lambda r,w:self.work(r,w,internet=False),path=socket_path,backlog=64)
            os.chmod(socket_path,0o600)
            publish_status(self.root/'ready','p0-domain-hairpin-v1')
            end=time.monotonic()+seconds
            while not self.stop.is_set() and not (self.root/'stop').exists():
                if time.monotonic()>=end:raise RuntimeError('public journey window expired')
                try:await asyncio.wait_for(self.stop.wait(),.5)
                except TimeoutError:pass
        finally:
            self.stop.set()
            front.close()
            if movement is not None:movement.close()
            for task in tuple(self.tasks):task.cancel()
            await asyncio.gather(*tuple(self.tasks),return_exceptions=True)
            await front.wait_closed()
            if movement is not None:await movement.wait_closed()
            socket_path.unlink(missing_ok=True)
            print('Relay phases:',json.dumps(dict(self.counts),sort_keys=True),flush=True)


def daemon(root,bind,origin,peer,*,ordinary=False):
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    require(not os.environ.get('SSLKEYLOGFILE'),'TLS key logging is not permitted')
    private_dir(root)
    if ordinary:
        from hairpin import ADDRESSES, offer_listener
        require((bind,origin,peer)==ADDRESSES,'unreviewed diagnostic LAN')
    # The router peer alone never authorizes a connection.
    local=tuple(map(ipaddress.ip_network,('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
    wan=ipaddress.IPv4Address(origin)
    require(wan.is_global and not wan.is_multicast and all(any(ipaddress.IPv4Address(addr) in net for net in local)
            for addr in (bind,peer)), 'unexpected public origin or LAN address')
    require(stat.S_ISSOCK((root/'guest').lstat().st_mode),'guest relay socket required')
    stopped=threading.Event()
    for sig in (signal.SIGINT,signal.SIGTERM): signal.signal(sig,lambda *_:stopped.set())
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        reserve(sock,bind)
        leases=Leases(Cloud())
        with leases.published(origin,stopped=stopped):
            require(not stopped.is_set(),'public window canceled')
            window=Window(root,bind,origin,peer)
            if ordinary:
                offer_listener(window,sock,stopped)
            else:
                asyncio.run(window.run(sock,180*60))
        leases.preflight(origin)
    publish_status(root/'clean','p0-domain-dns-clean-v1')


@contextmanager
def guest_relay(path,port):
    ready=threading.Event();box={}; tasks=set(); counts=Counter()
    async def bridge(r,w):
        t=asyncio.current_task();tasks.add(t);other=None
        try:
            if len(tasks)>192:return
            reader,other=await asyncio.wait_for(asyncio.open_connection('127.0.0.1',port),6)
            counts['forward-connected']+=1
            async with asyncio.TaskGroup() as g:
                g.create_task(measured_pipe(r,other,counts,'to-forward'))
                g.create_task(measured_pipe(reader,w,counts,'from-forward'))
        except (OSError,TimeoutError):counts['forward-connect-error']+=1
        finally:
            w.close()
            if other is not None:other.close()
            tasks.discard(t)
    async def main():
        server=await asyncio.start_unix_server(bridge,path=path,backlog=64)
        os.chmod(path,0o600)
        stop=asyncio.Event(); loop=asyncio.get_running_loop()
        box['stop']=lambda:loop.call_soon_threadsafe(stop.set)
        box['loop']=loop
        ready.set()
        try: await stop.wait()
        finally:
            server.close()
            for t in tuple(tasks): t.cancel()
            await asyncio.gather(*tuple(tasks),return_exceptions=True)
            await server.wait_closed()
            path.unlink(missing_ok=True)
    worker=threading.Thread(target=lambda:asyncio.run(main()),daemon=True)
    worker.start()
    if not ready.wait(8):raise RuntimeError('namespace TLS relay did not start')
    def snapshot():
        done=threading.Event(); result={}
        def copy():
            result.update(counts);done.set()
        box['loop'].call_soon_threadsafe(copy)
        if not done.wait(5):raise RuntimeError('namespace relay counters unavailable')
        return result
    try:yield snapshot
    finally:
        box['stop']();worker.join(8)
        if worker.is_alive():raise RuntimeError('namespace TLS relay did not close')


def check_transport(probe,fingerprint):
    context=ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt')
    # Retry a transient timeout only. Domain, certificate, issuer and route
    # assertions still have to pass on one complete attempt before dispatch.
    for attempt in range(3):
        try:
            verify_edge(probe,context,fingerprint)
            return
        except TimeoutError:
            if attempt==2:raise
            print('Same-link HTTPS preflight timed out; retrying bounded transport check.',flush=True)
            time.sleep(1.5)


def private_probe(endpoint, fingerprint):
    ctx=ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt')
    try:
        if isinstance(endpoint,Path):
            with split(endpoint,0) as (port,_,__):
                with connect(port,AUTH,ctx,fingerprint): pass
        else:
            with connect(endpoint,AUTH,ctx,fingerprint): pass
        return 'verified'
    except ssl.SSLCertVerificationError: return 'untrusted'
    except TimeoutError: return 'timeout'
    except (OSError,RuntimeError): return 'refused'


def daemon_command(unit,root,bind,origin,peer):
    return ['/usr/bin/sudo','-n','/usr/bin/systemd-run','--wait','--pipe','--collect','--unit='+unit,
            '--uid='+str(os.getuid()),'--gid='+str(os.getgid()),'--setenv=HOME='+str(Path.home()),
            '--property=AmbientCapabilities=CAP_NET_BIND_SERVICE','--property=CapabilityBoundingSet=CAP_NET_BIND_SERVICE',
            '--property=NoNewPrivileges=yes','--property=LimitCORE=0','--property=KillMode=mixed','--property=TimeoutStopSec=15min',
            '/usr/bin/python3','-IB',str(HERE),str(root),bind,origin,peer]


@contextmanager
def gateway(bind,origin,peer,port,fingerprint,log_directory):
    with tempfile.TemporaryDirectory(prefix='p0-dgw-',dir='/dev/shm') as directory:
        root=Path(directory)
        unit='p0-journey-domain-'+root.name.removeprefix('p0-dgw-')
        argv=daemon_command(unit,root,bind,origin,peer)
        # Any daemon diagnostics are fixed statuses, no app subprocess output or payloads.
        with (guest_relay(root/'guest',port) as counts, (log_directory/(unit+'.log')).open('xb') as log,
              (log_directory/(unit+'.tls.jsonl')).open('x',buffering=1) as trace):
            started=time.monotonic()
            def record(stage, **extra):
                trace.write(json.dumps(dict(stage=stage,elapsedSeconds=round(time.monotonic()-started,3),**extra),sort_keys=True)+'\n')
            def control(stage):
                forward=private_probe(port,fingerprint)
                unix=private_probe(root/'guest',fingerprint)
                record(stage,forward=forward,unix=unix,relay=counts())
                return forward==unix=='verified'
            require(control('before-dns'),'guest TLS forward did not verify before DNS publication')
            child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=log,stderr=log)
            try:
                end=time.monotonic()+650
                next_probe=time.monotonic()+10
                while not (root/'ready').exists():
                    now=time.monotonic()
                    if child.poll() is not None or now>=end:raise RuntimeError('domain publication did not reach readiness')
                    if now>=next_probe:
                        control('waiting-for-dns')
                        next_probe=time.monotonic()+30
                    time.sleep(.25)
                require((root/'ready').read_text().strip()=='p0-domain-hairpin-v1','bad readiness marker')
                control('after-dns')
                before=counts()
                try:
                    with split(root/'out',0) as (probe,_,__):
                        check_transport(probe,fingerprint)
                finally:
                    record('reflected-preflight-ended',relay_delta=dict(Counter(counts())-Counter(before)))
                    control('after-reflection')
                yield root/'out'
            finally:
                # Before VM teardown/terminal detach: stop listener, remove DNS,
                # and independently confirm the daemon's clean receipt.
                if child.poll() is None:
                    publish_status(root/'stop','stop')
                    child.wait(timeout=980)
                require(child.returncode==0 and (root/'clean').is_file() and
                        (root/'clean').read_text().strip()=='p0-domain-dns-clean-v1','domain publication did not cleanly end')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path);p.add_argument('bind');p.add_argument('origin');p.add_argument('peer')
    p.add_argument('--ordinary',action='store_true',help='loan only the reserved server socket to a disposable hairpin diagnostic')
    daemon(**vars(p.parse_args()))
