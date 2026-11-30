"""Opaque, loopback-only TLS forwarding. Not a proxy accepting target arguments."""
from contextlib import contextmanager
import os
import select
import signal
import socket
import subprocess
from admission import need


def bridge(a,b):
    ends={a:b,b:a}
    while ends:
        ready,_,_=select.select(list(ends),[],[],90)
        if not ready:return
        for s in ready:
            data=s.recv(65536)
            if data:ends[s].sendall(data)
            else:ends.pop(s).shutdown(socket.SHUT_WR)


@contextmanager
def listeners(engine,first):
    # Open original namespace fds, not addresses learned from an application.
    targets={443:'caddy',**({2993:'mail'} if first else {})}
    ns={p:os.open('/proc/'+engine.pid(n)+'/ns/net',os.O_RDONLY) for p,n in targets.items()}
    r,w=os.pipe();pid=os.fork()
    if pid==0:
        try:
            os.close(r);os.setsid();signal.signal(signal.SIGCHLD,signal.SIG_IGN)
            fd=os.open('/run/netns/sf-browser',os.O_RDONLY);os.setns(fd,os.CLONE_NEWNET);os.close(fd)
            listeners={}
            for port in targets:
                s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',port));s.listen(32);listeners[s]=port
            os.write(w,b'1');os.close(w)
            for _ in range(20000): # bounded lifetime within one already isolated phase
                socks,_,_=select.select(list(listeners),[],[])
                for s in socks:
                    client,_=s.accept();port=listeners[s]
                    if os.fork()==0:
                        try:
                            for listener in listeners:listener.close()
                            os.setns(ns[port],os.CLONE_NEWNET)
                            with socket.create_connection(('127.0.0.1',port),timeout=8) as upstream:
                                upstream.settimeout(90);client.settimeout(90);bridge(client,upstream)
                        finally:os._exit(0)
                    client.close()
        finally:os._exit(1)
    os.close(w)
    for fd in ns.values():os.close(fd)
    try:
        need(select.select([r],[],[],10)[0] and os.read(r,1)==b'1','loopback-relay');yield
    finally:
        os.close(r)
        try:os.killpg(pid,signal.SIGTERM)
        except ProcessLookupError:pass
        os.waitpid(pid,0)
