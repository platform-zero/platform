"""Confine QEMU, browser and tokens to a namespace with no external interfaces.
Only the existing image/search_link.py catalog connector runs outside it.
"""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys

HERE=Path(__file__).resolve().parent


def admission():
    available=int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines()
                       if line.startswith('MemAvailable:')))
    if available < 40 << 20:
        raise SystemExit('insufficient host headroom for real search')


def isolated(local_link=False):
    names={n for _,n in socket.if_nameindex()}
    if not local_link: return names=={'lo'}
    # DoneTick checks navigator.onLine. Both veth ends must be here, no routes.
    if names!={'lo','client','localpeer'}: return False
    def ip(*args): return json.loads(subprocess.check_output(['/usr/sbin/ip','-j',*args]))
    links={x['ifname']:x for x in ip('-d','link','show')}
    for name,peer in [('client','localpeer'),('localpeer','client')]:
        x=links[name]
        if (x.get('link')!=peer or 'link_netnsid' in x or 'master' in x or
                x.get('linkinfo',{}).get('info_kind')!='veth'): return False
    addresses=[(x['ifname'],a['local'],a['prefixlen']) for x in ip('addr','show')
               if x['ifname']!='lo' for a in x['addr_info']]
    return addresses==[('client','192.0.2.6',30)] and not ip('-4','route') and not ip('-6','route')


def host(channel,*,integrated=False):
    sys.path.insert(0,str(HERE.parents[1]/'image'))
    from search_link import diagnostic
    channel.settimeout(5400 if integrated else 2400)
    name,fds,flags,_=socket.recv_fds(channel,128,1)
    if not name and not fds: return  # e.g. VM admission refused
    if flags or len(fds)!=1: raise ValueError('missing private search socket')
    directory=Path(os.fsdecode(name))
    metadata=directory.lstat()
    if (directory.parent!=Path('/dev/shm') or not directory.name.startswith('p0-pw-')
            or metadata.st_uid!=os.getuid() or not stat.S_ISDIR(metadata.st_mode)
            or stat.S_IMODE(metadata.st_mode)!=0o700 or (directory/'search-counts.json').exists()):
        raise ValueError('unexpected search witness directory')
    with socket.socket(fileno=fds[0]) as peer:
        if (peer.family!=socket.AF_UNIX or peer.type!=socket.SOCK_STREAM
                or peer.getpeername() or peer.getsockname()): raise ValueError('expected socketpair')
        with diagnostic(peer,directory):
            channel.sendall(b'+')
            if channel.recv(1)!=b'-': raise RuntimeError('search control lost')
        channel.sendall(b'.')


def connector(fd,*,integrated=False):
    channel=socket.socket(fileno=fd)
    channel.set_inheritable(False);channel.settimeout(15)
    @contextlib.contextmanager
    def connect(peer,directory):
        with channel:
            if not isolated(integrated):
                raise RuntimeError('expected isolated search clients')
            name=os.fsencode(directory)
            if socket.send_fds(channel,[name],[peer.fileno()])!=len(name): raise RuntimeError('short handoff')
            peer.close()
            if channel.recv(1)!=b'+': raise RuntimeError('no catalog connector')
            try: yield
            finally:
                channel.sendall(b'-')
                if channel.recv(1)!=b'.': raise RuntimeError('search shutdown failed')
    return connect


def launch(args,*,integrated=False):
    if not os.getuid(): raise PermissionError('unprivileged search only')
    with contextlib.ExitStack() as stack:
        left,right=map(stack.enter_context,socket.socketpair())
        cmd=['unshare','--user','--map-current-user','--net','--keep-caps','--',sys.executable,'-IB',
             str(HERE/'search_isolation.py'),'--local-link' if integrated else '--loopback',
             os.readlink('/proc/self/ns/net'),str(right.fileno()),*args]
        with subprocess.Popen(cmd,pass_fds=(right.fileno(),)) as proc:
            right.close()
            try: host(left,integrated=integrated)
            finally: left.close()
            if proc.wait(timeout=320): raise RuntimeError('isolated search worker failed')


if __name__=='__main__':
    if sys.argv[1] not in ('--loopback','--local-link') or not os.getuid() or not isolated() or os.readlink('/proc/self/ns/net')==sys.argv[2]:
        raise SystemExit('requires a private network namespace')
    if sys.argv[1]=='--local-link':
        subprocess.run(['bash',HERE/'task_network.sh','--local-link',sys.argv[2]],check=True)
        if not isolated(True): raise SystemExit('unexpected local link')
    else:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            fcntl.ioctl(sock,0x8914,struct.pack('16sH22x',b'lo',1))  # SIOCSIFFLAGS, IFF_UP
    os.execvp('setpriv',['setpriv','--no-new-privs','--ambient-caps=-all','--inh-caps=-all',
                         sys.executable,'-IB',*sys.argv[4:],'--isolated-search',sys.argv[3]])
