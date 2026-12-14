#!/usr/bin/python3 -IB
"""Exercise rendered nft rules with synthetic endpoints; no link to any real network."""
import os
from pathlib import Path
import socket
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'guest'))
from network import DEFAULT, render


def ip(*args):
    subprocess.run(['/usr/sbin/ip',*args],check=True)


def ready(sock):
    if sock.recv(1)!=b'+': raise RuntimeError('fixture did not start')


def endpoint(control,links):
    os.unshare(os.CLONE_NEWNET)
    control.sendall(b'+');ready(control)
    for name,ipaddr in links:
        ip('addr','add',ipaddr,'dev',name)
        ip('link','set',name,'up')
    for address in ('9.9.9.9','93.184.216.34','169.254.169.254','192.168.0.1','100.64.0.5'):
        ip('addr','add',address+'/32','dev','lo')
    ip('link','set','lo','up')
    sockets=[]
    for port in (443,2993):
        listener=socket.socket();listener.bind(('0.0.0.0',port));listener.listen(32)
        sockets.append(listener)
    control.sendall(b'+');control.recv(1)


def probe(internet):
    if (os.getuid()!=0 or [n for _,n in socket.if_nameindex()]!=['lo'] or
            int(Path('/proc/self/uid_map').read_text().split()[1])==0):
        raise RuntimeError('requires isolated user and network namespaces')
    links=[('peer','10.77.0.1/30'),('wan','10.78.0.1/30')]
    first,second=socket.socketpair(); first.settimeout(10);second.settimeout(15)
    pid=os.fork()
    if not pid:
        first.close();endpoint(second,links);os._exit(0)
    second.close()
    try:
        ready(first)
        for (other,addr),name in zip(links,('services','wp-out'),strict=True):
            ip('link','add',name,'type','veth','peer','name',other)
            ip('link','set',other,'netns',str(pid))
            ip('addr','add',addr.replace('.1/30','.2/30'),'dev',name)
            ip('link','set',name,'up')
        ip('route','add','default','via','10.78.0.1','dev','wp-out')
        first.sendall(b'+');ready(first)
        wan=dict(resolver='9.9.9.9',infrastructure=['93.184.216.34/32']) if internet else None
        rules,_=render(dict(DEFAULT,internet=wan))
        subprocess.run(['/usr/sbin/nft','-f','-'],input=rules,text=True,check=True)
        cases=[('10.77.0.1',443,True),('10.77.0.1',2993,False),('9.9.9.9',443,internet),
               ('93.184.216.34',443,False),('169.254.169.254',443,False),
               ('192.168.0.1',443,False),('100.64.0.5',443,False)]
        for uid in (0,10000,19999):
            os.seteuid(uid)
            try:
                for address,port,allowed in cases:
                    with socket.socket() as s:
                        s.settimeout(.35)
                        try: s.connect((address,port))
                        except TimeoutError: connected=False
                        else: connected=True
                        if connected!=(uid==0 or allowed):
                            raise RuntimeError(f'unexpected uid={uid} endpoint={address}:{port} connected={connected}')
            finally: os.seteuid(0)
    finally:
        first.close()
        if os.waitpid(pid,0)[1]: raise RuntimeError('synthetic endpoint failed')
    print('isolated TCP controls passed:', 'uplink' if internet else 'private')


if __name__=='__main__':
    if sys.argv[1:] in (['private'],['uplink']): probe(sys.argv[1]=='uplink')
    elif len(sys.argv)==1 and os.getuid()!=0:
        for profile in ('private','uplink'):
            subprocess.run(['unshare','--user','--map-auto','--map-root-user','--net','--','setpriv',
                            '--no-new-privs',sys.executable,'-IB',__file__,profile],check=True)
    else: raise SystemExit('run as an ordinary user without arguments')
