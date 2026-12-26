"""Volatile coordinated-only provider supervision. Not an authorization channel."""
import os
from pathlib import Path
import re
import selectors
import stat
import sys
import socket

# The observer creates this in a root-only tmpfs runtime directory. Installed
# services can send bounded stage codes without inheriting the console fd.
PIPE=Path('/run/p0-observe/proofs')
PROVIDERS=('postgres','mariadb','opensearch','rss','memcached','valkey','caddy','openbao')
STAGES=(1,2,1,3,3,3,2,7)


# Operation records are not UART proof. A returned call is not a verified
# provider receipt; only the original, separate publish() sites grant credit.
OPERATIONS=(('identity','cross-database-denial'),('ca-seed','ca-verify'),
            ('create','health-denied','query'),('disabled','fixture','readback','cleanup'),
            ('isolated','add','read','replace','miss','rewrite','delete'),
            ('acl','store','queue','pop','replace','retained','consume','cleanup'),
            ('before','reload','unchanged'),
            ('bind','commission','first-share','second-share','active','seed','retired','retain','report'))


def names(index,phase):
    if index in (0,1,2,7):
        if phase not in ('initial','returning'):raise ValueError('invalid provider cut')
    elif not 3<=index<=6 or phase!=('edge' if index==6 else 'coordinated'):
        raise ValueError('invalid provider scope')
    if phase=='returning':
        if index in (1,2):return OPERATIONS[index][1:]
        if index==7:return ('bind','original-cut','first-share','second-share','active','compare','retired','revoke','report')
    return OPERATIONS[index]


def procedure(index,phase='coordinated'):
    from progress import Sequence,event
    def emit(_,number,state):
        if os.environ.get('P0_PROVIDER_WATCH')=='1':event(17,index,number,state+1,0,0)
    return Sequence(names(index,phase),emit)


def publish(index,step):
    if not 0<=index<len(STAGES) or not 1<=step<=STAGES[index]:raise ValueError('unknown provider step')
    if os.environ.get('P0_PROVIDER_WATCH')!='1':return
    parent=PIPE.parent.lstat()
    if parent.st_uid or parent.st_mode!=stat.S_IFDIR|0o700:raise PermissionError('wrong supervisor directory')
    fd=os.open(PIPE,os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    try:
        meta=os.fstat(fd)
        if meta.st_uid or meta.st_mode!=stat.S_IFIFO|0o600:raise PermissionError('wrong supervisor channel')
        if os.write(fd,f'{index} {step}\n'.encode())!=4:raise RuntimeError('short proof')
    finally:os.close(fd)


def bound(seconds):
    if os.environ.get('P0_PROVIDER_WATCH')!='1':return seconds
    # Never suppress a limit on the basis of an environment flag alone.
    fd=os.open(PIPE,os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    try:
        meta=os.fstat(fd);parent=PIPE.parent.lstat()
        if (meta.st_uid or meta.st_mode!=stat.S_IFIFO|0o600 or parent.st_uid or
                parent.st_mode!=stat.S_IFDIR|0o700):raise PermissionError('wrong supervisor')
    finally:os.close(fd)
    # Opening an orphaned FIFO or finding an old socket is not an ACK.
    # One response from the proof-processing loop, never logged as progress.
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as check:
        check.settimeout(600)
        check.connect(str(PIPE.with_name('attached')))
        if check.recv(2)!=b'1':raise RuntimeError('unattached provider guard')
    return None


def relay():
    # No guest credentials, command output or journal messages are consumed.
    from progress import event
    os.mkfifo(PIPE,0o600)
    fd=os.open(PIPE,os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW)
    high=[0]*len(STAGES)
    with selectors.DefaultSelector() as poll,socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as attached:
        attached.bind(str(PIPE.with_name('attached')));attached.listen(16)
        poll.register(fd,selectors.EVENT_READ)
        poll.register(attached,selectors.EVENT_READ)
        address=os.environ['NOTIFY_SOCKET']
        if address.startswith('@'):address='\0'+address[1:]
        with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as notify:
            notify.sendto(b'READY=1',address)
        while True:
            ready={key.fileobj for key,_ in poll.select()}
            if attached in ready:
                conn,_=attached.accept()
                with conn:
                    try:conn.sendall(b'1')
                    except (BrokenPipeError,ConnectionResetError):pass
            if fd not in ready:continue
            row=os.read(fd,4)
            if not re.fullmatch(rb'[0-7] [1-7]\n',row):raise ValueError('invalid provider frame')
            index,step=map(int,row.split())
            if step!=high[index]+1 or step>STAGES[index]:raise ValueError('invalid provider transition')
            high[index]=step
            event(17,index,step,0,0,0)
            print('P0_ACTIVITY provider',index,step,flush=True)


if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    if sys.argv[1:]==['relay']:
        # Normal systemd stop runs the registered source finalizer.
        import signal
        signal.signal(signal.SIGTERM,lambda *_:sys.exit(0))
        relay()
    elif len(sys.argv)==3:publish(int(sys.argv[1]),int(sys.argv[2]))
    else:raise SystemExit(2)
