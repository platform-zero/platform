"""One independent inactivity supervisor per restricted client, including its children."""
from contextlib import contextmanager
import atexit
import json
import os
from pathlib import Path
import select
import signal
import stat
import socket
import subprocess as sp
import tempfile
import threading
import time

STALL = 600
CHANNEL = Path('/run/p0-progress')
# Postconditions, never start markers. Independent browser and emulator paths
# can overlap. A path can only move forward; replay cannot buy another window.
STEPS = {'emulator': ('adb', 'boot', 'packages', 'trust', 'installed'),
         'browser': ('launched','issuer-login','issuer-rotate','issuer-otp','authenticated','membership','assignment','completion','witness','retired'),
         'phone': ('server','challenge','paired','content','readback','retired'),
         'matrix': ('created','active','init','first-device','join','subscribe','poll','reply','react','attach','read'),
         'device': ('parked','replace','start','witness','stop','delete','clean')}


class Watch:
    def __init__(self, now):
        self.root = now + STALL
        self.active = {}
        self.high = {}
        self.closed = set()

    @property
    def until(self):
        return min(self.active.values(),default=self.root)

    def transition(self,path,step,now,owner):
        key=path,owner
        if now>=self.until or path not in STEPS or key in self.closed:return False
        if step=='begin':
            if key in self.active:return False
            # Starting a child is not a proof. Preserve the outstanding budget
            # on handoff; an additional concurrent actor has its own clock.
            self.active[key]=now+STALL if self.active else self.root
            return True
        if key not in self.active:return False
        if step=='end':
            del self.active[key];self.closed.add(key)
            return True
        if step not in STEPS[path]:return False
        index=STEPS[path].index(step)
        if index<=self.high.get(key,-1):return False
        self.high[key]=index
        self.active[key]=self.root=now+STALL
        return True

    def verify(self,path,step,now):
        if path not in STEPS or step not in STEPS[path]:return False
        if (path,0) not in self.active:self.transition(path,'begin',now,0)
        return self.transition(path,step,now,0)


_attached=None


def supervised():
    global _attached
    if os.environ.get('P0_CA_SUPERVISED') != '1':return False
    if not all(stat.S_ISFIFO((CHANNEL/name).lstat().st_mode) for name in ('proof','events')):
        raise RuntimeError('missing progress channel')
    # A writable FIFO proves only that somebody opened it. Require an answer
    # from this invocation's reader through the root-owned read-only mount.
    proof=CHANNEL/'proof'
    identity=(os.getpid(),proof.stat().st_dev,proof.stat().st_ino)
    fd=os.open(proof,os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    try:
        if _attached!=identity:
            challenge=os.urandom(16).hex()
            os.write(fd,f'{identity[0]}:hello:{challenge}\n'.encode())
            until=time.monotonic()+STALL
            reply=CHANNEL/('ack-'+challenge)
            monitor=select.poll();monitor.register(fd,select.POLLERR|select.POLLHUP)
            while not reply.exists():
                if time.monotonic()>=until or monitor.poll(10):
                    raise RuntimeError('progress attachment failed')
            _attached=identity
            atexit.register(_release,identity)
    finally:os.close(fd)
    return True


def bound(seconds):
    return None if supervised() else seconds


def horizon(seconds):
    return float('inf') if supervised() else time.monotonic()+seconds


def write(kind, data):
    if not supervised():return
    fd=os.open(CHANNEL/kind,os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:os.write(fd,data+b'\n')
    finally:os.close(fd)


_operated=None


def _release(identity):
    # A launcher can delegate its own wait without producing events (e.g.
    # LiveKit's Python parent). Distinguish that from loss after attachment.
    if _attached!=identity or identity[0]!=os.getpid():return
    try:
        fd=os.open(CHANNEL/'proof',os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            info=os.fstat(fd)
            if (info.st_dev,info.st_ino)!=identity[1:]:return
            tail=f'seal:{sequence}' if _operated==identity else 'detach:0'
            os.write(fd,f'{identity[0]}:{tail}\n'.encode())
        finally:os.close(fd)
    except OSError:pass  # Missing tail remains a mandatory supervisor gap.


def signal_operation(path,step):
    global _operated
    if not supervised():return
    _operated=_attached
    suffix=f':{sequence}' if step=='end' else ''
    write('proof',f'{os.getpid()}:{path}:{step}{suffix}'.encode())


@contextmanager
def operation(path):
    if path not in STEPS:raise ValueError('unknown path')
    signal_operation(path,'begin')
    try:yield
    finally:signal_operation(path,'end')


def verified(path, step):
    if step not in STEPS[path]:raise ValueError('unknown milestone')
    signal_operation(path,step)


sequence=0

def diagnostic(kind,action,value=0):
    global sequence
    sequence+=1
    try:write('events',f'{os.getpid()} {sequence} {kind} {action} {value}'.encode())
    except OSError:pass


from contextvars import ContextVar

_permit=ContextVar('step_permit',default=None)

@contextmanager
def step_gate(permit):
    """Release only the next operation on a live development fixture."""
    if _permit.get() is not None or not callable(permit):raise RuntimeError('invalid step gate')
    token=_permit.set(permit)
    try:yield
    finally:_permit.reset(token)


class Sequence:
    """Single-use capability for one live fixture. No persisted state."""
    def __init__(self,names,emit):
        self.names=tuple(names)
        if not 1<=len(self.names)<=255 or len(set(self.names))!=len(self.names):
            raise ValueError('invalid journey steps')
        self.emit=emit;self.index=0;self.busy=False
        self.lock=threading.Lock()

    @contextmanager
    def step(self,name):
        with self.lock:
            if self.busy or self.index>=len(self.names) or self.names[self.index]!=name:
                raise RuntimeError('invalid step transition')
            self.busy=True;number=self.index+1
        self.emit(12,number,0)
        try:
            permit=_permit.get()
            if permit and permit(number,'read' if name.startswith('?') else 'once',name.lstrip('?')) is not True:
                raise PermissionError('step not released')
            yield
        except BaseException:
            self.emit(12,number,3);raise
        self.emit(12,number,2)
        with self.lock:self.index=number;self.busy=False

    def once(self,name,action,*args,**kwargs):
        if name.startswith('?'):raise RuntimeError('read required')
        with self.step(name):return action(*args,**kwargs)

    def read(self,name,probe,pending,pause):
        with self.step('?'+name):
            while True:
                value=probe();state=pending(value)
                if state is False:return value
                if state is not True:raise RuntimeError('unrecognized pending state')
                self.emit(12,self.index+1,1);pause()

    def finish(self):
        if self.busy or self.index!=len(self.names):raise RuntimeError('incomplete steps')


class Journey(Sequence):
    def __init__(self,case,emit=diagnostic):
        super().__init__(json.loads(Path(__file__).with_name('journey-steps.json').read_bytes())[case],emit)


class Sender:
    def __init__(self):
        self.channel=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
        self.channel.setblocking(False)
        self.identity=time.monotonic_ns()
        self.serial=0;self.lost=0
        self.publish(18,self.identity,0,0,0,0)

    def publish(self,kind,*numbers):
        self.serial+=1
        payload=[self.identity,self.serial,time.monotonic_ns(),kind,*numbers]
        try:self.channel.sendto(json.dumps(payload).encode(),FLIGHT)
        except OSError:self.lost+=1

    def close(self):
        if self.channel.fileno()!=-1:
            self.publish(18,self.identity,1,self.serial-1,self.lost,0)
            self.channel.close()

    def __del__(self):
        if hasattr(self,'serial'):self.close()


FLIGHT='/run/p0-flight.sock'
_source=threading.local()


@atexit.register
def finish():
    sender=getattr(_source,'sender',None)
    if sender is not None:
        sender.close();del _source.sender


def event(kind,*numbers):
    # Source sequence is allocated before nonblocking publication; loss is
    # recoverable as a gap even when the receiver was temporarily unavailable.
    try:
        if not hasattr(_source,'sender'):_source.sender=Sender()
        _source.sender.publish(kind,*numbers)
    except OSError:pass


@contextmanager
def channels(directory='/run'):
    # Unprivileged container gets write access to two FIFOs only. Its home
    # cannot rename the endpoints, and no file descriptor crosses exec.
    with tempfile.TemporaryDirectory(prefix='p0-control-',dir=directory) as tmp:
        folder=Path(tmp);pipes=[]
        try:
            for kind in ('proof','events'):
                p=folder/kind;os.mkfifo(p,0o600);p.chmod(0o622)
                pipes.append(os.open(p,os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW))
            folder.chmod(0o711)
            yield [f'--volume={folder}:{CHANNEL}:ro,nosuid,nodev,noexec','--env=P0_CA_SUPERVISED=1'],pipes
        finally:
            for fd in pipes:os.close(fd)


def drain(fd, stop, receive):
    rest=b''
    while True:
        if not select.select([fd],[],[],.2)[0]:
            if stop.is_set():
                if rest:receive(b'!')
                return
            continue
        *lines,rest=(rest+os.read(fd,32768)).split(b'\n')
        if len(rest)>128:rest=b'!'
        for line in lines:
            receive(line if 0<len(line)<=128 else b'!')


def run(args,pipes,*,check=False,**kwargs):
    watch=Watch(time.monotonic());stop=threading.Event();lock=threading.Lock()
    counts={};tails={};run_id=time.monotonic_ns()
    control=Path(os.readlink(f'/proc/self/fd/{pipes[0]}')).parent
    attached=set();sealed=set();started=set()
    def progress(line):
        fields=line.decode('ascii','replace').split(':')
        tail=None
        if len(fields)==4 and fields[2]=='end' and fields[3].isdigit() and len(fields[3])<=10:
            tail=int(fields.pop())
        if len(fields)!=3 or not fields[0].isdigit() or not 0<int(fields[0])<1<<23:
            event(7,run_id,4,0,0,1);return
        owner,path,step=int(fields[0]),fields[1],fields[2]
        if path=='hello' and len(step)==32 and all(c in '0123456789abcdef' for c in step):
            if owner in attached or len(attached)>=1024:raise RuntimeError('duplicate attachment')
            attached.add(owner)
            (control/('ack-'+step)).touch(mode=0o400,exist_ok=False)
            return
        if owner not in attached or owner in sealed:
            event(13,23,run_id,owner,0,0);return
        if path=='detach' and step=='0' and owner not in started:
            tails[owner]=0;sealed.add(owner);return
        if path=='seal' and owner in tails and step.isdigit() and len(step)<=10 and int(step)>=tails[owner]:
            tails[owner]=int(step);sealed.add(owner);return
        if path not in STEPS or step not in (*STEPS[path],'begin','end'):
            event(7,run_id,4,0,0,1);return
        started.add(owner)
        lane=list(STEPS).index(path)
        with lock:
            now=time.monotonic();late=now>=watch.until
            accepted=watch.transition(path,step,now,owner)
        if step in ('begin','end'):
            event(7,run_id,(5 if step=='begin' else 6) if accepted else 4,lane,0,owner)
            if accepted and step=='end':
                if tail is None:event(13,17,run_id,owner,0,0)
                else:tails[owner]=tail
            if not accepted and not late:failed.set()
            return
        ordinal=STEPS[path].index(step)
        if accepted and os.environ.get('P0_ACTIVITY_FD') in ('1','3'):
            os.write(int(os.environ['P0_ACTIVITY_FD']),f'P0_ACTIVITY proof {run_id} {lane} {ordinal}\n'.encode())
        event(7,run_id,1 if accepted else 4,lane,ordinal,owner if accepted else 2 if late else 3)
    def telemetry(line):
        fields=line.split()
        if len(fields)!=5 or not all(x.isdigit() and len(x)<=10 for x in fields):
            event(13,6,run_id,0,0,0);return
        pid,seq,kind,action,value=map(int,fields)
        if (kind not in (*range(1,17),*range(20,27)) or not 0<pid<1<<23 or not seq or
                (kind==26 and not ((action in (1,2) and value<65536) or (action==3 and not value))) or
                (13<=kind<=16 and (not action or (kind==13 and value) or (kind in (14,16) and not value))) or
                (kind==25 and not (1<=action<=5 and value<65536)) or
                (kind==12 and not (1<=action<=255 and value<=3))):
            event(13,6,run_id,0,0,0);return
        # Handshake completes before a producer writes either channel. The
        # diagnostic reader may drain after the proof reader sees its seal.
        if pid not in attached:
            event(13,23,run_id,pid,0,0);return
        if seq!=counts.get(pid,0)+1:event(13,7,run_id,pid,seq,counts.get(pid,0))
        counts[pid]=seq
        event(8,run_id,pid,kind,action,value)
    failed=threading.Event()
    def reader(fd,stop,callback):
        try:drain(fd,stop,callback)
        except Exception:failed.set()
        finally:finish()
    readers=[threading.Thread(target=reader,args=(fd,stop,callback),daemon=True)
             for fd,callback in zip(pipes,(progress,telemetry),strict=True)]
    for worker in readers:worker.start()
    event(7,run_id,0,0,0,0)
    try:
        with sp.Popen(args,start_new_session=True,**kwargs) as proc:
            try:
                while True:
                    with lock:
                        left=watch.until-time.monotonic()
                        expired=min(watch.active,key=watch.active.get,default=None)
                    if left<=0:
                        if expired:
                            event(7,run_id,2,list(STEPS).index(expired[0]),watch.high.get(expired,-1)+1,expired[1])
                        else:event(7,run_id,2,0,0,0)
                        raise sp.TimeoutExpired(args,STALL)
                    if failed.is_set():raise RuntimeError('progress reader stopped')
                    try:out,err=proc.communicate(timeout=min(left,1))
                    except sp.TimeoutExpired:continue
                    with lock:late=time.monotonic()>=watch.until
                    if late:
                        event(7,run_id,2,0,0,0)
                        raise sp.TimeoutExpired(args,STALL)
                    if failed.is_set():raise RuntimeError('progress reader stopped')
                    break
            except BaseException:
                # Also stop descendants retaining pipes after the leader exits.
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.wait();raise
            result=sp.CompletedProcess(args,proc.returncode,out,err)
            if check:result.check_returncode()
            return result
    finally:
        stop.set()
        for worker in readers:worker.join(1)
        if failed.is_set() or any(worker.is_alive() for worker in readers):
            event(13,11,run_id,0,0,0)
        for pid in attached-sealed:
            event(13,19,run_id,pid,0,0)
        for pid,expected in tails.items():
            if counts.get(pid,0)!=expected:event(13,18,run_id,pid,expected,counts.get(pid,0))
        if watch.active:event(13,16,run_id,len(watch.active),0,0)
        event(7,run_id,3,0,0,0)
