"""Host-owned, append-only diagnostic stream. Never an observation transport."""
from contextlib import contextmanager
import gzip
import json
import os
import select
import queue
import socket
import threading
import time
from pathlib import Path

# Numeric records only. The guest projects data before sending; independently
# constrain shape here. Never persist a malformed record or exception text.
WIDTH = {1: 0, 2: 0, 3: 6, 4: 5, 5: 5, 6: 5, 7: 6, 8: 6, 9: 6, 10: 5, 11: 6, 12: 6, 13: 5, 14: 6, 15: 3, 16: 3, 17: 6, 18: 6, 19: 1}


ATTRIBUTED = frozenset((7,8,9,11,12,13,17))


def decode(data):
    if len(data) > 256:
        raise ValueError
    row = json.loads(data)
    if (type(row) is not list or len(row) < 3 or
            not all(type(x) is int and 0 <= x < 1 << 63 for x in row) or
            (len(row) != 3 + WIDTH.get(row[2], -1) and not (row[2]==13 and len(row)==9)
             and not (row[2] in ATTRIBUTED and len(row)==11)) or row[0] < 1):
        raise ValueError
    if row[2] in ATTRIBUTED and len(row)==11 and not (0<row[9]<=row[8]<=row[1] and row[10]>=2):raise ValueError
    if row[2]==18 and (not row[3] or row[4]>1 or row[7] or (not row[4] and (row[5] or row[6]))):raise ValueError
    if row[2]==17:
        if row[3]>7 or row[5] not in (0,1,3,4) or any(row[6:8]):raise ValueError
        limits=(2,2,3,4,7,8,3,9) if row[5] else (1,2,1,3,3,3,2,7)
        if not 1<=row[4]<=limits[row[3]]:raise ValueError
    if row[2]==19 and not 1<=row[3]<=10:raise ValueError
    if row[2]==16 and (row[3] not in (3,4,5,6,10,15,19) or row[4]>1 or (not row[4] and row[5])):
        raise ValueError
    if row[2]==7 and (row[4]>6 or row[5]>4 or row[6]>11):raise ValueError
    if row[2]==8 and (row[5] not in (*range(1,17),*range(20,27)) or
            (row[5]==26 and not ((row[6] in (1,2) and row[7]<65536) or (row[6]==3 and not row[7]))) or
            (13<=row[5]<=16 and (not row[6] or (row[5]==13 and row[7]) or (row[5] in (14,16) and not row[7]))) or
            (row[5]==25 and not (1<=row[6]<=5 and row[7]<65536)) or
            (row[5]==12 and not (1<=row[6]<=255 and row[7]<=3))):raise ValueError
    if row[2]==11 and not 1<=row[3]<=5:raise ValueError
    if row[2]==15:
        stage,ordinal,error=row[3:]
        if not (1<=stage<=7 and 0<=error<=17 and 0<=ordinal<=47 and (stage in (3,4))==bool(ordinal)):
            raise ValueError
    return row


def sample():
    cpu = list(map(int, Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    mem = {r.split(':')[0]:int(r.split()[1]) for r in Path('/proc/meminfo').read_text().splitlines()}
    disks = []
    # Read only the two campaign devices. Do not collect unrelated drive
    # activity or assume Linux assigned the same letters after reboot.
    for mount in ('/mnt/stack','/mnt/lab_debian'):
        dev=os.stat(mount).st_dev
        block=Path('/sys/dev/block',f'{os.major(dev)}:{os.minor(dev)}').resolve(strict=True)
        if (block/'partition').exists():block=block.parent
        if not any(p.startswith('ata') and p[3:].isdigit() for p in block.parts) or (block/'queue/rotational').read_text().strip()!='0':
            raise OSError('campaign storage missing')
        major,minor=map(int,(block/'dev').read_text().split(':'))
        data=list(map(int,(block/'stat').read_text().split()))
        disks.append([major,minor,*(data[i] for i in (0,2,3,4,6,7,8,9,10))])
    pressure=[]
    for name in ('cpu','memory','io'):
        pressure.append([int(line.rsplit('=',1)[1]) for line in Path('/proc/pressure',name).read_text().splitlines()])
    return [cpu, mem['MemAvailable'], mem['SwapFree'], disks, pressure]


class Drain:
    """Independent shutdown clock. Never feed these advances into a VM guard."""
    def __init__(self):
        self.lock=threading.Lock()
        self.until=None

    def start(self):
        with self.lock:
            if self.until is None:self.until=time.monotonic()+600

    def written(self):
        with self.lock:
            now=time.monotonic()
            if self.until is not None and now<self.until:self.until=now+600

    def wait(self,thread):
        self.start()
        while True:
            with self.lock:left=self.until-time.monotonic()
            if left<=0:return False
            if not thread.is_alive():return True
            thread.join(left)


class Archive:
    """Keep compression, disk congestion and syncs off both sampling loops.

    Never block the reader on a full queue. A failed archive gets no receipt,
    even if the remaining bytes happen to be a valid gzip stream.
    """
    def __init__(self,path,capacity=256,drain=None):
        self.drain=drain or Drain()
        self.path=path;self.queue=queue.Queue(maxsize=capacity)
        self.pending=bytearray();self.failed=threading.Event();self.done=threading.Event()
        self.worker=threading.Thread(target=self.save,daemon=True)

    def __enter__(self):
        self.worker.start();return self

    def write(self,data):
        self.pending.extend(data.encode() if isinstance(data,str) else data)
        if len(self.pending)>=65536:self.flush(False)

    def flush(self,sync=True):
        if not self.failed.is_set():
            try:self.queue.put_nowait((bytes(self.pending),sync))
            except queue.Full:self.failed.set()
        self.pending.clear()

    def save(self):
        try:
            with self.path.open('xb',buffering=0) as raw:
                with gzip.GzipFile(fileobj=raw,mode='wb',compresslevel=3) as stream:
                    while not self.done.is_set() or not self.queue.empty():
                        try:data,sync=self.queue.get(timeout=.1)
                        except queue.Empty:continue
                        offset=raw.tell()
                        stream.write(data)
                        if sync:
                            stream.flush();os.fdatasync(raw.fileno())
                        if data and raw.tell()>offset:self.drain.written()
                os.fsync(raw.fileno())
                self.drain.written()
        except Exception:self.failed.set()

    def __exit__(self,kind,value,tb):
        self.drain.start();self.flush();self.done.set()
        if not self.drain.wait(self.worker):self.failed.set()
        if kind is None and self.failed.is_set():raise OSError('incomplete flight archive')


@contextmanager
def campaign_capture(folder,nonce):
    """An independent host timeline spanning gaps between boots, including cold copy."""
    pending=queue.Queue(maxsize=1024);stop=threading.Event();loss=threading.Event();closing=Drain()
    def emit(lane,step):
        if (type(lane)!=int or lane not in range(4) or type(step)!=int or
                not (step in range(16) or lane in (1,2) and (1<<32)+3<step<(8<<32)+3)):
            loss.set();return
        try:pending.put_nowait([lane,step,time.monotonic_ns()])
        except queue.Full:loss.set()
    def collect():
        try:
            with Archive(folder/'host.flight.jsonl.gz',drain=closing) as stream:
                seq=0
                def write(kind,data):
                    nonlocal seq
                    seq+=1
                    stream.write(json.dumps([seq,time.monotonic_ns(),kind,data],separators=(',',':'))+'\n')
                write('start',nonce);due=0
                while True:
                    now=time.monotonic()
                    if now>=due:
                        if due and now-due>1:loss.set()
                        write('host',sample());stream.flush();due=now+1
                    try:row=pending.get(timeout=.1)
                    except queue.Empty:
                        if stop.is_set() and pending.empty():break
                    else:write('lane',row)
                write('end',int(loss.is_set()))
        except Exception:loss.set()
    thread=threading.Thread(target=collect,daemon=True);thread.start()
    try:yield emit
    finally:
        closing.start();stop.set()
        if closing.wait(thread) and not loss.is_set():
            try:
                with (folder/'host.flight.complete').open('x') as done:done.write(nonce+'\n')
            except OSError:pass


class FlightPort(socket.socket):
    """Parent-only decision queue, independent of the guest's byte stream."""
    def __init__(self,peer):
        super().__init__(fileno=peer.detach())
        self.pending=queue.Queue(maxsize=2048);self.total=0;self.lost=False

    def decision(self,action,code=0,step=0,actor=0):
        self.total+=1
        if type(action)!=int or not 0<=action<=11 or not all(type(x)==int and 0<=x<1<<63 for x in (code,step,actor)):
            self.lost=True;return
        try:self.pending.put_nowait([self.total,time.monotonic_ns(),action,code,step,actor])
        except queue.Full:self.lost=True


def record(sock, folder, name, nonce, stop, port=None, closing=None):
    path = folder / (name + '.flight')
    seq = gaps = last = 0
    fragment = b''
    dropping = False
    opened = closed = False
    with Archive(path.with_suffix('.flight.jsonl.gz'),drain=closing) as out:
        def emit(kind,*values):
            nonlocal seq
            seq += 1
            out.write((json.dumps([seq,time.monotonic_ns(),time.time_ns(),kind,*values],separators=(',',':'))+'\n').encode())
        emitted=0
        def drain():
            nonlocal emitted
            if port is None:return
            for _ in range(2048):
                try:row=port.pending.get_nowait()
                except queue.Empty:return
                emit('guard',*row);emitted+=1
        emit('start',nonce,name)
        due = 0
        while True:
            drain()
            now = time.monotonic()
            if now >= due:
                if due and now-due > 1:
                    gaps += 1
                    emit('sampling-gap',int((now-due)*1000))
                emit('host', sample())
                out.flush()
                due = now+1
            if not select.select([sock],[],[],max(0,due-time.monotonic()))[0]:
                if stop.is_set():break
                continue
            chunk = sock.recv(65536)
            if not chunk:break
            *lines,fragment = (fragment+chunk).split(b'\n')
            for data in lines:
                if dropping:
                    dropping = False
                    continue
                try:row = decode(data)
                except (ValueError,RecursionError):
                    gaps += 1
                    emit('invalid')
                    continue
                if row[0]!=last+1 or closed:
                    gaps += 1
                    emit('sequence-gap',last,row[0])
                last = row[0]
                if row[2]==1 and last!=1:
                    gaps+=1;emit('duplicate-start')
                opened |= row[2]==1 and last==1
                closed |= row[2]==2
                if row[2]==13:gaps+=1
                emit('guest',row)
            if len(fragment)>256:
                fragment=b''
                if not dropping:gaps+=1;emit('oversize')
                dropping=True
        drain()
        if port is not None and (port.lost or emitted!=port.total):
            gaps+=1;emit('guard-loss',emitted,port.total)
        if fragment or dropping or not opened or not closed:
            gaps+=1
            emit('incomplete',int(opened),int(closed))
        emit('end',gaps)
    return seq,gaps


@contextmanager
def capture(folder,name,nonce):
    """Missing summary, incomplete gzip or nonzero gaps means lost coverage."""
    host,wire=socket.socketpair();peer=FlightPort(wire)
    stop=threading.Event();closing=Drain();ready=threading.Event()
    pending=folder/(name+'.flight.summary.pending')
    def worker():
        try:
            with host:
                seq,gaps=record(host,folder,name,nonce,stop,peer,closing)
            with pending.open('x') as f:
                json.dump(dict(records=seq,gaps=gaps),f);f.flush();os.fsync(f.fileno())
            ready.set()
        except Exception:
            print('CA diagnostic recorder failed: '+name,flush=True)
    with peer:
        thread=threading.Thread(target=worker,daemon=True)
        thread.start()
        try:yield peer
        finally:
            closing.start();peer.close();stop.set()
            if not closing.wait(thread):print('CA diagnostic recorder not drained: '+name,flush=True)
            elif ready.is_set():
                try:
                    os.link(pending,folder/(name+'.flight.summary'))
                    pending.unlink()
                except OSError:print('CA diagnostic summary unavailable: '+name,flush=True)
