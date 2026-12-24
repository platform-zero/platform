"""Disposable client edits only. Never load supplied code into Services Python."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import select
import selectors
import socket
import stat
import sys
import tempfile
import time

from journey_registry import JOURNEYS, ROOT, scoped_case

PORT='net.p0.ca-edit'
DEVICE=Path('/dev/virtio-ports')/PORT
READY='P0_CA_EDIT ready'
NEXT='P0_CA_EDIT next'
FINISHED='P0_CA_DEVELOPMENT finished'
LIMIT=65536
READS=('prometheus.query-window','node-exporter.scrape-exporter')


def target(key,mode,name):
    """An application-owned client, never the coordinator, admission or host fixture."""
    if mode=='native':
        from workplace_plan import SIBLING_POLICIES
        if key not in SIBLING_POLICIES or name!=key+'.cjs':raise ValueError('wrong native client')
        path=ROOT/'workplace/tests'/name
    else:
        (app,client),spec=scoped_case(key,mode)
        if client=='stock-android' and name.endswith('.py'):
            from android_media import driver_path
            path=driver_path(key)
            if name!=path.name:raise ValueError('wrong phone driver')
        else:
            if ((client!='stock-android' and not spec.script.endswith('.cjs')) or not re.fullmatch('[a-z][a-z0-9_-]*[.]cjs',name)
                    or name.startswith('test')):raise ValueError('expected a scoped browser client')
            path=JOURNEYS/app/name
    if path.is_symlink() or not path.is_file() or path.resolve()!=path:raise ValueError('missing public procedure')
    return path


def frame(key,mode,edit):
    name,_,pin=edit.partition('=')
    path=target(key,mode,name)
    if path.suffix=='.py':
        from android_media import driver_payload
        payload=driver_payload(key,pin)
    else:
        with path.open('rb') as source:raw=source.read(LIMIT+1)
        if not 0<len(raw)<=LIMIT or hashlib.sha256(raw).hexdigest()!=pin:
            raise ValueError('reviewed public procedure digest required')
        payload=pin.encode('ascii')+b'\n'+raw
    data=name.encode('ascii')+b'\n'+payload
    return len(data).to_bytes(4,'big')+data


def next_edit(stream,deadline):
    # Do not strand the VM on an idle or half-written terminal line. Avoid
    # buffered read-ahead: another input is admissible only on the next request.
    line=bytearray()
    while len(line)<160:
        remaining=deadline-time.monotonic()
        if remaining<=0 or not select.select([stream],[],[],remaining)[0]:
            raise TimeoutError('development session expired')
        byte=os.read(stream.fileno(),1)
        if byte==b'\n':return line.decode('ascii')
        if not byte:raise EOFError('expected edit or explicit blank line')
        line.extend(byte)
    raise ValueError('oversized edit')


class Input:
    """The builder only supplies reviewed public bytes on explicit guest requests."""
    def __init__(self,key,mode,edit,warm=False):
        if warm and (key not in READS or mode!='sso'):raise ValueError('no safe returning read')
        self.key,self.mode,self.warm=key,mode,warm
        self.first=frame(key,mode,edit)
        self.done=self.finished=False
        self.started=self.deadline=None

    def connect(self,stack,project):
        host,guest=map(stack.enter_context,socket.socketpair())
        host.settimeout(10)
        def observe(line):
            text=line.removesuffix('\r')
            if self.mode!='native':
                match=re.fullmatch(r'\[ *[0-9]+\.[0-9]+\] p0-cold-observer\[[0-9]+\]: (.*)',text)
                text=match[1] if match else None
            if text in (READY,NEXT):
                if self.done or (text==READY)!=(self.first is not None):raise RuntimeError('unexpected edit request')
                data=self.first
                self.first=None
                if text==NEXT:
                    if not self.warm:raise RuntimeError('unexpected returning read')
                    now=time.monotonic()
                    if self.deadline is None:self.deadline=now+900
                    print('CA development observation seconds:',round(now-self.started,1),flush=True)
                    print('Next NAME=SHA256 or blank to stop:',flush=True)
                    edit=next_edit(sys.stdin,self.deadline)
                    data=frame(self.key,self.mode,edit) if edit else bytes(4)
                self.done=not self.warm or data==bytes(4)
                if len(data)>4:print('CA development input SHA-256:',data[4:].split(b'\n',2)[1].decode(),flush=True)
                self.started=time.monotonic()
                host.sendall(data)
                return None
            if text==FINISHED:
                if not self.done or self.finished:raise RuntimeError('unexpected development completion')
                self.finished=True
                return FINISHED
            if text and text.startswith('P0_CA_CASE '):raise RuntimeError('unexpected integrated case')
            result=project(line)
            if result is not None:
                if self.mode=='native' and result.startswith('P0-SIBLING failed '):print(result,flush=True)
                raise RuntimeError('incomplete development observation')
            return None
        return guest,observe


def receive(stream,deadline,*,optional=False):
    with selectors.DefaultSelector() as poll:
        poll.register(stream,selectors.EVENT_READ)
        def exact(size):
            buf=bytearray()
            while len(buf)<size:
                remaining=deadline-time.monotonic()
                if remaining<=0 or not poll.select(remaining):raise TimeoutError('development input expired')
                chunk=os.read(stream.fileno(),size-len(buf))
                if not chunk:raise EOFError('incomplete development input')
                buf.extend(chunk)
            if time.monotonic()>=deadline:raise TimeoutError('development input expired')
            return bytes(buf)
        length=int.from_bytes(exact(4),'big')
        if not length and optional:return None
        if not 0<length<=LIMIT+160:raise ValueError('invalid edit size')
        return exact(length)


def stage(key,mode,data,root):
    name,pin,raw=data.split(b'\n',2)
    dest=target(key,mode,name.decode('ascii'))
    if not 0<len(raw)<=LIMIT or hashlib.sha256(raw).hexdigest().encode()!=pin:
        raise PermissionError('changed development source')
    if dest.suffix=='.py':
        from android_media import stage_driver
        return dict(driver=stage_driver(key,pin+b'\n'+raw,root))
    source=root/'client.cjs'
    with source.open('xb') as out:out.write(raw)
    source.chmod(0o444)
    return dict(edit=(source,dest))


@contextmanager
def request(key,mode,root,*,until=None):
    # The port is attached only to an explicitly disposable diagnostic boot.
    if not DEVICE.is_char_device():raise PermissionError('missing private development port')
    with DEVICE.open('rb',buffering=0) as stream:
        print(NEXT if until is not None else READY,flush=True)
        data=receive(stream,until if until is not None else time.monotonic()+30,optional=until is not None)
    if data is None:
        yield None
        return
    if data.partition(b'\n')[0].endswith(b'.py'):
        yield stage(key,mode,data,root)
    else:
        with tempfile.TemporaryDirectory(dir=root) as folder:
            yield stage(key,mode,data,Path(folder))


def read_grant(home,uid):
    # Synthetic, already enrolled users only. Never publish into installed custody.
    with os.fdopen(os.open(home/'dev-read',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        st=os.fstat(stream.fileno())
        if not uid or st.st_uid!=uid or st.st_nlink!=1 or st.st_mode!=stat.S_IFREG|0o600 or not 0<st.st_size<=4096:
            raise PermissionError('invalid development handback')
        raw=stream.read(4097)
        if len(raw)!=st.st_size:raise PermissionError('changed development handback')
    (home/'dev-read').unlink()
    return raw,time.monotonic()+900,time.time()


def repeat(grant,key,spec,root,launch,receipt):
    """Re-enter only the two read-only gateway clients. No reenrollment or retry."""
    import subprocess as sp
    from installed import read_home
    raw,until,wall=grant
    previous=wall
    while True:
        with request(key,'sso',root,until=until) as patch:
            if patch is None:return
            # A new client has no prior OTP in memory. Cross a whole period
            # after completion, never reuse an ambiguous submission.
            now=time.time()
            if now<previous:raise PermissionError('development clock moved backwards')
            time.sleep(max(0,previous+31-now))
            # Reuse the restricted TLS-only transport, not installed custody or
            # the first-use namespace with its mailbox proxy.
            with read_home(lambda _:None,identity=True) as private:
                (private/'grant.json').write_bytes(raw)
                env=dict(HOME=str(private),PW_SITE=str(private),PW_WEB_PORT='443',PW_JOURNEY_SITE='scoped-arpa')
                now=time.time()
                if now<previous+31 or max(now-wall,900-(until-time.monotonic()))+spec.seconds>=900:
                    raise PermissionError('expired development read')
                launch(['node',Path(__file__).with_name('gateway-client.cjs'),'returning',key,*spec.args],
                       env=env,timeout=spec.seconds,check=True,stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL,**patch)
                receipt(private,key)
                previous=time.time()
                if previous<now or previous-wall>=900 or time.monotonic()>=until:
                    raise PermissionError('expired development read')
