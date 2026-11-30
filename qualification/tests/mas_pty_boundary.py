"""No network, mount, user namespace or guest. Drive the actual controller and
Perl observer on a raw local PTY in place of virtio, with the DB output supplied
at the subprocess boundary. No application receipt/decision on the wire.
"""
import asyncio
from contextlib import contextmanager, asynccontextmanager
import os
from pathlib import Path
import pty
import subprocess
import tty
from unittest.mock import patch


def exercise(transport, cmd, work, browser, phase, root, pin, payload, rows, run_worker):
    source=Path(transport['GUEST']).read_text();start="<<'PERL'\n"
    program=source.split(start)[1].split('\nPERL\n')[0];script=work/'bridge.pl';script.write_text(program)
    observer=work/'p0-mas-readback';observer.write_text('exec /bin/cat -- "$CREDENTIALS_DIRECTORY/model.rows"\n');(work/'model.rows').write_bytes(rows)
    handoff=work/'guest.model';handoff.write_bytes(payload); k='K' if phase=='first-use' else 'Y'
    async def run():
        master,slave=pty.openpty();tty.setraw(slave);name=os.ttyname(slave);loop=asyncio.get_running_loop()
        with subprocess.Popen(['/usr/bin/perl',script,name,'127.0.0.1',handoff,k,*(['127.0.0.1'] if k=='K' else [])],
                start_new_session=True,env={'PATH':'/usr/bin:/bin','CREDENTIALS_DIRECTORY':str(work)},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as guest:
            try:
                reader=asyncio.StreamReader();proto=asyncio.StreamReaderProtocol(reader);rx,_=await loop.connect_read_pipe(lambda:proto,os.fdopen(os.dup(master),'rb',buffering=0))
                class Virtio:
                    def write(self,data):
                        assert data==transport['HEADER'].pack(b'J',0,0);assert os.write(master,data)==len(data)
                    async def drain(self):pass
                    def close(self):rx.close()
                    async def wait_closed(self):pass
                async def connect(path,timeout):assert path==work/'browser.sock';return reader,Virtio()
                @asynccontextmanager
                async def listener():yield
                ports=[]
                async def listen(accept,host,port,limit):assert host=='127.0.0.1';ports.append(port);return listener()
                async def spawn(*args,**kwargs):
                    assert list(args)==['unshare','-U','--map-user=1000','--map-group=1000','setpriv','--no-new-privs','--',*cmd]
                    class Process:
                        returncode=None
                        async def communicate(self,frame):
                            assert frame==payload and not handoff.exists();run_worker(frame);self.returncode=0
                    return Process()
                def namespace(*args):assert args==(work,'offline-net',k=='K')
                with patch.dict(transport['isolated'].__globals__,connect=connect,namespace_setup=namespace),patch.object(asyncio,'start_server',listen),patch.object(asyncio,'create_subprocess_exec',spawn):
                    await asyncio.wait_for(transport['isolated'](work,'offline-net',browser,10,30,cmd,custody_root=root,phase=phase,policy_sha=pin,mas=True),40)
                assert ports==([443,2993] if k=='K' else [443])
            finally:
                guest.terminate();os.close(master);os.close(slave)
    asyncio.run(run())
