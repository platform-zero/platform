"""Run a fixed cold witness inside private-destination.sh. Never pass in a live disk."""
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT/'image'), str(HERE.parent/'full_stack'), str(HERE.parent/'journey_core')]
from disposable_vm import embed_database_probe, stop_vm
from elastic_memory import Controller, full_policy, guest_args
from ovmf_test import BoundedLines, FIRMWARE, diagnostics
from virtio_mem import host_available, GIB


def observer(text=None):
    # Use the existing temporary sibling listener, without any case handoffs.
    src = (HERE.parent/'journeys/seafile/guest.sh').read_text()
    start = src.index('    peer=\n',src.index('grep -Fxq link-v1'))
    body = src[start:src.index('    if [[ -c /dev/virtio-ports/net.p0.workplace-cases',start)]
    if body.count('pw-workplace-edge') != 1 or '10.77.0.1:443' not in body:
        raise RuntimeError('changed sibling transport')
    target = Path('run/readback.sh')
    if text is None:text=(HERE/'observe.sh').read_text()
    if '@COMPLETION@' in text or 'def acknowledged(sql):' not in text:
        raise RuntimeError('missing owner witness')
    text=embed_database_probe(text.replace('    # @PRIVATE_PEER@',body))
    target.write_text(text.replace('__DEVICE_READER__',repr((HERE/'restore_device.py').read_text())))
    return target


def transfer(port, state, line):
    port.settimeout(30)
    if line==b'CUT-QUERY' and set(state)=={'expected'}:
        # Only a fixed event ID crosses to Services; never send it the store key.
        port.sendall(state['expected']['event'].encode('ascii')+b'\n')
        with port.makefile('rb') as reader:
            data=reader.readline(8193)
        if len(data)>8192 or not data.endswith(b'\n'): raise RuntimeError('invalid encrypted event')
        state['event']=json.loads(data)
    elif line==b'CUT-DECRYPT' and set(state)=={'expected','event'}:
        payload=json.dumps(state).encode('ascii')+b'\n'
        if len(payload)>16384: raise RuntimeError('oversize fixture')
        port.sendall(payload)
        state['delivered']=True
    else: raise RuntimeError('unexpected fixture request')


COMPONENTS = {name+'-'+action: b'CUT-'+name.upper().encode()+b'-'+suffix
              for name in ('aof','office') for action,suffix in (('interrupt',b'ACK'),('recover',b'VERIFIED'))}


def readback(wire, proc, memory, marker, count, *, chat=None, port=None, expected=None):
    maintenance=marker in (b'CUT-SCHEMA', b'CUT-PARTIAL')
    component=marker in COMPONENTS.values()
    if component and (count!=1 or not isinstance(expected,bytes) or not re.fullmatch(rb'[a-f0-9]{64}',expected)):
        raise ValueError('missing component witness')
    phases=[]
    uuids=0
    if maintenance:
        steps=b'storage isolated started ready'
        if marker==b'CUT-SCHEMA': steps+=b' checked stopped exited closed'
        phases=[b'CUT-PG '+step for step in steps.split()]
    elif marker==b'CUT-SERVICES':
        uuids=1
        phases=b'CUT-DATABASES CUT-SHARED CUT-TASK CUT-NOTEBOOK CUT-ISSUER CUT-ACCOUNTS'.split()
        if chat is not None: phases.append(b'CUT-QUERY')
    elif marker==b'CUT-WORKPLACE':
        uuids=2
        phases=[b'CUT-LANES',b'CUT-HOME']
        if chat is not None: phases.extend((b'CUT-DECRYPT',b'CUT-DECRYPTED '+chat['expected']['digest'].encode('ascii')))
    failed=False
    until=time.monotonic()+(300 if maintenance or component else 1800)
    lines=BoundedLines()
    budget=65536
    started=False
    while time.monotonic()<until:
        if proc.poll() is not None: raise RuntimeError('premature guest exit')
        if memory.failure: memory.check()
        wire.settimeout(3)
        try: part=wire.recv(1024)
        except TimeoutError: continue
        if not part: raise RuntimeError('observer EOF')
        budget-=len(part)
        if budget<0: raise RuntimeError('observer overflow')
        # The second UART also gets firmware chatter before Linux owns it.
        # Do not log or interpret those bytes. Require a complete start frame.
        frames=list(lines.feed(part))
        if started and lines.overlong: raise RuntimeError('bad observer frame')
        for index,line in enumerate(frames):
            if not started:
                if line==b'CUT-START':
                    started=True
                    print('observer ready',flush=True)
                continue
            if not line or not line.startswith(b'CUT-'): raise RuntimeError('bad observer frame')
            if re.fullmatch(rb'CUT-FAIL [0-9]{1,4}',line): raise RuntimeError(line.decode())
            if maintenance and re.fullmatch(rb'CUT-PG (lock|permission|disk|checkpoint|wal|unknown)',line):
                failed=True
                print(line.decode(),flush=True);continue
            if phases and line==phases[0]:
                phases.pop(0)
                if line in (b'CUT-QUERY',b'CUT-DECRYPT'):
                    transfer(port,chat,line)
                else:
                    print(line.decode(),flush=True)
                continue
            # A receipt must be the last complete frame, with no additional
            # bytes already buffered. Never acknowledge or arm a cut on a
            # partial response, an out-of-order witness or a UUID for a hash.
            label,*values=line.split(b' ')
            if (failed or phases or label!=marker or len(values)!=count or
                    index+1!=len(frames) or lines.pending or lines.overlong or
                    not all(re.fullmatch(rb'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}',x) for x in values[:uuids]) or
                    not all(re.fullmatch(rb'[a-f0-9]{64}',x) for x in values[uuids:])):
                raise RuntimeError('invalid observer record')
            if component and values != [expected]:raise RuntimeError('wrong component witness')
            memory.check()
            if marker not in (b'CUT-PARTIAL', b'CUT-INTERRUPT') and not (component and marker.endswith(b'-ACK')):
                wire.sendall(b'+')
            print(line.decode(),flush=True)
            return values
    if maintenance: print('incomplete maintenance frame bytes',len(lines.pending),flush=True)
    raise TimeoutError('no returning witness')


@contextmanager
def boot(role, phase, script, peer=None, *, chat=None, image_fd=None, expected=None):
    service=role=='services'
    component=phase in COMPONENTS
    if (component != (image_fd is not None) or component != (expected is not None) or
            (component and (not service or peer is not None or chat is not None or script!=HERE/'component_guest.sh'
                            or not isinstance(expected,bytes) or not re.fullmatch(rb'[a-f0-9]{64}',expected)))):
        raise ValueError('component trial requires an isolated image descriptor and receipt')
    if host_available()<18*GIB: raise RuntimeError('insufficient headroom')
    run=Path('run'); qmp=run/(role+'.qmp'); firmware=run/(role+'.fd')
    shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd',firmware)
    with ExitStack() as stack:
        def channel():return tuple(stack.enter_context(s) for s in socket.socketpair())
        wire,tty=channel(); host,device=channel(); fds=[tty.fileno(),device.fileno()]
        root=f'{role}.qcow2'
        if component:
            root=f'/proc/self/fd/{image_fd}'
            fds.append(image_fd)
        args=['qemu-system-x86_64','-nodefaults','-no-reboot','-machine','q35,accel=kvm','-cpu','host',
              '-smp','6' if service else '4',*full_policy(8).arguments(),'-display','none','-monitor','none',
              '-serial','null','-chardev',f'socket,id=records,fd={tty.fileno()}','-serial','chardev:records',
              '-qmp',f'unix:{qmp},server=on,wait=off',
              '-drive',f'if=pflash,format=raw,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.fd',
              '-drive',f'if=pflash,format=raw,file={firmware}',
              '-drive',f'if=none,id=root,format=qcow2,readonly=on,file={root}',
              '-device','virtio-blk-pci,drive=root,bootindex=1',
              '-drive',f'if=virtio,format=raw,file={role}.raw','-device','virtio-rng-pci']
        if peer is None: args+=['-nic','none']
        else:
            fds.append(peer.fileno())
            args+=['-netdev',f'socket,id=sibling,fd={peer.fileno()}','-device',
                   'virtio-net-pci,netdev=sibling,mac=52:54:00:50:00:'+('03' if service else '02')]
        if service:
            # Local transport device only. No connector, route or external search during recovery.
            _,search=channel();fds.append(search.fileno())
            args+=[*guest_args(device.fileno(),maintenance=component or phase.startswith('db-')),
                   '-chardev',f'socket,id=offline,fd={search.fileno()}',
                   '-device','virtserialport,chardev=offline,name=net.p0.search']
        else:
            args+=['-device','virtio-serial-pci','-chardev',f'socket,id=mem,fd={device.fileno()}',
                   '-device','virtserialport,chardev=mem,name=net.p0.full-memory']
        args+=diagnostics(phase,script,2000,independent=True,observer_uart=True)
        port=None
        if chat is not None:
            port,other=channel();fds.append(other.fileno())
            args+=['-chardev',f'socket,id=chat,fd={other.fileno()}',
                   '-device','virtserialport,chardev=chat,name=net.p0.cold-chat']
        print('boot',role,phase,flush=True)
        proc=sp.Popen(args,stdin=sp.DEVNULL,stdout=sp.DEVNULL,pass_fds=fds)
        tty.close();device.close()
        if chat is not None:other.close()
        if peer:peer.close()
        memory=Controller(8,run/(role+'.jsonl'),qmp,host,proc.terminate)
        cut=False
        try:
            memory.start()
            receipt=None
            if component:
                receipt,=readback(wire,proc,memory,COMPONENTS[phase],1,expected=expected)
            elif phase=='db-interrupt':readback(wire,proc,memory,b'CUT-PARTIAL',2)
            elif phase=='interrupt':readback(wire,proc,memory,b'CUT-INTERRUPT',1)
            elif phase in ('services','workplace'):
                readback(wire,proc,memory,b'CUT-'+role.upper().encode(),6 if service else 4,chat=chat,port=port)
            elif service:readback(wire,proc,memory,b'CUT-SCHEMA',2)
            else:readback(wire,proc,memory,b'CUT-LEDGER',1)
            if phase in ('interrupt','db-interrupt') or (component and phase.endswith('-interrupt')):
                memory.expect_guest_loss()
                proc.kill()
                if proc.wait(timeout=30)!=-signal.SIGKILL:raise RuntimeError('missed power cut')
                cut=True
            yield receipt
        except Exception as exc:
            print('trial exception',role,type(exc).__name__,flush=True)
            raise
        finally:
            try:memory.stop()
            finally:
                if not cut:
                    failure=stop_vm(proc,qmp,timeout=360)
                    if failure:raise RuntimeError('unclean stop: '+failure)
                    memory.check_finished()
                    print('STOP',role,'clean',flush=True)
                else:
                    memory.check_finished(cut=True)
                    print('STOP',role,'injected-SIGKILL',flush=True)


def main(phase, chat_fd=None):
    os.umask(0o077)
    if (os.getuid()==0 or Path.cwd()!=Path('/mnt/stack/moved') or socket.if_nameindex()!=[(1,'lo')]
            or Path('/mnt/media').exists() or not Path('run/disposable').is_file()):
        raise RuntimeError('private disposable destination required')
    if phase=='return':
        chat=None
        if chat_fd is not None:
            with os.fdopen(int(chat_fd),'rb') as reader:
                chat={'expected':json.loads(reader.read(4096))}
        script=observer()
        a,b=socket.socketpair()
        with a,b,boot('services','services',script,a,chat=chat),boot('workplace','workplace',script,b,chat=chat):pass
    elif phase in ('seed','recover','interrupt','migrate','verify'):
        with boot('workplace',phase,HERE/'migration.sh'):pass
    elif phase in ('db-check','db-interrupt','db-reverse','db-up','db-verify'):
        with boot('services',phase,HERE/'schema.sh'):pass
    else:raise ValueError('not a rehearsal phase')


if __name__=='__main__':main(*sys.argv[1:])
