"""Disposable Matrix device cut. Keep original ciphertext only on Services tmpfs."""
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time
from uuid import UUID

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1]/'workplace/tests')]
import progress
from journey_registry import unique
from lane_peer import ssh
from sibling_client import matrix_request


def decode(raw):
    if len(raw)>20000:raise ValueError('oversized witness')
    record=json.loads(raw,object_pairs_hook=unique)
    if (set(record)!={'lane','actor','payload'} or record['actor']!='caowner' or
            str(UUID(record['lane']))!=record['lane'] or UUID(record['lane']).version!=4):
        raise PermissionError('wrong retained lane')
    payload=record['payload']
    if set(payload)!={'expected','event'}:raise PermissionError('unexpected recovery fields')
    info=payload['expected'];event=payload['event']
    if (set(info)!={'password','device','room','digest','peer'} or not re.fullmatch('[a-f0-9]{64}',info['digest']) or
            not matrix_request(dict(username='@chatbob:matrix.p0.home.arpa',device=info['device'],key=info['password'],
                                   peer=info['peer']),'subscribe',dict(room=info['room'])) or
            set(event)!={'room_id','sender','type','content'} or event['room_id']!=info['room'] or
            event['sender']!=info['peer']['user'] or event['type']!='m.room.encrypted'):
        raise PermissionError('wrong recovery event')
    content=event['content']
    if (not {'algorithm','sender_key','device_id','session_id','ciphertext'}<=set(content) or
            content['algorithm']!='m.megolm.v1.aes-sha2' or content['sender_key']!=info['peer']['curve'] or
            content['device_id']!=info['peer']['id'] or not re.fullmatch('[A-Za-z0-9+/]{43}',content['session_id']) or
            not re.fullmatch('[A-Za-z0-9+/]{32,16384}',content['ciphertext'])):
        raise PermissionError('wrong encrypted payload')
    return record


@progress.operation('device')
def return_client(home):
    # No service token or browser, no device provisioning. Never retry on loss
    # of an acknowledgement (including replace, start, stop and delete).
    record=decode((home/'original').read_bytes())
    lane=record['lane'];payload=record['payload']
    steps=progress.Sequence(progress.STEPS['device'],lambda *_:None)
    def call(phase,command,reply=b'',data=b'',timeout=30):
        with steps.step(phase):
            (home/'phase').write_text(phase)
            result=sp.check_output(ssh(home,'caowner','worklane '+command),input=data,stderr=sp.DEVNULL,timeout=progress.bound(timeout))
            if not re.fullmatch(reply,result):raise RuntimeError('missing device confirmation')
            progress.verified('device',phase)
    call('parked','list',rb'assurance\t(exited|stopped)\n')
    call('replace','replace assurance dev',b'assurance '+lane.encode()+b'\n',timeout=600)
    call('start','start assurance')
    expected=payload['expected']['digest'].encode()+b'\n'
    call('witness','client assurance '+lane,expected,json.dumps(payload).encode())
    call('stop','stop assurance',b'p0-lane-assurance\n')
    call('delete','delete assurance --confirm',b'p0-lane-assurance\n')
    call('clean','list');steps.finish()
    with (home/'verified').open('xb') as out:out.write(expected)


def wait_transition(ready,deadline):
    # Only TCP readiness probes here, no login attempts. The boot-specific
    # helper and host-side checks are also required; downtime alone proves nothing.
    lost=False
    while time.monotonic()<deadline:
        if not ready():lost=True
        elif lost:return
        time.sleep(1)
    raise TimeoutError('missing Workplace transition')


def reboot(raw,stage,ready,*,restore=False,ticket=None):
    from fresh import Local,launch,matches_receipt
    record=decode(raw)
    expected=record['payload']['expected']['digest'].encode()+b'\n'
    stage('disconnect')
    if restore and ticket:raise PermissionError('separate device restore required')
    print('P0-RESTORE parked' if restore else 'P0-DEVICE parked',flush=True)
    # The coordinated Services UART guard owns the restore transition.
    guarded=os.environ.get('P0_ACTIVITY_FD')=='3' and Path('/proc/self/fd/3').exists()
    wait_transition(ready,float('inf') if guarded else time.monotonic()+(900 if restore else 360))
    stage('handoff')
    with tempfile.TemporaryDirectory(dir='/dev/shm') as directory:
        home=Path(directory)
        if ticket:
            check_time=ticket(home,'device')
            for name in ('capeer','capeer-cert.pub','excluded'): (home/name).unlink()
        else:
            sp.run(['tar','-C',home,'-xf','/dev/vdc','known','caowner','caowner-cert.pub'],check=True,timeout=10)
        with (home/'original').open('xb') as out:out.write(raw)
        stage('launch')
        result=launch([sys.executable,'-IB',HERE/'sibling_device.py'],env=dict(HOME=directory,PW_SITE=directory),
                      timeout=check_time() if ticket else 850,stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        if ticket:check_time()
        uid=Local.client_uid(None)
        if result.returncode or not matches_receipt(home/'verified',expected,uid=uid):
            for name in ('parked','replace','start','witness','stop','delete','clean'):
                if matches_receipt(home/'phase',name.encode(),uid=uid):stage(name)
            raise RuntimeError('retained device not verified')


if __name__=='__main__':
    if not os.getuid() or os.environ.get('PW_CA_FRESH')!='1' or len(sys.argv)!=1:raise SystemExit(2)
    return_client(Path(os.environ['PW_SITE']))
