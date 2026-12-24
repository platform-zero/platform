"""One Services installation, one issuer, one Workplace disk and two checked cuts."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import time

from journey_registry import unique
from workplace_plan import HANDOFFS, INTEGRATED_CYCLE, INTEGRATED_HANDOFFS, PRIVATE_CYCLE, PROCESS, sibling_authority


def require(ok):
    if not ok:raise PermissionError('incomplete issued private cycle')


def slot(until):
    start=time.time();begin=time.monotonic()
    require(60<=until-start<=300)
    wall,steady=start,begin
    def remaining():
        nonlocal wall,steady
        now=time.time();tick=time.monotonic()
        seconds=int(min(until-now,until-start-(tick-begin)))-2
        require(now>=wall and tick>=steady and seconds>0)
        wall,steady=now,tick
        return seconds
    return remaining


@contextmanager
def admissions(stage,mode):
    from lane_admission import actors,server,issue_members,NAMES,QUIET
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        root=Path(tmp)
        sp.run(['tar','-C',root,'-xf','/dev/vdc','disposable-ca','known','pins.json','excluded',
                'excluded-cert.pub','private-once'],timeout=10,check=True,**QUIET)
        require(mode in (PRIVATE_CYCLE,INTEGRATED_CYCLE) and (root/'private-once').read_bytes()==sibling_authority(mode))
        handoffs=INTEGRATED_HANDOFFS if mode==INTEGRATED_CYCLE else HANDOFFS
        phases=(*handoffs,'device','cycle','cycle-return')
        pins=actors(json.loads((root/'pins.json').read_bytes(),object_pairs_hook=unique))
        ca=root/'disposable-ca'
        with server(root,pins,stage,private_cycle=True) as (users,policy):
            pending=list(phases);seen=set();issued=[]
            def ticket(home,phase):
                # Consume before the first authentication. A failed handoff cannot
                # be retried or followed by a different operation.
                require(pending and phase==pending.pop(0) and len(issued)+len(pending)+1==len(phases))
                for name in ('known','excluded'):
                    shutil.copyfile(root/name,home/name)
                if phase in handoffs:
                    shutil.copyfile(root/'pins.json',home/'pins.json')
                if phase in ('cycle','cycle-return'):
                    shutil.copyfile(root/'excluded-cert.pub',home/'excluded-cert.pub')
                for name in NAMES[:2]:
                    sp.run(['ssh-keygen','-q','-t','ed25519','-N','','-C','private','-f',home/name],
                           timeout=5,check=True,**QUIET)
                    pub=home/(name+'.pub');key=pub.read_bytes().split()[1];pub.unlink()
                    require(key not in seen);seen.add(key)
                until=issue_members(home,root,pins,ca,users,policy,stage)
                check=slot(until)
                issued.append(phase)
                return check
            try:
                yield ticket
                require(not pending and tuple(issued)==phases and len(seen)==2*len(phases))
            finally:pending.clear()


def native_report(raw,plan,mode):
    keys=[r['id'] for r in json.loads(plan,object_pairs_hook=unique)['functional'] if r['client']=='native']
    upstream=mode==INTEGRATED_CYCLE
    if not upstream:keys.remove('workplace.searxng.real-search')
    require(len(set(keys))==len(keys)==14+int(upstream))
    checks=dict.fromkeys(keys,'passed')
    report=json.loads(raw,object_pairs_hook=unique)
    require(report['complete'] is True and report==dict(mode=mode,planSha256=hashlib.sha256(plan).hexdigest(),
        complete=True,checks=checks,excluded=['lifecycle'] if upstream else ['workplace.searxng.real-search','lifecycle']))
    return checks


def run(stage,ready,proxies,mode):
    from fresh import PLAN,RUN
    from lane_admission import cycle
    from lane_cycle import requirements
    from sibling_device import reboot
    from sibling_group import SITE,authority,exercise
    folder=Path(os.environ['CREDENTIALS_DIRECTORY'])
    require(mode in (PRIVATE_CYCLE,INTEGRATED_CYCLE))
    upstream=mode==INTEGRATED_CYCLE
    group='integrated' if upstream else 'private'
    plan=PLAN.read_bytes();creds=authority(folder,SITE,plan,mode)
    site=(SITE/'site-id').read_bytes();boot=Path('/proc/sys/kernel/random/boot_id').read_bytes()
    require(os.getuid()==0 and Path('/run/netns/p0-ca').exists() and not any(Path('/sys/class/net').glob('*/device')))
    with admissions(stage,mode) as ticket:
        device=exercise(stage,ticket=ticket,upstream=upstream)
        stage('witness')
        raw=(RUN/'native.json').read_bytes()
        checks=native_report(raw,plan,mode)
        # No application access during offline decryption, agent operation or
        # withdrawal. Only the isolated MFA issuer remains on loopback.
        require(proxies==[f'p0-ca-sibling-{i}.service' for i in range(5)])
        sp.run(['systemctl','stop',*proxies],check=True,timeout=40)
        reboot(device,stage,ready,ticket=ticket)
        cycle(stage,ready,ticket=ticket)
    stage('witness')
    require((RUN/'native.json').read_bytes()==raw and PLAN.read_bytes()==plan and
            authority(folder,SITE,plan,mode)==creds and (SITE/'site-id').read_bytes()==site and
            Path('/proc/sys/kernel/random/boot_id').read_bytes()==boot)
    checks.update({'workplace.'+name:'passed' for name in PROCESS})
    require(len(checks)==19+int(upstream) and set(checks)=={row['id'] for row in requirements(group)})
    report=dict(mode='workplace.'+group,planSha256=hashlib.sha256(plan).hexdigest(),
                siteSha256=hashlib.sha256(site).hexdigest(),bootSha256=hashlib.sha256(boot).hexdigest(),
                checks=checks,complete=True,excluded=[] if upstream else ['workplace.searxng.real-search'])
    with (RUN/'cycle.pending').open('x') as out:json.dump(report,out,sort_keys=True)
    (RUN/'cycle.pending').rename(RUN/'cycle.json')
    require(json.loads((RUN/'cycle.json').read_bytes(),object_pairs_hook=unique)==report)
