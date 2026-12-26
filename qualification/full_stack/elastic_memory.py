"""Grow-only memory controller; never decides whether a journey qualifies."""
import base64
import json
import math
import os
from pathlib import Path
import select
import socket
import threading
import time

from virtio_mem import GIB, MIB, GrowOnly, TelemetryEOF, Trial

HERE=Path(__file__).resolve().parent
START=b'P0MEM1\n'


def full_policy(base_gib):
    if type(base_gib) is not int:
        raise ValueError('expected whole GiB for the guest base')
    return GrowOnly(base=base_gib*GIB, ceiling=32*GIB, step=2*GIB, low=2*GIB)


def profile(policy):
    return dict(baseMiB=policy.base//MIB, ceilingMiB=policy.ceiling//MIB,
                lowMiB=policy.low//MIB, stepMiB=policy.step//MIB)


def verify_telemetry(data, policy, *, cut):
    """Check the whole recorded sequence, independently of the controller flags."""
    def need(ok):
        if not ok:raise RuntimeError('invalid workload memory evidence')

    need(0<len(data)<=MIB and data.endswith(b'\n'))
    lines=data.splitlines(keepends=True)
    need(len(lines)>=4)
    elapsed=0
    online=0
    pending=None
    previous=None
    fields={'action','totalKiB','availableKiB','oomKills','swapUsedKiB','heldMiB'}
    for i,line in enumerate(lines):
        need(len(line)<=512)
        try:
            row=json.loads(line)
            need(type(row) is dict and (json.dumps(row,sort_keys=True,allow_nan=False)+'\n').encode()==line)
        except (ValueError,RecursionError):
            raise RuntimeError('invalid workload memory evidence') from None
        event=row.pop('event',None)
        at=row.pop('elapsedSeconds',None)
        need(type(at) in (int,float) and 0<=elapsed<=at<=86400)
        elapsed=at
        if i==0:
            need(event=='profile' and row==profile(policy) and all(type(v) is int for v in row.values()))
            continue
        if i==len(lines)-1:
            need(not row and previous=='window-low' and pending is None and
                 event==('controller-cut' if cut else 'controller-stopped'))
            continue
        need(row.get('action')=='sample' and fields<=row.keys())
        need(all(type(v) is int and v>=0 for k,v in row.items() if k not in ('action','seconds')))
        need(row['oomKills']==row['swapUsedKiB']==row['heldMiB']==0)
        total=row['totalKiB']*1024
        available=row['availableKiB']*1024
        need(0<total<=policy.ceiling and available<=total)
        if i==1:
            need(event=='initial' and set(row)==fields and policy.base-256*MIB<=total<=policy.base)
            initial=window_floor=total
            last_window=at
        elif event=='window-low':
            # A minimum can predate a completed addition in this same window.
            limit=online if pending is None else pending[0]
            need(set(row)==fields and window_floor<=total<=initial+limit and at-last_window<=30)
            last_window=at
            window_floor=initial+max(0,online-256*MIB)
        elif event=='onlined':
            need(pending is not None and set(row)==fields|{'seconds','addedMiB'})
            target,requested=pending
            seconds=row['seconds']
            need(type(seconds) in (float,int) and 0<=seconds<=25 and math.isclose(at-requested,seconds,abs_tol=.01))
            need(row['addedMiB']*MIB==target and target-256*MIB<=total-initial<=target)
            online=target
            pending=None
        else:
            need(event in ('requested','ceiling') and pending is None)
            need(set(row)==fields|({'addedMiB'} if event=='requested' else set()))
            need(max(0,online-256*MIB)<=total-initial<=online)
            decision,target=policy.next(available,online,online)
            if event=='requested':
                need(decision=='grow' and row['addedMiB']*MIB==target)
                pending=target,at
            else:
                need(decision==event)
        previous=event


def guest_args(fd, *, maintenance=False, external_fixtures=False, import_watch=False, image_store=False):
    # The two optional hooks must share one systemd drop-in credential.
    values={
        'p0-full-memory-agent': (HERE.parents[1]/'image/guest/memory.py').read_bytes(),
        'systemd.extra-unit.p0-full-memory-agent.service': b'''[Unit]
Description=Disposable read-only guest memory witness
ConditionPathExists=!/etc/initrd-release
Before=p0-site-prepare.service
[Service]
Type=notify
NotifyAccess=main
TimeoutStartSec=35
LoadCredential=p0-full-memory-agent
ExecStart=/usr/bin/python3 -IB %d/p0-full-memory-agent
NoNewPrivileges=yes
StandardOutput=null
StandardError=null
''',
        'systemd.unit-dropin.p0-site-prepare.service': b'[Unit]\nRequires=p0-full-memory-agent.service\nAfter=p0-full-memory-agent.service\n',
    }
    if import_watch:
        # systemd credentials are keyed by name, not composable snippets.
        # Keep the memory agent requirement and import watch in one drop-in.
        if fd is None or maintenance or external_fixtures:raise ValueError('isolated import monitoring required')
        values['systemd.unit-dropin.p0-site-prepare.service'] += (
            b'[Service]\nEnvironment=P0_IMPORT_WATCH=1\nTimeoutStartSec=infinity\n')
    if image_store is not False:
        if not import_watch:raise ValueError('image store requires supervised preparation')
        if not isinstance(image_store,str) or len(image_store)!=64 or set(image_store)-set('0123456789abcdef'):
            raise ValueError('invalid image table pin')
        values['systemd.unit-dropin.p0-site-prepare.service'] += (
            b'Environment=P0_IMAGE_STORE=block-v1\nEnvironment=P0_IMAGE_TABLE_SHA256='+image_store.encode()+b'\n')
    if maintenance:
        # Disposable migration diagnostics only. Keep the mandatory oneshot
        # pending for longer than its timeout. Never run the real preparation
        # command, or signal readiness to a dependent application.
        values['systemd.unit-dropin.p0-site-prepare.service'] += (
            b'[Service]\nExecStart=\nExecStart=/usr/bin/sleep 3600\nTimeoutStartSec=1800\n')
    args=['-device','virtio-serial-pci','-chardev',f'socket,id=fullmem,fd={fd}',
          '-device','virtserialport,chardev=fullmem,name=net.p0.full-memory']
    if fd is None:
        if maintenance or not external_fixtures:
            raise ValueError('missing memory transport')
        args, values = [], {}
    if external_fixtures:
        if maintenance:
            raise ValueError('cannot provision fixtures during maintenance')
        key = 'systemd.unit-dropin.p0-site-prepare.service'
        values['p0-fixture-prepare'] = (HERE/'fixture_prepare.sh').read_bytes()
        values[key] = values.get(key, b'') + b'''[Service]
PrivateMounts=yes
RuntimeDirectory=p0-qualification
RuntimeDirectoryMode=0700
LoadCredential=p0-fixture-prepare
ExecStart=
ExecStart=/bin/bash %d/p0-fixture-prepare
'''
    for key,value in values.items():
        args+=['-smbios','type=11,value=io.systemd.credential.binary:'+key+'='+base64.b64encode(value).decode()]
    return args


class Controller:
    def __init__(self, base_gib, path, qmp, wire, on_failure):
        self.policy=full_policy(base_gib)
        self.trial=Trial(self.policy)
        self.trial.attach(qmp,wire)
        self.wire=wire; self.on_failure=on_failure; self.path=path
        self.done=threading.Event();self.working=threading.Event();self.finished=threading.Event()
        self.cutting=threading.Event()
        self.failure=None;self.started=time.monotonic()
        self.supervised=False;self.hello_at=None
        self.worker=threading.Thread(target=self._run,daemon=True)

    def start(self):
        self.worker.start()

    def check(self):
        if self.failure is not None:
            raise RuntimeError('full-stack elastic memory: '+self.failure)
        if not self.working.is_set():
            raise RuntimeError('full-stack memory observer did not start before readiness')

    def expect_guest_loss(self):
        # Only for a deliberate destructive diagnostic after its receipt.
        # Do not block the fault for another sample or a controller join.
        self.check()
        if self.done.is_set():raise RuntimeError('memory observation already ended')
        self.cutting.set()
        self.done.set()

    def stop(self):
        self.done.set()
        if self.worker.ident is None:return
        # A normal stop must not tear down a valid in-flight sample (15s)
        # or a requested region still within its 25s online deadline. The
        # worker enforces both deadlines. A deliberate cut never waits for RAM.
        self.worker.join(3 if self.cutting.is_set() else 30)
        if not self.worker.is_alive():return
        try:self.wire.shutdown(socket.SHUT_RDWR)
        except OSError:pass
        self.worker.join(7)
        if self.worker.is_alive():raise RuntimeError('full memory controller did not close')

    def check_finished(self, *, cut=False):
        self.check()
        if not self.finished.is_set() or self.worker.is_alive():
            raise RuntimeError('missing completed workload memory evidence')
        current=self.path.lstat()
        if (cut!=self.cutting.is_set() or not os.path.samestat(self.logged,current) or
                current.st_ctime_ns!=self.logged.st_ctime_ns):
            raise RuntimeError('changed workload memory evidence')

    def _hello(self):
        data=b'';end=time.monotonic()+(600 if self.supervised else 180)
        while len(data)<len(START) and not self.done.is_set():
            left=end-time.monotonic()
            if left<=0: raise RuntimeError('handshake deadline')
            if not select.select([self.wire],[],[],min(.5,left))[0]:continue
            block=self.wire.recv(len(START)-len(data))
            if not block:raise RuntimeError('handshake EOF')
            data+=block
        if data!=START:raise RuntimeError('unknown handshake')
        now=time.monotonic()
        if now>=end:raise RuntimeError('late handshake')
        self.hello_at=now

    def _run(self):
        stage='telemetry open'
        try:
            with self.path.open('x+',buffering=1,encoding='ascii') as log:
                def record(event,*,at=None,**extra):
                    elapsed=(time.monotonic() if at is None else at)-self.started
                    log.write(json.dumps(dict(event=event,elapsedSeconds=round(elapsed,3),**extra),sort_keys=True)+'\n')
                try:
                    stage='early guest handshake'
                    record('profile',**profile(self.policy))
                    self._hello()
                    if self.done.is_set():return
                    stage='initial telemetry'
                    initial=self.trial.sample()
                    if self.trial.rx or initial['oomKills'] or initial['swapUsedKiB']:
                        raise RuntimeError('unsafe initial memory telemetry')
                    if initial['heldMiB'] or initial['action']!='sample' or initial['totalKiB']*1024 > self.policy.base or self.policy.base-initial['totalKiB']*1024>256*MIB:
                        raise RuntimeError('wrong boot memory base')
                    if self.trial.sizes()!=(0,0):raise RuntimeError('boot region already expanded')
                    record('initial',**initial)
                    self.working.set()
                    goal=None;pending_at=None;low=initial;last_emit=time.monotonic()
                    last_decision=None
                    while not self.done.is_set() or goal is not None:
                        stage='guest sample'
                        try:
                            sample=self.trial.sample()
                        except (TelemetryEOF, BrokenPipeError, ConnectionResetError):
                            if not self.cutting.is_set() or goal is not None or self.trial.rx:raise
                            break
                        # Exactly one answer per request. Never discard a torn or
                        # unsolicited next frame when a stop or guest cut races us.
                        if self.trial.rx or sample['heldMiB'] or sample['action']!='sample':
                            raise RuntimeError('not one telemetry sample')
                        if sample['availableKiB']<low['availableKiB']:low=sample
                        if sample['oomKills']:
                            stage='guest OOM observed';raise RuntimeError('guest OOM')
                        if sample['swapUsedKiB']:
                            stage='guest swap observed';raise RuntimeError('guest swap active')
                        if goal is not None:
                            stage='memory add did not online'
                            online,requested=self.trial.sizes()
                            gain=(sample['totalKiB']-initial['totalKiB'])*1024
                            now=time.monotonic()
                            delay=now-pending_at
                            if delay>25:raise RuntimeError('memory online deadline')
                            if online==requested==goal and goal-256*MIB<=gain<=goal:
                                record('onlined',at=now,addedMiB=goal//MIB,seconds=round(delay,3),**sample)
                                goal=None
                        elif not self.done.is_set() and sample['availableKiB']*1024 < self.policy.low:
                            stage='growth decision'
                            decision,target=self.trial.consider(sample['availableKiB']*1024)
                            if target is not None:
                                goal=target;pending_at=time.monotonic()
                                record('requested',at=pending_at,addedMiB=target//MIB,**sample)
                            elif decision=='ceiling' and decision!=last_decision:
                                record(decision,**sample)
                            last_decision=decision
                        if time.monotonic()-last_emit>=15:
                            record('window-low',**low);low=sample;last_emit=time.monotonic()
                        if self.done.wait(.5) and goal is not None:time.sleep(.1)
                    record('window-low',**low)
                    record('controller-cut' if self.cutting.is_set() else 'controller-stopped')
                    stage='telemetry verification'
                    log.seek(0)
                    self.logged=os.fstat(log.fileno())
                    verify_telemetry(log.read(MIB+1).encode('ascii'),self.policy,cut=self.cutting.is_set())
                except Exception:
                    if not self.done.is_set():record('controller-failed',stage=stage)
                    raise
            self.finished.set()
        except Exception:
            # Keep the bounded failure stage even if stop raced verification.
            # Never terminate a guest that is already in controlled teardown.
            self.failure=stage
            if not self.done.is_set():
                self.on_failure()