"""Grow-only memory controller; never decides whether a journey qualifies."""
import base64
import json
from pathlib import Path
import select
import socket
import threading
import time

from virtio_mem import GIB, MIB, GrowOnly, Trial

HERE=Path(__file__).resolve().parent
START=b'P0MEM1\n'


def full_policy(base_gib):
    if not isinstance(base_gib,int) or not 6<=base_gib<=30:
        raise ValueError('full-stack base must be between 6 and 30 GiB')
    return GrowOnly(base=base_gib*GIB, ceiling=32*GIB, step=2*GIB, low=2*GIB, reserve=8*GIB)


def guest_args(fd):
    # Start before volume import. The regular observer/commissioning wire stays separate.
    values={
        'p0-full-memory-agent': (HERE/'elastic_guest.py').read_bytes(),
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
    args=['-device','virtio-serial-pci','-chardev',f'socket,id=fullmem,fd={fd}',
          '-device','virtserialport,chardev=fullmem,name=net.p0.full-memory']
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
        self.failure=None;self.started=time.monotonic()
        self.worker=threading.Thread(target=self._run,daemon=True)

    def start(self):
        self.worker.start()

    def check(self):
        if self.failure is not None:
            raise RuntimeError('full-stack elastic memory: '+self.failure)
        if not self.working.is_set():
            raise RuntimeError('full-stack memory observer did not start before readiness')

    def stop(self):
        self.done.set()
        if self.worker.ident is None:return
        # Give the final checked sample time to arrive before closing its wire.
        self.worker.join(3)
        if not self.worker.is_alive():return
        try:self.wire.shutdown(socket.SHUT_RDWR)
        except OSError:pass
        self.worker.join(7)
        if self.worker.is_alive():raise RuntimeError('full memory controller did not close')

    def check_finished(self):
        self.check()
        if not self.finished.is_set():
            raise RuntimeError('missing completed workload memory evidence')

    def _hello(self):
        data=b'';end=time.monotonic()+180
        while len(data)<len(START) and not self.done.is_set():
            left=end-time.monotonic()
            if left<=0: raise RuntimeError('handshake deadline')
            if not select.select([self.wire],[],[],min(.5,left))[0]:continue
            block=self.wire.recv(len(START)-len(data))
            if not block:raise RuntimeError('handshake EOF')
            data+=block
        if data!=START:raise RuntimeError('unknown handshake')

    def _run(self):
        stage='telemetry open'
        try:
            with self.path.open('x',buffering=1) as log:
                def record(event,**extra):
                    log.write(json.dumps(dict(event=event,elapsedSeconds=round(time.monotonic()-self.started,3),**extra),sort_keys=True)+'\n')
                try:
                    stage='early guest handshake'
                    record('profile',baseMiB=self.policy.base//MIB,ceilingMiB=self.policy.ceiling//MIB,
                           lowMiB=self.policy.low//MIB,stepMiB=self.policy.step//MIB,hostReserveMiB=self.policy.reserve//MIB)
                    self._hello()
                    if self.done.is_set():return
                    stage='initial telemetry'
                    initial=self.trial.sample()
                    if initial['heldMiB'] or initial['action']!='sample' or initial['totalKiB']*1024 > self.policy.base or self.policy.base-initial['totalKiB']*1024>256*MIB:
                        raise RuntimeError('wrong boot memory base')
                    if self.trial.sizes()!=(0,0):raise RuntimeError('boot region already expanded')
                    record('initial',**initial)
                    self.working.set()
                    goal=None;pending_at=None;low=initial;last_emit=time.monotonic()
                    last_decision=None
                    while not self.done.is_set() or goal is not None:
                        stage='guest sample'
                        sample=self.trial.sample()
                        if sample['heldMiB'] or sample['action']!='sample':raise RuntimeError('not telemetry-only')
                        if sample['availableKiB']<low['availableKiB']:low=sample
                        if sample['oomKills']:
                            stage='guest OOM observed';raise RuntimeError('guest OOM')
                        if sample['swapUsedKiB']:
                            stage='guest swap observed';raise RuntimeError('guest swap active')
                        if goal is not None:
                            stage='memory add did not online'
                            online,requested=self.trial.sizes()
                            gain=(sample['totalKiB']-initial['totalKiB'])*1024
                            if online==requested==goal and goal-256*MIB<=gain<=goal:
                                record('onlined',addedMiB=goal//MIB,seconds=round(time.monotonic()-pending_at,3),**sample)
                                goal=None
                            elif time.monotonic()-pending_at>25:
                                raise RuntimeError('memory online deadline')
                        elif not self.done.is_set() and sample['availableKiB']*1024 < self.policy.low:
                            stage='growth decision'
                            decision,target,host=self.trial.consider(sample['availableKiB']*1024)
                            if target is not None:
                                goal=target;pending_at=time.monotonic()
                                record('requested',addedMiB=target//MIB,hostAvailableMiB=host//MIB,**sample)
                            if decision!=last_decision and decision in ('host-reserve','ceiling'):
                                record(decision,hostAvailableMiB=host//MIB,**sample)
                            if decision in ('host-reserve','ceiling') and sample['availableKiB']<1024**2:
                                stage='guest below emergency reserve';raise RuntimeError('cannot grow safely')
                            last_decision=decision
                        if time.monotonic()-last_emit>=15:
                            record('window-low',**low);low=sample;last_emit=time.monotonic()
                        if self.done.wait(.5) and goal is not None:time.sleep(.1)
                    record('window-low',**low)
                    record('controller-stopped')
                    self.finished.set()
                except Exception:
                    if not self.done.is_set():record('controller-failed',stage=stage)
                    raise
        except Exception:
            if not self.done.is_set():
                self.failure=stage
                self.on_failure()