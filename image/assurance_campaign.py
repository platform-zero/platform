#!/usr/bin/env python3
"""One non-scoring, four-lifecycle Services regression. Never edits a template."""

import argparse
from contextlib import contextmanager, ExitStack, chdir
import ctypes
import fcntl
import signal
import json
import mmap
import os
from pathlib import Path
import re
import resource
import runpy
import secrets
import shutil
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
TESTS = HERE / 'tests'
sys.path[:0] = [
    str(HERE),
    str(HERE / 'domain'),
    str(HERE.parent / 'qualification/journey_core'),
    str(HERE.parent / 'qualification/full_stack'),
    str(HERE.parent / 'workplace/tests'),
    str(HERE.parent / 'qualification/journeys/seafile'),
]
from ovmf_test import boot, development_site, digest, FIRMWARE, need, os_drive
from site_recovery_test_support import (
    cold_copy,
    file_identity,
    fsck,
    private_file,
    private_read,
    provision_recovery,
    record,
    recovery_store,
    require_ssd,
    sha,
    site_disk_uuid,
    standalone_image,
    sync_directory,
)
from pair import COMMISSION_SECONDS, SERVICES_CPUS, services_events
from domain_crl import checked_snapshot, read_crl
import assurance_retention as retention
import assurance_storage as storage
from plan import runner_digest
from shared_vm import admit, DISK
from elastic_memory import Controller, guest_args

PROVIDERS = ('provider.mastodon-rss-publisher', 'provider.memcached', 'provider.valkey')
DATABASES = ('provider.postgres', 'provider.mariadb', 'provider.opensearch')
ORDER = ('clients', 'recovery', 'sibling', 'edge')
HEX = r'[0-9a-f]{64}'
SIZE = 1 << 20
SEALS = fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
FROZEN = SEALS | getattr(fcntl, 'F_SEAL_FUTURE_WRITE', 16) | fcntl.F_SEAL_SEAL
POLICY = '1984777c280b75665f8063d5d7f7675de87ef3450b25105e07d0087f55d4593c'


def lanes(functional):
    apps = [row['id'] for row in functional if 'auth' in row]
    groups = dict(
        clients=[*apps, 'provider.keycloak-auth-gateway', *PROVIDERS],
        recovery=[*DATABASES, 'provider.openbao'],
        sibling=['provider.matrix-authentication-service', 'provider.synapse'],
        edge=['provider.caddy'],
    )
    ids = [key for group in groups.values() for key in group]
    need(
        len(set(ids)) == len(ids) == len(functional) == 43 and set(ids) == {r['id'] for r in functional},
        'wrong functional inventory',
    )
    return groups


def edge_closure(units):
    allowed = {
        'postgres-init',
        'postgres',
        'identity-db-init',
        'identity-realm-init',
        'identity-db-finalize',
        'keycloak',
        'caddy',
    }
    todo, seen = ['caddy'], set()
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        need(name in allowed, 'unexpected domain dependency')
        seen.add(name)
        for line in (units / ('p0v3-vm-' + name + '.container')).read_text().splitlines():
            if line.startswith(('Requires=', 'Wants=', 'BindsTo=')):
                target = re.fullmatch(r'(?:Requires|Wants|BindsTo)=p0v3-vm-([a-z0-9-]+)\.service', line)
                need(target, 'unrecognized domain dependency')
                todo.append(target[1])
    need(seen == allowed, 'incomplete edge closure')


def image_generation(raw, pins, units):
    """Match reviewed software bytes and release inventory, not a volume label."""
    meta=json.loads(raw)
    need(isinstance(meta,dict) and record(meta)==raw and sha(raw)==pins['image_receipt']
         and set(meta)=={'format','template','guest','table','ids','sha256'}
         and meta['format']=='pilot-ext4-v1' and meta['sha256']==pins['image_store']
         and all(isinstance(meta[k],str) and re.fullmatch(HEX,meta[k]) for k in ('template','guest','table','sha256')),
         'wrong software generation')
    ids=meta['ids']
    need(isinstance(ids,list) and ids and all(isinstance(i,str) and re.fullmatch(HEX,i) for i in ids)
         and len(ids)==len(set(ids)), 'invalid image inventory')
    required=set()
    for path in units.glob('*.container'):
        need(not path.is_symlink() and path.is_file(), 'unsafe software unit')
        lines=path.read_text().splitlines()
        images=[line[6:] for line in lines if line.startswith('Image=')]
        need(len(images)==1 and images[0] in ids and [line for line in lines if line.startswith('Pull=')]==['Pull=never'],
             'image release does not cover the installed units')
        required.add(images[0])
    need(required,'empty software closure')
    return dict(table=meta['table'],volume=pins['image_store'],receipt=pins['image_receipt'])


def image_drive(path):
    """Whole raw ext4 volume only; never open a host Podman directory or QCOW chain."""
    storage.approved(path)
    meta=path.lstat()
    need(meta.st_mode==stat.S_IFREG|0o400 and meta.st_nlink==1 and meta.st_uid==os.getuid()
         and not any(x in str(path) for x in ',\n\r') and meta.st_size%512==0, 'unsafe image store')
    with path.open('rb') as f:
        f.seek(1024);sb=f.read(1024)
    need(len(sb)==1024 and sb[56:58]==b'\x53\xef' and sb[58:60]==b'\x01\x00'
         and sb[120:136]==b'P0IMAGES'.ljust(16,b'\0'), 'expected clean P0IMAGES')
    return ['-drive',f'if=none,id=p0images,format=raw,readonly=on,file={path}',
            '-device','virtio-blk-pci,drive=p0images,serial=p0-images']


def devices(observer, args, public, medium, edge):
    """Only the two closed provider transports; no caller-supplied QEMU arguments."""
    need((medium is None) != (edge is None), 'one provider transport required')
    if medium is not None:
        need(
            observer == TESTS / 'assurance-observer.sh'
            and len(args) == 5
            and args[0] == 'cold-providers'
            and args[1] in ('initial', 'returning')
            and all(re.fullmatch(HEX, k) for k in args[2:]),
            'wrong cold observer',
        )
        phase = args[1]
        initial = phase == 'initial'
        required = {
            'p0-regression': args[2].encode(),
            'p0-ca-db-cut': ':'.join((phase, *DATABASES)).encode(),
            'p0-ca-disruptive': ('provider.openbao:synthetic:' + phase).encode(),
            'p0-ca-bao-observer': (TESTS / 'assurance-bao-coordinated.py').read_bytes(),
        }
        if initial:
            need(sha(public['p0-commission-v1']) == POLICY, 'unexpected commission')
            required.update({'p0-ca-disposable': b'fresh-v1', 'p0-commission-v1': public['p0-commission-v1']})
        meta = os.fstat(medium)
        need(
            required == public
            and meta.st_size == SIZE
            and meta.st_nlink == 0
            and meta.st_uid == os.getuid()
            and meta.st_mode == stat.S_IFREG | 0o600
            and fcntl.fcntl(medium, fcntl.F_GET_SEALS) == (SEALS if initial else FROZEN),
            'unauthorized or unsealed synthetic medium',
        )
        mode = 'off' if initial else 'on'
        return [
            '-drive',
            f'if=none,id=fixture,format=raw,file=/proc/self/fd/{medium},readonly={mode}',
            '-device',
            'virtio-blk-pci,drive=fixture,serial=p0-bao-synthetic',
        ], (medium,)
    link, nic, path = edge
    need(
        observer == TESTS / 'assurance-edge.sh'
        and len(args) == 8
        and args[0] == 'edge-reload'
        and all(re.fullmatch(HEX, v) for v in (*args[1:4], *args[6:]))
        and public
        == {
            'p0-regression': args[1].encode(),
            'p0-ca-disruptive': b'provider.caddy:reload-once',
            'p0-commission-v1': public['p0-commission-v1'],
        }
        and sha(public['p0-commission-v1']) == POLICY,
        'unauthorized domain reload',
    )
    for channel in (link, nic):
        need(
            channel.family == socket.AF_UNIX
            and channel.type == socket.SOCK_STREAM
            and not channel.getsockname()
            and not channel.getpeername(),
            'isolated edge only',
        )
    size = int(args[4])
    need(
        path.resolve(strict=True) == path
        and not any(c in str(path) for c in ',\n\r')
        and path.stat().st_mode == stat.S_IFREG | 0o400
        and 64 <= size <= 4 * SIZE
        and path.stat().st_size == int(args[5]) == size + (-size % 512)
        and sha(path.read_bytes()[:size]) == args[6],
        'invalid revocation medium',
    )
    return [
        '-netdev',
        f'socket,id=isolated,fd={nic.fileno()}',
        '-device',
        'virtio-net-pci,netdev=isolated,mac=52:54:00:70:00:01',
        '-chardev',
        f'socket,id=leaf,fd={link.fileno()}',
        '-device',
        'virtserialport,chardev=leaf,name=net.datamancy.leaf',
        '-drive',
        f'if=virtio,format=raw,readonly=on,file={path}',
    ], (link.fileno(), nic.fileno())


@contextmanager
def volatile_disk():
    """Keep the original shares off persistent storage, even on failure."""
    with ExitStack() as stack:
        fd = os.memfd_create('bao-fixture', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        stack.callback(os.close, fd)
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, SIZE)
        memory = stack.enter_context(mmap.mmap(fd, SIZE))
        memory.madvise(mmap.MADV_DONTDUMP)
        address = ctypes.c_void_p(ctypes.addressof(ctypes.c_char.from_buffer(memory)))
        need(ctypes.CDLL(None).mlock(address, ctypes.c_size_t(SIZE)) == 0, 'cannot lock volatile medium')
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS)
        try:
            yield fd
        finally:
            memory[:] = bytes(SIZE)


def save(path, value):
    private_file(path, record(value))


def private(pool):
    path = Path(tempfile.mkdtemp(dir=pool, prefix='ca43-'))
    if 'system.posix_acl_default' in os.listxattr(path):
        os.removexattr(path, 'system.posix_acl_default')
    path.chmod(0o700)
    sync_directory(pool)
    return path


def quiet(*cmd):
    result = sp.run(cmd, capture_output=True, timeout=1800)
    need(result.returncode == 0, 'offline disk or fixture check failed')
    return result.stdout


def idle(path):
    # lsof can stat unrelated filesystems and cannot see all other users.
    # A Linux write lease excludes even other readers of a 0400 template.
    previous = signal.signal(signal.SIGIO, signal.SIG_IGN)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid(), 'foreign disk')
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            need(os.path.samestat(info, path.lstat()) and
                 fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_WRLCK, 'disk changed or busy')
        finally:
            os.close(fd)
    finally:
        signal.signal(signal.SIGIO, previous)


def stopped(path):
    idle(path)
    before = tuple(retention.owned(path))
    if path.suffix == '.raw':
        fsck(path)
    else:
        quiet('qemu-img', 'check', '-f', 'qcow2', path)
    pin = digest(path)
    need(file_identity(path) == before, 'stopped bytes changed')
    return dict(identity=before, sha256=pin)


def restored(initial, returning):
    keys = {'boot', 'site', 'oracle', *DATABASES}
    need(
        initial.keys() == returning.keys() == keys
        and initial['boot'] != returning['boot']
        and initial == dict(returning, boot=initial['boot'])
        and all(re.fullmatch(HEX, v) for v in (*initial.values(), *returning.values())),
        'inconsistent cold provider witnesses',
    )


class EdgeChannel:
    """Only complete, verified protocol messages can refresh the boot deadline."""
    def __init__(self,link,watch):
        self.link=link;self.watch=watch;self.stage=0

    def remaining(self):
        left=self.watch.until-time.monotonic()
        if left<=0 or self.watch.terminal:raise TimeoutError('edge provisioning stalled')
        return left

    def recv(self,size):
        self.link.settimeout(self.remaining())
        return self.link.recv(size)

    def sendall(self,data):
        need(self.stage==1,'unexpected leaf submission')
        self.stage=2  # Commit before I/O: an uncertain write is never retried.
        self.link.settimeout(self.remaining());self.link.sendall(data)

    def verified(self,stage):
        need((self.stage,stage) in ((0,1),(2,3)),'wrong edge protocol transition')
        self.remaining();self.stage=stage
        self.watch.advance(5,int(sha(b'edge-domain' if stage==1 else b'edge-loaded')[:14],16))
        self.remaining()


class Observation:
    """Only projected, ordered records from this boot. No log replay."""

    def __init__(self, phase, nonce, project, provision=None):
        self.phase, self.nonce = phase, nonce
        self.project, self.provision = project, provision
        self.provision_pending=False
        self.events, self.witness = [], {}
        self.terminal = None
        self.reserved = False

    def __call__(self, line):
        match = re.fullmatch(r'\[ *[0-9]+\.[0-9]+\] p0-cold-observer\[[0-9]+\]: (.*)', line)
        if not match:
            return None
        msg = match[1]
        if re.fullmatch(
            r'P0_CA_WAIT (p0-site-prepare|p0-appliance|p0v3-vm-postgres|p0v3-vm-bao) (active|inactive|activating|failed|other)',
            msg,
        ):
            return msg
        if msg == f'P0_COORD reserved {self.nonce} {self.phase}':
            need(not self.reserved and self.terminal is None and not self.events, 'duplicate reservation')
            self.reserved = True
            return msg
        if msg == f'P0_COORD timeout {self.nonce} {self.phase}':
            need(
                self.reserved and self.phase != 'edge' and not self.events and self.terminal is None,
                'unexpected startup timeout',
            )
            self.terminal = 'startup'
            self.events.append('timeout')
            return 'COORD END startup'
        if msg.startswith('P0_CA_BOOT failed '):
            unit = msg.split(' ', 2)[2]
            allowed = (HERE.parent / 'qualification/full_stack/boot-units.list').read_text().splitlines()
            # A graph service that failed before a controlled operation is
            # different from a lost claim, missing authorization or dirty disk.
            if (
                self.reserved
                and unit in allowed
                and unit.startswith('p0v3-vm-')
                and not self.events
                and self.terminal is None
            ):
                self.terminal = 'startup'
                self.events.append('failed ' + unit)
                return 'COORD END startup'
            self.terminal = 'fenced'
            return 'COORD END fenced'
        if re.fullmatch(r'Canonical observer failed at line [0-9]{1,4}', msg):
            # Request clean shutdown even on a guest integrity failure. It
            # remains a fence, never a functional failure or a receipt.
            self.terminal = 'fenced'
            return 'COORD END fenced'
        if msg.startswith(('P0_COORD ', 'BAOCUT ')) or msg == 'CA controlled observation provider.caddy reload':
            need(self.reserved and self.terminal is None, 'unreserved or duplicate provider completion')
            if msg == f'P0_COORD start {self.nonce} {self.phase}':
                need(not self.events, 'duplicate start')
                self.events.append('start')
                if self.provision:
                    need(self.phase=='edge','unexpected edge provisioning')
                    self.provision_pending=True
            elif msg in (f'P0_COORD {k}' for k in (*PROVIDERS, 'authorized')) or msg.startswith('CA controlled'):
                self.events.append(msg)
            elif msg in (f'P0_COORD {outcome} {self.nonce} {self.phase}' for outcome in ('done', 'failed')):
                self.terminal = msg.split()[1]
                return 'COORD END ' + self.terminal
            else:
                row = re.fullmatch(
                    r'(?:P0_COORD (site|boot|provider\.(?:postgres|mariadb|opensearch))|BAOCUT (oracle)) ([a-f0-9]{64})',
                    msg,
                )
                need(
                    row and self.phase in ('initial', 'returning') and self.events == ['start'],
                    'invalid cold witness',
                )
                key = row[1] or row[2]
                need(key not in self.witness, 'duplicate cold witness')
                self.witness[key] = row[3]
            return msg
        event = self.project(line, integrated=True)
        if event is not None:
            need(
                self.terminal is None and self.phase == 'coordinated' and self.events[:1] == ['start'],
                'unexpected client observation',
            )
            self.events.append(event)
        return event

    def after_start(self,watch):
        if self.provision_pending:
            self.provision_pending=False
            self.provision(watch)

    def check(self, evidence):
        need(not self.provision_pending,'missing edge provisioning')
        need(
            self.terminal in ('done', 'failed', 'startup') and evidence == 'COORD END ' + self.terminal,
            'missing or fenced completion',
        )
        if self.terminal == 'startup':
            return False
        if self.terminal == 'failed':
            need(self.phase == 'coordinated' and self.events[:1] == ['start'], 'not a client run')
            failed = {e.split()[1] for e in self.events if e.startswith('P0_CA_CASE ') and e.endswith(' failed')}
            need(failed and 'provider.keycloak-auth-gateway' not in failed, 'not a functional failure')
            # The protocol emits gateway and clone witnesses only on success.
            expected = ['start']
            current = None
            for event in services_events():
                if event.endswith(' running'):
                    current = event.split()[1]
                if current in failed and not event.endswith(' running') and event != 'CA Android template ready':
                    if event == f'P0_CA_CASE {current} passed':
                        expected.append(f'P0_CA_CASE {current} failed')
                else:
                    expected.append(event)
            need(self.events == expected, 'incomplete or contradictory application failure')
            return False
        expected = ['start']
        if self.phase == 'coordinated':
            expected.extend(
                [*services_events(), 'P0_CA_RESULT complete', *('P0_COORD ' + key for key in PROVIDERS)]
            )
        elif self.phase == 'edge':
            expected.extend(['P0_COORD authorized', 'CA controlled observation provider.caddy reload'])
        else:
            need(list(self.witness) == ['site', 'boot', *DATABASES, 'oracle'], 'incomplete cold witnesses')
        need(self.events == expected, 'provider stream out of order')
        return True


def claims(source):
    return {name.decode('ascii') for name in retention.listing(source, '/ca-claims')}


def check_overlay(work, disk, baseline):
    development_site(work, disk, baseline)
    before = file_identity(disk)
    mount = work / 'view'
    mount.touch(mode=0o600, exist_ok=False)
    with sp.Popen(
        [
            'qemu-storage-daemon',
            '--blockdev',
            f'driver=file,node-name=file,filename={disk},read-only=on',
            '--blockdev',
            'driver=qcow2,node-name=site,file=file,read-only=on',
            '--export',
            f'type=fuse,id=dev,node-name=site,mountpoint={mount},writable=off,allow-other=off',
        ],
        stdin=sp.DEVNULL,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    ) as daemon:
        try:
            deadline = time.monotonic() + 10
            while mount.stat().st_size != baseline.stat().st_size:
                need(daemon.poll() is None and time.monotonic() < deadline, 'cannot verify stopped sibling site')
                time.sleep(0.05)
            fsck(mount)
            need(site_disk_uuid(mount) == site_disk_uuid(baseline), 'different returning site')
            result = claims(mount)
        finally:
            daemon.terminate()
            daemon.wait(30)
    need(mount.stat().st_size == 0 and file_identity(disk) == before, 'returning view changed')
    mount.unlink()
    return result


class DeviceFailure(Exception):
    """Functional refusal only, raised after Services shutdown has been witnessed."""


class Campaign:
    def __init__(self, args):
        self.args = args
        self.artifacts = {}
        self.evidence = {}
        self.layout = {
            p: file_identity(p)[:2]
            for p in (*storage.pools(args), args.store, args.work_store, args.lock)
        }
        self.launch = runpy.run_path(str(HERE / 'test-assurance-ovmf.py'))
        self.sib = runpy.run_path(str(HERE / 'test-sibling-ovmf.py'))
        for template in (args.services, args.domain, args.workplace):
            idle(template)
            standalone_image(template)
        need(
            args.baseline.name == 'site.raw' and args.baseline.stat().st_size == DISK << 20,
            'private baseline required',
        )
        idle(args.baseline)
        need(sha(private_read(args.policy)) == POLICY, 'wrong commissioning decision')
        from qbt_notice import saved

        need(saved(), 'missing qBittorrent notice acknowledgement')
        self.files = {
            k: getattr(args, k)
            for k in ('services', 'domain', 'workplace', 'baseline', 'android', 'policy', 'crl', 'chain')
        }
        if getattr(args,'image_store',None) is not None:
            image_drive(args.image_store)
            self.files['image_store']=args.image_store
            receipt=args.image_store.with_suffix('.json')
            storage.approved(receipt)
            self.files['image_receipt']=receipt
        need(
            all(stat.S_ISREG(p.lstat().st_mode) for p in self.files.values())
            and not args.android.stat().st_mode & 0o222
            and 0 < args.chain.stat().st_size <= 32768,
            'regular inputs, public chain and read-only Android medium required',
        )
        with tempfile.TemporaryDirectory() as tmp:
            checked_snapshot(Path(tmp), args.chain.read_bytes(), args.crl, profile='sso')
        self.pins = {k: file_identity(p) for k, p in self.files.items()}
        self.inputs = {k: digest(p) for k, p in self.files.items()}
        self.generation=None
        if 'image_store' in self.files:
            self.generation=image_generation(private_read(self.files['image_receipt']),self.inputs,args.bundle/'units')
        need(
            len({v[:2] for v in self.pins.values()}) == len(self.files) and self.inputs['policy'] == POLICY,
            'distinct inputs and disposable commissioning policy required',
        )
        need(self.launch['android_digest'](args.android) == self.inputs['android'], 'Android medium changed')
        from assurance import projection
        from policy import verify

        need(
            verify(args.domain_bundle) == 'sso' and not (args.bundle / 'domain.json').exists(),
            'wrong domain profile',
        )
        edge_closure(args.domain_bundle / 'units')
        self.plans = [projection(path) for path in (args.bundle, args.domain_bundle)]
        need(self.plans[0]['functional'] == self.plans[1]['functional'], 'incompatible domain inventory')
        self.plan_pins = [sha((json.dumps(p, sort_keys=True) + '\n').encode()) for p in self.plans]
        self.groups = lanes(self.plans[0]['functional'])
        self.runner = runner_digest()
        self.contract = dict(
            mode='coordinated-development',
            acceptance=False,
            inputs=self.inputs,
            runner=self.runner,
            identities=self.pins,
            volumes={str(k): v for k, v in self.layout.items()},
            order=list(ORDER),
            lanes=self.groups,
            plans=self.plan_pins,
            cpus=dict(clients=SERVICES_CPUS, recovery=SERVICES_CPUS, sibling=6, workplace=4, edge=6),
            commissioningSeconds=COMMISSION_SECONDS,
            retireFailedClients=args.retire_failed_clients,
            storage=storage.admit(args, DISK),
            permissions=[
                'replace-memcached',
                'replace-valkey',
                'database-cut',
                'synthetic-threshold',
                'returning-matrix-device-restore',
                'commissioned-edge-reload',
            ],
            paths={k: str(v) for k, v in vars(args).items() if isinstance(v, Path)},
        )
        if self.generation is not None:self.contract['software']=self.generation
        self.nonce = secrets.token_hex(32)

    def evidence_file(self, path, value):
        save(path, value)
        self.evidence[path] = sha(record(value))

    def check(self):
        from assurance import projection
        from qbt_notice import saved
        from policy import verify

        storage.placement(self.args)
        if 'image_receipt' in self.files:storage.approved(self.files['image_receipt'])
        storage.layout(self.args)
        need(saved() and verify(self.args.domain_bundle) == 'sso', 'commissioning decision changed')
        edge_closure(self.args.domain_bundle / 'units')
        need(
            all(p.resolve(strict=True) == p and file_identity(p)[:2] == i for p, i in self.layout.items()),
            'changed lock, custody or volume',
        )
        need(
            self.runner == runner_digest()
            and self.plans == [projection(p) for p in (self.args.bundle, self.args.domain_bundle)],
            'runner or plan changed',
        )
        for k, p in self.files.items():
            need(p.resolve(strict=True) == p and file_identity(p) == self.pins[k], 'campaign input changed')
        for p, expected in self.artifacts.items():
            need(retention.owned(p) == expected, 'stopped campaign artifact changed')
        need(all(sha(private_read(p)) == pin for p, pin in self.evidence.items()), 'campaign witness changed')

    def retain(self, work, ok, pins):
        # Never enroll a fenced attempt. Unresolved and recovery failures are
        # holds, not candidates for the ordinary failure retirement path.
        if not ok and work.name != 'clients':
            return
        if not ok:
            failed = json.loads(private_read(work / 'coordinated.shutdown'))
            if failed['terminal'] != 'failed':
                return
        self.check()
        retention.custody(self.args, work)
        disks = retention.generation(self.args, work, ok)
        if work.name in ('clients', 'edge'):
            (raw,) = [p for p in disks if p.suffix == '.raw']
            if not retention.settled(raw):
                return
        evidence = {p: h for p, h in pins.items() if p.parent == work}
        evidence[work.parent / 'contract.json'] = json.loads(private_read(work / 'intent.json'))['contract']
        evidence.update({p: h for p, h in self.evidence.items() if p.parent == work})
        for pattern in ('*.serial.log', '*.console.log', '*.command.json', '*.mem'):
            for p in work.glob(pattern):
                evidence[p] = digest(p)
        row = retention.register(self.args, work, ok, evidence, disks)
        if not ok and self.args.retire_failed_clients and not os.path.lexists(work / 'hold'):
            retention.verify(row, self.args.archive, self.args.lock)
            retention.retire(row)
        else:
            self.artifacts.update({p: list(cut['identity']) for p, cut in disks.items()})

    def fresh(self, work, pool):
        admit(pool, elastic=True)
        root = private(pool)
        path = root / 'site.raw'
        with path.open('xb') as disk:
            disk.truncate(DISK << 20)
        quiet(
            'mke2fs',
            '-q',
            '-F',
            '-t',
            'ext4',
            '-L',
            'P0SITE',
            '-E',
            'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0',
            path,
        )
        fsck(path)
        uid = site_disk_uuid(path)
        binding = provision_recovery(self.args.store, root, uid)
        self.evidence_file(work / 'site.json', dict(path=str(path), uuid=uid, binding=binding))
        return path, uid, binding

    def observe(self, work, site, phase, public, *, medium=None, edge=None, provision=None):
        clients = phase == 'coordinated'
        domain = phase == 'edge'
        target = self.args.domain if domain else self.args.services
        common = (self.nonce, self.runner, self.plan_pins[int(domain)])
        args = (
            ('edge-reload', *common, *edge[1])
            if domain
            else ('journey' if clients else 'cold-providers', phase, *common)
        )
        observer = TESTS / ('assurance-edge.sh' if domain else 'assurance-observer.sh')
        seconds = COMMISSION_SECONDS + 88500 if clients else 5500 if domain else COMMISSION_SECONDS + 1200
        public = dict(public, **{'p0-regression': self.nonce.encode()})
        projection = Observation(phase, self.nonce, self.launch['project'], provision)
        uid = site_disk_uuid(site)
        os_drive(work, target, 'restart' if phase == 'returning' else 'install')
        system = work / 'os-disk/system.qcow2'
        identities = [retention.owned(p)[:2] for p in (site, system)]
        self.evidence_file(
            work / (phase + '.intent'),
            dict(nonce=self.nonce, site=uid, phase=phase, observer=digest(observer), identities=identities),
        )
        self.check()
        host, peer = socket.socketpair()
        from flight import capture
        with host, peer, capture(work,phase,self.nonce) as diagnostics:
            mem = Controller(8, work / (phase + '.mem'), work / (phase + '.sock'), host, lambda: None)
            proof = boot(
                work,
                target,
                site,
                phase,
                'COORD END ',
                'services',
                observer=observer,
                observer_args=args,
                memory_mib=None,
                cpus=6 if domain else SERVICES_CPUS,
                elastic=(mem, peer, guest_args),
                boot_seconds=seconds + 200,
                observer_seconds=seconds,
                shutdown_seconds=600,
                independent=True,
                serial_project=projection,
                flight_peer=diagnostics,
                import_credentials=tuple(public),
                public_credentials=public,
                os_phase='restart',
                android_image=self.args.android if clients else None,
                cold_fixture=medium,
                image_store=None if domain or not self.files.get('image_store') else
                    (self.files['image_store'],self.generation['table']),
                domain_edge=edge[0] if domain else None,
            )
        os_drive(work, target, 'restart')
        need(identities == [retention.owned(p)[:2] for p in (site, system)], 'replaced boot disk')
        disks = dict(site=stopped(site), os=stopped(system))
        need(
            site_disk_uuid(site) == uid and digest(target) == self.inputs['domain' if domain else 'services'],
            'boot input changed',
        )
        self.evidence_file(
            work / (phase + '.shutdown'),
            dict(
                nonce=self.nonce,
                phase=phase,
                terminal=projection.terminal,
                disks=disks,
                events=projection.events,
                witness=projection.witness,
            ),
        )
        self.check()
        return projection.check(proof), projection.witness, disks['site']

    def clients(self, work):
        site, uid, _ = self.fresh(work, self.args.ssd)
        public = {
            'p0-commission-v1': private_read(self.args.policy),
            'p0-ca-disposable': b'fresh-v1',
            'p0-ca-journey': b'integrated',
            'p0-ca-mode': b'sso',
            'p0-rtc-lan-v1': b'v1 02:00:00:52:54:02 172.31.251.2/30\n',
            'p0-ca-replace-memcached': b'provider.memcached',
            'p0-ca-replace-valkey': b'provider.valkey',
        }
        ok, _, cut = self.observe(work, site, 'coordinated', public)
        need(digest(self.args.android) == self.inputs['android'], 'changed Android medium')
        if ok:
            self.check()
            need(retention.custody(self.args, work) == uid, 'changed client binding')
            need(retention.settled(site) and stopped(site) == cut and site_disk_uuid(site) == uid,
                 'changed or unresolved client site')
            self.artifacts[site] = list(cut['identity'])
        return ok

    def recovery(self, work):
        site, uid, binding = self.fresh(work, self.args.recovery_ssd)

        def authority(phase):
            return {
                'p0-ca-disruptive': ('provider.openbao:synthetic:' + phase).encode(),
                'p0-ca-db-cut': ':'.join((phase, *DATABASES)).encode(),
                'p0-ca-bao-observer': (TESTS / 'assurance-bao-coordinated.py').read_bytes(),
            }

        public = authority('initial') | {
            'p0-ca-disposable': b'fresh-v1',
            'p0-commission-v1': private_read(self.args.policy),
        }
        with volatile_disk() as fd:
            ok, first, source = self.observe(work, site, 'initial', public, medium=fd)
            if not ok:
                return False
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, FROZEN)
            cut = source['identity'], source['sha256']
            target, identity, pin = cold_copy(
                work, site, None, expected_cut=cut, recovery=(self.args.store, binding), compress=True,
                advance=lambda step:self.trace(1,3+step)
            )
            need(
                (identity, pin) == cut
                and target == work / 'restored.raw'
                and not site.samefile(target)
                and site_disk_uuid(target) == uid,
                'wrong restored site',
            )
            self.check()
            self.artifacts[site] = list(source['identity'])
            self.artifacts[work / 'site.age'] = retention.owned(work / 'site.age')
            self.evidence_file(
                work / 'cut.json',
                dict(
                    nonce=self.nonce,
                    source=source,
                    target=file_identity(target),
                    uuid=uid,
                    archive=digest(work / 'site.age'),
                    software=self.generation,
                ),
            )
            ok, second, _ = self.observe(work, target, 'returning', authority('returning'), medium=fd)
            if not ok:
                return False
            restored(first, second)
            need(stopped(site) == source, 'source changed during independent recovery')
        return True

    def sibling(self, work):
        from workplace_plan import RW_MATRIX, sibling_site

        args = self.args
        admit(work, elastic=True)
        require_ssd(args.workplace_ssd, separate_from=args.ssd)
        need(shutil.disk_usage(args.workplace_ssd).free >= 110 << 30, 'insufficient Workplace reserve')
        public = {
            'p0-commission-v1': private_read(args.policy),
            'p0-ca-sibling': b'workplace.matrix:returning-device-restore-once',
            'p0-ca-disruptive': b'workplace.matrix.returning-device-restore',
        }
        need(sibling_site(RW_MATRIX, public), 'invalid returning authorization')
        baseline = args.baseline
        expected = {
            k + '.' + ext
            for k in ('prometheus.query-window', 'node-exporter.scrape-exporter')
            for ext in ('actors', 'reads')
        }
        idle(baseline)
        fsck(baseline)
        need(
            claims(baseline) == expected
            and quiet('debugfs', '-R', 'cat /commission.policy', baseline) == public['p0-commission-v1'],
            'not the private returning baseline',
        )
        site = work / 'site.qcow2'
        quiet('qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', baseline, site)
        site.chmod(0o600)
        need(check_overlay(work, site, baseline) == expected, 'unexpected initial site overlay')
        os_drive(work, args.services, 'install')
        root = private(args.workplace_ssd)
        seen = []
        with chdir(root):
            quiet(
                'openssl',
                'req',
                '-new',
                '-x509',
                '-newkey',
                'ed25519',
                '-nodes',
                '-days',
                '1',
                '-subj',
                '/CN=disposable.invalid',
                '-keyout',
                os.devnull,
                '-out',
                'peer.pem',
            )
            self.sib['diagnostic'].seed(peer_ca=Path('peer.pem'), sibling=True, sibling_app='matrix')
            uid = site_disk_uuid(root / 'work.raw')
            binding = provision_recovery(args.work_store, root, uid)
            self.evidence_file(work / 'workplace.json', dict(path=str(root), uuid=uid, binding=binding))
            shutil.copyfile(FIRMWARE / 'OVMF_VARS_4M.fd', 'vars.fd')
            payload = root / 'grants.tar'
            files = ['known', 'caowner', 'caowner-cert.pub']
            quiet('tar', '-cf', payload, *files)
            for name in files:
                Path(name).unlink()
            self.evidence_file(
                work / 'peer.intent',
                dict(
                    nonce=self.nonce,
                    phase='peer',
                    site=site_disk_uuid(baseline),
                    observer=digest(TESTS / 'sibling-observer.sh'),
                    payload=digest(payload),
                ),
            )
            self.check()
            left, right = socket.socketpair()
            with left, right:

                from contextlib import contextmanager
                @contextmanager
                def recorder(phase):
                    from flight import capture
                    with capture(work,phase,self.nonce) as port:
                        yield port
                    # diagnostic.boot requires clean QEMU exit and e2fsck.
                    self.evidence_file(work/(phase+'.shutdown'),dict(
                        nonce=self.nonce,phase=phase,terminal='done'))

                import queue
                cold_proofs=queue.SimpleQueue()
                def advance(step):
                    cold_proofs.put((step,time.monotonic()))
                    self.trace(2,3+step)

                def services(observe):
                    def project(line):
                        line = line.removesuffix('\r')
                        value = line if line == 'P0_COORD start ' + self.nonce + ' sibling' else observe(line)
                        if value:
                            seen.append(value)
                        return value

                    project.cold_proofs=cold_proofs
                    host, peer = socket.socketpair()
                    from flight import capture
                    with host, peer, capture(work,'peer',self.nonce) as diagnostics:
                        mem = Controller(8, work / 'peer.mem', work / 'peer.sock', host, lambda: None)
                        result = boot(
                            work,
                            args.services,
                            site,
                            'peer',
                            'P0-SIBLING ',
                            'services',
                            observer=TESTS / 'sibling-observer.sh',
                            observer_args=(digest(payload), RW_MATRIX, self.nonce, self.runner, self.plan_pins[0]),
                            memory_mib=None,
                            cpus=6,
                            elastic=(mem, peer, guest_args),
                            boot_seconds=4270,
                            observer_seconds=4200,
                            shutdown_seconds=600,
                            independent=True,
                            observer_uart=True,
                            serial_project=project,
                            flight_peer=diagnostics,
                            import_credentials=tuple(public),
                            public_credentials=public,
                            os_phase='restart',
                            site_format='qcow2',
                            development_backing=baseline,
                            sibling=left,
                            check_payload=payload,
                        )
                    if seen[:1] == ['P0_COORD start ' + self.nonce + ' sibling'] and result in (
                        'P0-SIBLING failed create',
                        'P0-SIBLING failed start',
                        'P0-SIBLING failed browser',
                    ):
                        raise DeviceFailure()
                    need(result == 'P0-SIBLING passed', 'device witness incomplete')

                try:
                    self.sib['returning_device'](
                        args.workplace, right, services, recovery=(args.work_store, binding), recorder=recorder, advance=advance
                    )
                    ok = True
                except DeviceFailure:
                    # The Workplace shutdown, memory and fsck checks run in
                    # diagnostic.boot's finally. Any of their errors supersedes this one.
                    ok = False
        current = check_overlay(work, site, baseline)
        if ok:
            need(
                seen == ['P0_COORD start ' + self.nonce + ' sibling', 'P0-RESTORE parked', 'P0-SIBLING passed']
                and current == expected | {'returning-matrix-restore.verified'},
                'missing restored device',
            )
        else:
            need(
                expected <= current <= expected | {'returning-matrix-restore.inflight'},
                'unexpected failed sibling state',
            )
            need(
                len(seen) >= 2
                and seen[1] in ('P0-SIBLING failed create', 'P0-SIBLING failed start', 'P0-SIBLING failed browser')
                and all(re.fullmatch(r'P0-SIBLING failed line-[1-9][0-9]{0,2}', event) for event in seen[2:]),
                'contradictory device failure',
            )
        need(
            digest(baseline) == self.inputs['baseline'] and digest(args.workplace) == self.inputs['workplace'],
            'changed sibling input',
        )
        os_drive(work, args.services, 'restart')
        workplace = {'original': stopped(root / 'work.raw'), 'installedOS': stopped(root / 'os-disk/system.qcow2')}
        if ok or (root / 'restored.raw').exists():
            workplace.update(
                restored=stopped(root / 'restored.raw'),
                restoredOS=stopped(root / 'restored-os/os-disk/system.qcow2'),
            )
        self.evidence_file(
            work / 'peer.shutdown',
            dict(
                nonce=self.nonce,
                phase='peer',
                terminal='done' if ok else 'failed',
                events=seen,
                site=stopped(site),
                os=stopped(work / 'os-disk/system.qcow2'),
                workplace=workplace,
            ),
        )
        return ok

    def edge(self, work):
        from certificates import verified_leaf
        from leaf_link import exchange, provision

        chain, key, _ = verified_leaf(profile='sso')
        del key
        need(sha(chain) == self.inputs['chain'], 'unreviewed domain lineage')
        checked_snapshot(work, chain, self.args.crl, profile='sso')
        raw = read_crl(work / 'issuer-crl.der')
        need(sha(raw) == self.inputs['crl'], 'changed revocation list')
        certs = re.findall('-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', chain.decode('ascii'), re.S)
        normalized = ''.join(ssl.DER_cert_to_PEM_cert(ssl.PEM_cert_to_DER_cert(c)) for c in certs)
        medium = work / 'crl.raw'
        private_file(medium, raw + bytes(-len(raw) % 512))
        medium.chmod(0o400)
        public = {
            'p0-ca-disruptive': b'provider.caddy:reload-once',
            'p0-commission-v1': private_read(self.args.policy),
        }
        site, _, _ = self.fresh(work, self.args.archive)
        leaf, link = socket.socketpair()
        unused, nic = socket.socketpair()
        with leaf, link, unused, nic:
            def send(watch):
                channel=EdgeChannel(leaf,watch)
                exchange(channel,b'DOMAIN1');channel.verified(1)
                current, secret, _ = verified_leaf(profile='sso')
                need(current == chain, 'changed commissioned chain')
                provision(channel,current,secret);channel.verified(3)

            extra = (str(len(raw)), str(medium.stat().st_size), sha(raw), sha(normalized.encode()))
            ok, _, _ = self.observe(work, site, 'edge', public, edge=((link, nic, medium), extra), provision=send)
        return ok


def supervise(campaign, output, approved):
    """Only an explicitly observed functional failure can yield a partial result."""
    contract = campaign.contract
    need(sha(record(contract)) == approved, 'review the exact development contract')
    output.mkdir(mode=0o700, exist_ok=False)
    output.chmod(0o700)
    if 'system.posix_acl_default' in os.listxattr(output):
        os.removexattr(output, 'system.posix_acl_default')
    nonce = campaign.nonce
    save(output / 'contract.json', dict(nonce=nonce, contract=contract))
    original = sha(record(dict(nonce=nonce, contract=contract)))
    campaign.evidence[output / 'contract.json'] = original
    from flight import campaign_capture
    with storage.iteration(campaign, output, original), campaign_capture(output,nonce) as trace:
        campaign.trace=trace
        return execute_lanes(campaign,output,approved,original)


def execute_lanes(campaign,output,approved,original):
    contract=campaign.contract;nonce=campaign.nonce
    pins = {}
    results = {}
    for number,name in enumerate(ORDER):
        campaign.trace(number,0)
        campaign.check()
        need(
            digest(output / 'contract.json') == original and sha(record(contract)) == approved, 'modified contract'
        )
        storage.admit(campaign.args, DISK, name)
        work = output / name
        work.mkdir(mode=0o700)
        intent = dict(nonce=nonce, lane=name, contract=original)
        save(work / 'intent.json', intent)
        campaign.evidence[work / 'intent.json'] = sha(record(intent))
        try:
            ok = getattr(campaign, name)(work)
        except (TimeoutError, sp.TimeoutExpired):
            save(work / 'timeout.json', intent)
            raise
        campaign.check()
        need(type(ok) is bool and private_read(work / 'intent.json') == record(intent), 'changed lane intent')
        for p, h in campaign.evidence.items():
            if p.parent == work:
                pins[p] = h
        names = {
            'clients': ['coordinated'],
            'recovery': ['initial', 'returning'],
            'sibling': ['peer'],
            'edge': ['edge'],
        }[name]
        if name == 'recovery' and not ok and not os.path.lexists(work / 'returning.intent'):
            names = ['initial']
        for key in names:
            path = work / (key + '.shutdown')
            data = private_read(path)
            shutdown = json.loads(data)
            expected = ('done',) if ok or (key == 'initial' and len(names) == 2) else ('failed', 'startup')
            need(
                shutdown['nonce'] == nonce and shutdown['phase'] == key and shutdown['terminal'] in expected,
                'foreign or contradictory shutdown',
            )
            pins[path] = sha(data)
        if name=='recovery' and ok and 'software' in contract:
            cut=work/'cut.json'
            need(campaign.evidence[cut]==sha(private_read(cut)), 'software cut changed')
            pins[cut]=campaign.evidence[cut]
        # A missing recorder is not a functional failure. Pin available
        # diagnostics separately, so replay cannot accept a substituted stream.
        recordings={}
        for phase in (names+['workplace-install','workplace-restart'] if name=='sibling' else names):
            for suffix in ('.flight.summary','.flight.jsonl.gz'):
                path=work/(phase+suffix)
                try:
                    if stat.S_ISREG(path.lstat().st_mode):recordings[path.name]=digest(path)
                except OSError:pass
        results[name] = dict(
            **intent,
            recordings=recordings,
            passed=campaign.groups[name] if ok else [],
            evidence={p.name: h for p, h in pins.items() if p.parent == work},
        )
        save(work / 'result.json', results[name])
        pins[work / 'result.json'] = sha(record(results[name]))
        campaign.evidence[work / 'result.json'] = pins[work / 'result.json']
        pins[work / 'intent.json'] = digest(work / 'intent.json')
        need(
            digest(output / 'contract.json') == original and all(digest(p) == h for p, h in pins.items()),
            'campaign evidence changed',
        )
        campaign.trace(number,1 if ok else 2)
        campaign.retain(work, ok, pins)
        campaign.trace(number,3)
    campaign.check()
    need(
        digest(output / 'contract.json') == original and all(digest(p) == h for p, h in pins.items()),
        'final proof changed',
    )
    total = sum(len(row['passed']) for row in results.values())
    complete = total == 43
    save(
        output / ('report.json' if complete else 'partial.json'),
        dict(
            nonce=nonce,
            results=results,
            total=total,
            mode='coordinated-development' if complete else 'diagnostic-only',
            acceptance=False,
        ),
    )
    return complete


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in (
        'services',
        'domain',
        'workplace',
        'baseline',
        'android',
        'policy',
        'crl',
        'chain',
        'bundle',
        'domain-bundle',
        'ssd',
        'workplace-ssd',
        'recovery-ssd',
        'archive',
        'store',
        'work-store',
        'lock',
        'output',
    ):
        parser.add_argument('--' + flag, required=True, type=Path)
    parser.add_argument(
        '--retire-failed-clients',
        action='store_true',
        help='include verified, settled client failure disk retirement in the reviewed contract',
    )
    parser.add_argument('--image-store',type=Path,help='immutable P0IMAGES for client and cold-provider boots')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan', action='store_true')
    mode.add_argument('--authorize-development', metavar='REVIEWED_PLAN_SHA256')
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    need(
        os.getuid() != 0 and __debug__ and not os.environ.get('SSLKEYLOGFILE'), 'private non-root operator required'
    )
    storage.placement(args)
    for path in (v for v in vars(args).values() if isinstance(v, Path)):
        need(
            path.is_absolute() and path.resolve() == path and not any(c in str(path) for c in ',\r\n'),
            'canonical input required',
        )
    need(
        args.output.parent == args.archive
        and args.output.name not in (retention.INDEX, storage.INDEX)
        and not os.path.lexists(args.output),
        'new campaign directory on archive volume required',
    )
    need(len(os.fsencode(args.output / 'clients/coordinated.sock')) < 108, 'campaign path too long for QMP')
    for tool in (
        'qemu-img',
        'qemu-system-x86_64',
        'qemu-storage-daemon',
        'mke2fs',
        'zstd',
        'age',
        'age-keygen',
    ):
        need(shutil.which(tool), 'missing campaign tool: ' + tool)
    pools = storage.pools(args)
    inputs = (
        args.services,
        args.domain,
        args.workplace,
        args.android,
        args.policy,
        args.crl,
        args.chain,
        args.baseline,
        args.bundle,
        args.domain_bundle,
    ) + ((args.image_store,) if args.image_store is not None else ())
    need(
        not any(p.is_relative_to(pool) for p in inputs for pool in pools), 'dedicated pools must exclude all inputs'
    )
    with retention.storage_lock(args.lock):
        for pool in pools:
            retention.private(pool)
        storage.admit(args, DISK)
        storage.history(args.archive)
        for store in (args.store, args.work_store):
            recovery_store(store, args.archive, args.ssd)
            recovery_store(store, args.workplace_ssd, args.recovery_ssd)
        recovery_store(args.store, args.work_store)
        campaign = Campaign(args)
        if args.plan:
            print(json.dumps(campaign.contract, sort_keys=True, indent=2))
            print('development plan:', sha(record(campaign.contract)))
            return 0
        return 0 if supervise(campaign, args.output, args.authorize_development) else 1


if __name__ == '__main__':
    sys.exit(main())
