"""Disposable OVMF test transport. Never installed in the appliance."""
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import select
import selectors
import shlex
import shutil
import socket
import subprocess
import sys
import time

FIRMWARE = Path('/usr/share/OVMF')


def need(condition, error):
    if not condition:
        raise RuntimeError(error)


# Large media scans can outlast a boot. Keep them independent of the guest
# watchdog and never accept EOF, I/O activity or a repeated count as proof.
_HASH_WORKER = '''import hashlib, os, sys
h=hashlib.sha256(); total=0; reported=0
with open(sys.argv[1],'rb',buffering=0) as f:
    size=os.fstat(f.fileno()).st_size
    while block:=f.read(4<<20):
        h.update(block);total+=len(block)
        if total-reported>=16<<20:
            print(total,flush=True);reported=total
    if total!=size or os.fstat(f.fileno()).st_size!=size:sys.exit(1)
print('done',total,h.hexdigest(),flush=True)
'''


def _scan(proc,stall=600,advance=None):
    deadline=time.monotonic()+stall;pending=b'';high=0;result=None
    while True:
        left=deadline-time.monotonic()
        if left<=0 or not select.select([proc.stdout],[],[],left)[0]:
            raise TimeoutError('media digest stalled')
        chunk=os.read(proc.stdout.fileno(),256);now=time.monotonic()
        if now>=deadline:raise TimeoutError('late media digest')
        if not chunk:break
        *rows,pending=(pending+chunk).split(b'\n')
        need(len(pending)<=90,'invalid digest frame')
        for row in rows:
            need(result is None,'data after media digest')
            if row.isdigit():
                total=int(row);need(high+(16<<20)<=total<high+(20<<20),'invalid digest progress')
                if advance and total>>26>high>>26:advance(total>>26)
                high=total;deadline=now+stall
            else:
                match=re.fullmatch(rb'done ([0-9]{1,19}) ([a-f0-9]{64})',row)
                need(match and high<=int(match[1])<high+(16<<20),'invalid media digest')
                result=match[2].decode('ascii')
    need(not pending and result and proc.wait(timeout=max(0,deadline-time.monotonic()))==0
         and time.monotonic()<deadline,'incomplete media digest')
    return result


def digest(path,*,advance=None):
    with subprocess.Popen([sys.executable,'-IB','-c',_HASH_WORKER,path],stdin=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,stdout=subprocess.PIPE,bufsize=0) as proc:
        try:return _scan(proc,advance=advance)
        except BaseException:
            proc.kill();raise


def call(args, *, failure=None, capture=False, timeout=120):
    args = list(map(str, args))
    print('+', shlex.join(args), flush=True)
    result = subprocess.run(args, capture_output=capture or failure is not None, text=True, timeout=timeout)
    if failure is None:
        result.check_returncode()
    else:
        need(result.returncode != 0 and failure in result.stderr, 'command did not fail for expected reason')
        print(result.stderr.strip(), flush=True)
    return result.stdout


def powerdown(path, *, deadline=None):
    _qmp(path, {'execute':'system_powerdown'}, deadline)


def attach_offline_os(path):
    # Attach only after the helper has booted, never give firmware or the
    # initramfs two disks with identical partition UUIDs and root labels.
    _qmp(path, {'execute':'device_add','arguments':{'driver':'scsi-hd','bus':'maintenance.0',
               'drive':'offline','serial':'p0-offline-os'}},time.monotonic()+5)


def _qmp(path, operation, deadline):
    with socket.socket(socket.AF_UNIX) as conn:
        def check_deadline():
            if deadline is not None:
                remaining = deadline - time.monotonic()
                need(remaining > 0, 'QMP timed out')
                conn.settimeout(min(4, remaining))

        conn.settimeout(4)
        check_deadline()
        conn.connect(str(path))
        with conn.makefile('rwb') as wire:
            pending = b''

            def receive():
                nonlocal pending
                if deadline is None:
                    return wire.readline()
                check_deadline()
                while b'\n' not in pending:
                    check_deadline()
                    block = wire.read1(4096)
                    need(block and len(pending) + len(block) <= 65536, 'invalid QMP framing')
                    pending += block
                line, pending = pending.split(b'\n', 1)
                return line

            receive()
            for request in ({'execute':'qmp_capabilities'},operation):
                check_deadline()
                command=request['execute']
                wire.write(json.dumps(request).encode() + b'\n')
                wire.flush()
                while True:
                    reply = json.loads(receive())
                    need('error' not in reply, f'QMP {command} failed')
                    if 'return' in reply:
                        break


def diagnostics(phase, observer, seconds=60, observe_mount=False, *, observer_args=(),
                independent=False, public_credentials=None, import_credentials=(), observer_uart=False,
                hold_prepare=False, flight=False):
    arguments = (phase, *map(str, observer_args))
    need(all(re.fullmatch(r'[a-zA-Z0-9_-]+', arg) for arg in arguments), 'invalid observer argument')
    public_credentials = public_credentials or {}
    # Only public, disposable test data may be encoded into QEMU argv/SMBIOS.
    need(all(re.fullmatch(r'p0-[a-z0-9-]+', key) and key not in ('p0-cold-script', 'p0-cold-body')
             for key in (*public_credentials, *import_credentials)), 'invalid test credential name')
    imports = ''.join(f'ImportCredential={key}\n' for key in import_credentials)
    if independent:
        ordering = 'Wants=var-lib-p0.mount\nAfter=var-lib-p0.mount'
    elif observe_mount:
        ordering = 'Requires=var-lib-p0.mount\nAfter=var-lib-p0.mount p0-site-prepare.service'
    else:
        ordering = 'Requires=p0-appliance.service\nAfter=p0-appliance.service'
    outputs = ('Environment=P0_OBSERVER_UART=1\nStandardOutput=null\nStandardError=null'
               if observer_uart else 'StandardOutput=journal+console\nStandardError=journal+console')
    if flight:
        # Only coordinated observers have an independent host inactivity guard.
        outputs += '\nEnvironment=P0_ACTIVITY_FD=' + ('3' if observer_uart else '1')
        seconds = 'infinity'
    unit = f'''[Unit]
Description=Disposable guest observer
ConditionPathExists=!/etc/initrd-release
{ordering}
[Service]
Type=oneshot
LoadCredential=p0-cold-script
{imports}ExecStart=/bin/bash %d/p0-cold-script {' '.join(arguments)}
SyslogIdentifier=p0-cold-observer
{outputs}
TimeoutStartSec={seconds}
'''
    values = {'systemd.extra-unit.p0-cold-observe.service': unit.encode(),
              'systemd.unit-dropin.multi-user.target': b'[Unit]\nWants=p0-cold-observe.service\n',
              'p0-cold-script': observer.read_bytes(), **public_credentials}
    if flight:
        # The elastic memory agent owns the sole site preparation drop-in.
        values['systemd.extra-unit.p0-flight.service'] = b'''[Unit]
Description=Private development diagnostics
DefaultDependencies=no
ConditionPathExists=!/etc/initrd-release
After=systemd-journald.service local-fs.target
Before=p0-site-prepare.service shutdown.target
Conflicts=shutdown.target
[Service]
# The recorder owns journalctl; do not kill the reader before the final drain.
KillMode=mixed
CPUAccounting=yes
MemoryAccounting=yes
IOAccounting=yes
ExecStart=/usr/bin/python3 -IB /opt/ca/qualification/journey_core/flight_guest.py
StandardOutput=null
StandardError=null
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/run
'''
        values['systemd.unit-dropin.multi-user.target'] += b'Wants=p0-flight.service\n'
        if not observer_uart:
            values['systemd.extra-unit.p0-provider-guard.service']=b'''[Unit]
After=p0-flight.service
[Service]
Type=notify
RuntimeDirectory=p0-observe
RuntimeDirectoryMode=0700
UMask=0077
ExecStart=/usr/bin/python3 -IB /opt/ca/qualification/journey_core/provider_guard.py relay
StandardOutput=journal+console
StandardError=null
SyslogIdentifier=p0-cold-observer
NoNewPrivileges=true
'''
            bind=b'[Unit]\nBindsTo=p0-provider-guard.service\nAfter=p0-provider-guard.service\n[Service]\nEnvironment=P0_PROVIDER_WATCH=1\n'
            values['systemd.unit-dropin.p0-cold-observe.service']=bind
            values['systemd.unit-dropin.p0-ca.service']=bind+b'TimeoutStartSec=infinity\n'
        if observer_args[:2]==('journey','coordinated'):
            values['systemd.extra-unit.p0-flight-db.service'] = b'''[Unit]
Description=Disposable read-only database counters
ConditionPathExists=!/etc/initrd-release
After=p0-flight.service p0v3-vm-postgres.service p0v3-vm-mariadb.service
Before=p0-appliance.service
[Service]
KillMode=mixed
TimeoutStopSec=35
ExecStart=/usr/bin/python3 -IB /opt/ca/qualification/journey_core/flight_database.py
StandardOutput=null
StandardError=null
'''
            values['systemd.unit-dropin.multi-user.target'] += b'Wants=p0-flight-db.service\n'
    # Select the owner in the *initial* systemd transaction, not after the
    # graph starts. Only these isolated observer boots opt out. A scheduler
    # witness (including an hourly return) always sees the installed timer.
    tests = Path(__file__).resolve().parent/'tests'
    manual = (observer == tests/'assurance-observer.sh' and
              (observer_args[:1] == ('cold-providers',) or observer_args[1:2] == ('opensearch',) or
               (observer_args[:1] == ('journey',) and observer_args[1:2] not in (('scheduled',), ('hourly',))
                and values.get('p0-ca-journey') not in (b'returning-assignment',b'returning-issue',b'returning-decisions'))))
    matrix = (observer == tests/'sibling-observer.sh' and
              observer_args[1:2] in (('matrix-restore',),('returning-matrix-restore',)))
    edge = observer == tests/'assurance-edge.sh' and observer_args[:1] == ('edge-reload',)
    if manual or matrix or edge:
        need(independent and phase=='services' and not hold_prepare, 'exclusive disposable observer required')
        values['systemd.unit-dropin.p0-ca.timer'] = b'[Unit]\nConditionPathExists=!/\n'
    if edge:
        # Drop the weak multi-user Wants job, not the graph's Requires edges.
        # The real domain link still pulls the complete Caddy dependency set.
        values['systemd.unit-dropin.multi-user.target'] += b'Conflicts=p0-appliance.service\n'
        values['systemd.unit-dropin.p0-domain-link.service'] = (
            b'[Service]\nExecStartPre=/usr/libexec/p0/rtc-edge-ca\n')
    if values.get('p0-ca-journey') in (b'manual-call',b'manual-call-phone'):
        need(independent and phase=='services' and observer_args==('returning',) and
             values.get('p0-rtc-lan-v1')==b'v1 02:00:00:52:54:02 172.31.251.2/30\n' and
             'p0-commission-v1' in values and 'p0-ca-disposable' not in values,
             'isolated returning media boot required')
        values['systemd.unit-dropin.p0-rtc-media-prepare.service'] = (
            b'[Unit]\nAfter=p0-site-prepare.service\n[Service]\nImportCredential=p0-ca-journey\n'
            b'ImportCredential=p0-commission-v1\nExecStartPre=/bin/bash /opt/ca/qualification/journey_core/ca-lan.sh returning-rtc\n')
    if 'p0-ca-disposable' in values and 'p0-rtc-lan-v1' in values:
        need(independent and phase=='services' and values['p0-ca-disposable']==b'fresh-v1',
             'private client LAN requires disposable Services')
        # This override belongs to the NIC-free test boot, not the installed
        # media listener or the ordinary physical-link commissioning path.
        values['systemd.unit-dropin.p0-rtc-media-prepare.service'] = (
            b'[Unit]\nAfter=p0-site-prepare.service\n[Service]\nImportCredential=p0-ca-disposable\n'
            b'ExecStartPre=/bin/bash /opt/ca/qualification/journey_core/ca-lan.sh rtc\n')
    if hold_prepare:
        # Component-only smoke on an empty, uncommissioned disk. Never satisfy
        # the readiness dependency of the regular application graph.
        need(independent and not public_credentials and not import_credentials, 'not an isolated component smoke')
        values['systemd.unit-dropin.p0-site-prepare.service'] = (
            b'[Service]\nExecStart=\nExecStart=/usr/bin/sleep 3600\nTimeoutStartSec=1800\n')
    # QEMU combines the strings into a single SMBIOS type 11 structure. Sizing
    # each credential independently misses a failed early boot on multi-helper cases.
    def oem_strings():
        return [f'io.systemd.credential.binary:{name}={base64.b64encode(value).decode("ascii")}'
                for name, value in values.items()]

    def footprint(rows):
        return 6 + sum(len(s) + 1 for s in rows)  # 5 header bytes + final NUL

    rows = oem_strings()
    if footprint(rows) > 16 * 1024:
        # Keep large observer credentials well below the firmware's SMBIOS table
        # limit. The separately supplied commission policy also uses type 11.
        # Compact only the *public observer*, not policy or handoff bytes. Unpack
        # fully and check the original hash before invoking Bash with the original argv.
        raw = values['p0-cold-script']
        # Keep the gzip stream in its own binary credential so it crosses
        # SMBIOS base64-encoded once, not twice inside a shell heredoc.
        values['p0-cold-body'] = gzip.compress(raw, mtime=0)
        values['systemd.extra-unit.p0-cold-observe.service'] = unit.replace(
            'LoadCredential=p0-cold-script\n', 'LoadCredential=p0-cold-script\nLoadCredential=p0-cold-body\n').encode()
        values['p0-cold-script'] = f'''#!/bin/bash
set -euo pipefail
umask 077
d=$(/usr/bin/mktemp -d)
trap '/usr/bin/rm -rf -- "$d"' EXIT
/usr/bin/gzip -dc < "$CREDENTIALS_DIRECTORY/p0-cold-body" > "$d/observer"
(cd "$d" && /usr/bin/sha256sum --check --status <<'P0_SHA'
{hashlib.sha256(raw).hexdigest()}  observer
P0_SHA
)
/bin/bash "$d/observer" "$@"
'''.encode('ascii')
        rows = oem_strings()
    need(footprint(rows) <= 65535, 'public observer credentials exceed SMBIOS table capacity')
    return [arg for row in rows for arg in ('-smbios', 'type=11,value=' + row)]


_UNMOUNT = re.compile(r'Unmounted .*var-lib-p0\.mount.* /var/lib/p0\.')


def check_flight_credentials(args, *, image_store=False):
    need(image_store is False or isinstance(image_store,str) and re.fullmatch('[0-9a-f]{64}',image_store),
         'invalid image table pin')
    prefix='type=11,value=io.systemd.credential.binary:'
    records=[item[len(prefix):].split('=',1) for item in args if item.startswith(prefix)]
    need(len(dict(records))==len(records),'duplicate flight boot credential')
    data=base64.b64decode(dict(records).get('systemd.unit-dropin.p0-site-prepare.service',''),validate=True)
    need(data.splitlines()==[b'[Unit]',b'Requires=p0-full-memory-agent.service',b'After=p0-full-memory-agent.service',
                            b'[Service]',b'Environment=P0_IMPORT_WATCH=1',b'TimeoutStartSec=infinity'] +
                            ([b'Environment=P0_IMAGE_STORE=block-v1',b'Environment=P0_IMAGE_TABLE_SHA256='+image_store.encode()] if image_store else []),
         'missing or conflicting memory/import guard')


class ActivityGuard:
    """Separate inactivity control from diagnostic traffic and receipt authority."""
    def __init__(self, project, uart, decision=None):
        self.project, self.uart = project, uart
        self.decision=decision or (lambda *args:None)
        self.terminal=False
        self.cold_proofs=getattr(project,'cold_proofs',None) if uart else None
        self.cut=self.cold_high=0
        self.units = frozenset((Path(__file__).resolve().parents[1]/'qualification/full_stack/boot-units.list').read_text().splitlines())
        self.seen = set()
        self.client = 0
        self.high = {}
        self.imports = 0
        self.provider_steps = [0]*8
        self.graph = True
        self.until = None

    def start(self, now):
        self.until = now + 600
        self.decision(0,int(self.uart))
        return self.until

    def __call__(self, line):
        match = re.fullmatch(r'\[ *[0-9]+\.[0-9]+\] p0-cold-observer\[[0-9]+\]: (.*)', line)
        msg = line if self.uart else match[1] if match else ''
        if msg.startswith('P0_ACTIVITY '):
            provider=re.fullmatch(r'P0_ACTIVITY provider ([0-7]) ([1-7])',msg)
            if provider and not self.uart:
                index,step=map(int,provider.groups())
                if (step!=self.provider_steps[index]+1 or step>(1,2,1,3,3,3,2,7)[index]
                        or self.until is None or time.monotonic()>=self.until):return None
                self.provider_steps[index]=step
                self.advance(3,index,step)
                return msg
            imported = re.fullmatch(r'P0_ACTIVITY imported ([1-9][0-9]{0,2})',msg)
            if (imported and self.graph and 'p0-site-prepare.service' not in self.seen
                    and int(imported[1]) > self.imports):
                self.imports = int(imported[1])
                self.advance(1,self.imports)
                return msg
            unit = msg.removeprefix('P0_ACTIVITY active ')
            if self.graph and unit in self.units and unit not in self.seen:
                self.seen.add(unit)
                self.advance(2,sorted(self.units).index(unit))
                return msg
            proof = re.fullmatch(r'P0_ACTIVITY proof ([1-9][0-9]{0,17}) ([0-4]) ([0-9]|10)', msg)
            if proof:
                client,path,step = map(int,proof.groups())
                if client < self.client or step >= (5,10,6,11,7)[path]:return None
                if client > self.client:
                    self.client = client
                    self.high.clear()
                if step > self.high.get(path,-1):
                    self.graph = False
                    self.high[path] = step
                    self.advance(4,path,step,client)
                    return msg
            return None
        row = self.project(line)
        if row and row not in self.seen and (row=='P0-RESTORE parked' or row.startswith(('P0_COORD start ', 'P0_COORD provider.', 'BAOCUT oracle '))
                or re.fullmatch(r'P0_CA_CASE [a-z0-9.-]+ passed',row)):
            if not self.uart:self.graph = False
            self.seen.add(row)
            # Only fixed witness categories and stable case/provider IDs.
            key=(row.split()[1] if row.startswith(('P0_COORD provider.','P0_CA_CASE ')) else row.split()[0])
            self.advance(5,int.from_bytes(hashlib.sha256(key.encode('ascii')).digest()[:7],'big'))
            if row.startswith('P0_COORD start ') and getattr(self.project,'provision_pending',False):
                self.project.after_start(self)
        return row

    def poll_cold(self):
        if self.cold_proofs is None:return
        while not self.cold_proofs.empty():
            step,stamp=self.cold_proofs.get_nowait()
            need('P0-RESTORE parked' in self.seen and self.cut<7,'unbound host recovery transition')
            need(stamp<self.until and stamp<=time.monotonic(),'late recovery transition')
            if step>=1<<32:
                stage,blocks=divmod(step,1<<32)
                need(stage==self.cut+1 and stage in (1,2,4,5,7) and blocks>self.cold_high,'invalid cold progress')
                self.cold_high=blocks
            else:
                need(step==self.cut+1,'wrong cold transition')
                self.cut=step;self.cold_high=0
            self.until=max(self.until,stamp+600)
            self.decision(6,step,0,int(stamp*10**9))

    def advance(self,*reason):
        now=time.monotonic()
        if not self.terminal and self.until is not None and now < self.until:
            self.until=now+600
            self.decision(*reason)

    def shutdown(self):
        need(not self.terminal and time.monotonic()<self.until,'late observer terminal')
        self.terminal=True;self.decision(7)


def filtered_console(p, qmp, serial, marker, boot_seconds, shutdown_seconds, project, memory=None):
    """Drain serial without ever writing unprojected guest console bytes to disk."""
    evidence = None
    unmounted = powered_off = False
    pending = b''
    overlong = False
    guard = project if isinstance(project,ActivityGuard) else None
    deadline = guard.start(time.monotonic()) if guard else time.monotonic() + boot_seconds
    with serial.open('x', buffering=1) as log:
        while time.monotonic() < deadline:
            if memory is not None and memory.failure is not None:
                memory.check()
            if not select.select([p.stdout], [], [], min(0.25, max(0, deadline - time.monotonic())))[0]:
                continue
            data = os.read(p.stdout.fileno(), 65536)
            if not data:
                break
            # Only complete, bounded records may match. Discard the rest of an
            # overlong line, not just its prefix.
            parts = data.split(b'\n')
            for part in parts[:-1]:
                if not overlong and len(pending) + len(part) <= 16384:
                    line = (pending + part).decode(errors='replace').rstrip('\r')
                    if _UNMOUNT.search(line):
                        if evidence is not None and not unmounted:
                            if guard:guard.decision(8)
                            deadline=time.monotonic()+shutdown_seconds
                        log.write('P0-TRANSPORT site-unmounted\n'); unmounted = True
                    if 'System Power Off' in line:
                        if evidence is not None and unmounted and not powered_off:
                            if guard:guard.decision(9)
                            deadline=time.monotonic()+shutdown_seconds
                        log.write('P0-TRANSPORT system-power-off\n'); powered_off = True
                    projected = project(line)
                    if guard and evidence is None:deadline=guard.until
                    if projected is not None:
                        log.write(projected + '\n')
                        if evidence is None and projected.startswith(marker):
                            if memory is not None:
                                # Finish sampling while the guest and QMP are still live.
                                memory.stop()
                                memory.check_finished()
                            if guard:guard.shutdown()
                            evidence = projected
                            p.p0_shutdown_requested = True
                            powerdown(qmp)
                            deadline = time.monotonic() + shutdown_seconds
                pending = b''
                overlong = False
            pending += parts[-1]
            if len(pending) > 16384:
                pending = b''
                overlong = True
    if guard and evidence is None and time.monotonic()>=deadline:guard.decision(11)
    need(evidence is not None, f'guest exited or timed out before observation: {serial}')
    try:
        status = p.wait(timeout=max(1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        # TimeoutExpired includes the complete QEMU argv and SMBIOS payload.
        raise RuntimeError(f'QEMU shutdown timed out (unmounted={unmounted}, poweroff={powered_off})') from None
    need(status == 0, 'unclean QEMU shutdown')
    # If the mount failed, there is nothing to unmount; the caller still rejects
    # the missing mount witness. Do not mistake a failed mount for a dirty disk.
    need(powered_off and (unmounted or evidence.endswith(' mount-error')), f'missing clean shutdown: {serial}')
    if guard:guard.decision(10)
    return evidence


class BoundedLines:
    """Frame LF records independently for each UART; never match a torn line."""

    def __init__(self):
        self.pending = b''
        self.overlong = False

    def feed(self, data):
        *complete, tail = data.split(b'\n')
        for part in complete:
            if not self.overlong and len(self.pending) + len(part) <= 16384:
                yield self.pending + part
            self.pending = b''
            self.overlong = False
        if not self.overlong and len(self.pending) + len(tail) <= 16384:
            self.pending += tail
        else:
            self.pending = b''
            self.overlong = True


def collect_observer(p, wire, qmp, records, console, marker, boot_seconds, shutdown_seconds, project,
                     unmount=_UNMOUNT,memory=None):
    evidence = None
    unmounted = powered_off = False
    budget = 16 * 1024**2  # accommodates even per-unit trace projections for a full plan
    guard = project if isinstance(project,ActivityGuard) else None
    deadline = guard.start(time.monotonic()) if guard else time.monotonic() + boot_seconds
    with selectors.DefaultSelector() as poll:
        poll.register(wire, selectors.EVENT_READ, BoundedLines())
        poll.register(p.stdout, selectors.EVENT_READ, BoundedLines())
        while poll.get_map():
            if memory is not None and memory.failure is not None:memory.check()
            need(p.poll() in (None, 0), 'unclean QEMU shutdown')
            if guard and evidence is None:
                guard.poll_cold();deadline=guard.until
            remaining = deadline - time.monotonic()
            if guard and remaining<=0:guard.decision(11)
            need(remaining > 0, 'ACPI shutdown timed out' if evidence else 'observer timed out')
            for key, _ in poll.select(min(remaining, 0.25)):
                data = os.read(key.fd, 65536)
                observer = key.fileobj is wire
                if not data:
                    poll.unregister(key.fileobj)
                    need(not observer or not (key.data.pending or key.data.overlong), 'truncated observer frame')
                    continue
                if observer:
                    budget -= len(data)
                    need(budget >= 0, 'observer byte budget exceeded')
                for raw in key.data.feed(data):
                    line = raw.decode('ascii', errors='replace')
                    if not observer:
                        if not unmounted and unmount.search(line):
                            console.write('P0-TRANSPORT site-unmounted\n')
                            if guard and evidence is not None:
                                guard.decision(8);deadline=time.monotonic()+shutdown_seconds
                            unmounted = True
                        if not powered_off and 'System Power Off' in line:
                            console.write('P0-TRANSPORT system-power-off\n')
                            if guard and evidence is not None and unmounted:
                                guard.decision(9);deadline=time.monotonic()+shutdown_seconds
                            powered_off = True
                        continue
                    projected = project(line)
                    if guard and evidence is None:deadline=guard.until
                    if projected is not None:
                        records.write(projected + '\n')
                        if evidence is None and projected.startswith(marker):
                            if memory is not None:
                                memory.stop()
                                memory.check_finished()
                            if guard:guard.shutdown()
                            try:
                                powerdown(qmp, deadline=min(deadline, time.monotonic() + 4))
                            except (OSError, ValueError, RuntimeError):
                                raise RuntimeError('ACPI powerdown request failed') from None
                            evidence = projected
                            deadline = time.monotonic() + shutdown_seconds
        try:
            need(p.wait(timeout=max(0, deadline - time.monotonic())) == 0, 'unclean QEMU shutdown')
        except subprocess.TimeoutExpired:
            raise RuntimeError('ACPI shutdown timed out' if evidence else 'observer timed out') from None
        need(evidence is not None, 'guest exited before observation')
    need(powered_off and (unmounted or evidence.endswith(' mount-error')), 'missing clean shutdown')
    if guard:guard.decision(10)
    return evidence


def boot_observer(args, qmp, serial, console, marker, boot_seconds, shutdown_seconds, project,
                  unmount=_UNMOUNT, pass_fds=(),memory=None):
    # An inherited write-only pipe is the second UART's output backend. No FIFO,
    # guest-input endpoint, raw output file or pathname for another peer to open.
    need(not qmp.exists() and not qmp.is_symlink(), 'QMP path already exists')
    with serial.open('x', buffering=1) as records, console.open('x', buffering=1) as shutdown:
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, 'rb') as wire, os.fdopen(write_fd, 'wb') as sender:
            args = [*args, '-chardev', f'file,id=observer,path=/proc/self/fd/{write_fd}',
                    '-serial', 'chardev:observer']
            try:
                p = subprocess.Popen(args, pass_fds=(write_fd,*pass_fds), stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                with p.stdout:
                    try:
                        sender.close()  # host must not keep the write end alive
                        try:
                            if memory is not None:memory.start()
                            return collect_observer(p, wire, qmp, records, shutdown, marker,
                                                    boot_seconds, shutdown_seconds, project, unmount,memory)
                        finally:
                            if memory is not None:memory.stop()
                    finally:
                        if p.poll() is None and qmp.is_socket():
                            # A rejected observation is not license to cut power to
                            # a mounted site. Try ACPI and drain both UARTs (without
                            # publishing any records); never promote cleanup to a PASS.
                            end = time.monotonic() + shutdown_seconds
                            try:
                                powerdown(qmp, deadline=min(end, time.monotonic() + 4))
                                with selectors.DefaultSelector() as drain:
                                    for stream in (wire, p.stdout):
                                        drain.register(stream, selectors.EVENT_READ)
                                    while p.poll() is None and time.monotonic() < end:
                                        for key, _ in drain.select(min(0.25, max(0, end - time.monotonic()))):
                                            if not os.read(key.fd, 65536):
                                                drain.unregister(key.fileobj)
                            except (OSError, RuntimeError, ValueError):
                                pass
                        if p.poll() is None:
                            p.terminate()
                            try:
                                p.wait(timeout=2)
                            except subprocess.TimeoutExpired:
                                p.kill()
                                p.wait()
            finally:
                qmp.unlink(missing_ok=True)


def os_drive(work, template, phase=None):
    """Writable disposable root. Persist changes only across a deliberate reboot."""
    prefix = 'if=virtio,format=qcow2,'
    if phase is None:
        return prefix + f'snapshot=on,file={template}'
    need(phase in ('install','restart'), 'unexpected OS disk phase')
    work = work.resolve(strict=True)
    template = template.resolve(strict=True)
    need(all(c not in str(path) for path in (work,template) for c in ',\n\r'), 'unsafe OS disk path')
    directory = work/'os-disk'
    disk = directory/'system.qcow2'
    if phase == 'install':
        directory.mkdir(mode=0o700)
        directory.chmod(0o700)  # Clear inherited setgid on shared scratch volumes.
        call(['qemu-img','create','-q','-f','qcow2','-F','qcow2','-b',template,disk])
        disk.chmod(0o600)
    need(not directory.is_symlink() and directory.is_dir() and directory.stat().st_uid == os.geteuid()
         and directory.stat().st_mode & 0o7777 == 0o700, 'unsafe OS disk directory')
    meta = disk.lstat()
    need(not disk.is_symlink() and disk.is_file() and meta.st_uid == os.geteuid() and meta.st_nlink == 1
         and meta.st_mode & 0o7777 == 0o600, 'unsafe OS disk')
    info = json.loads(call(['qemu-img','info','-f','qcow2','--output=json',disk], capture=True))
    need(info.get('backing-filename') == str(template) and info.get('backing-filename-format') == 'qcow2'
         and not info.get('format-specific',{}).get('data',{}).get('data-file'), 'changed OS disk backing')
    return prefix + f'file={disk}'


def installed_android_media(path, credentials):
    # Read-only medium. The manual phone exercise additionally requires the
    # disjoint lab roster and its own guest-side boot-bound pairing permit.
    extra={'p0-rtc-lan-v1'} if credentials.get('p0-ca-journey')==b'manual-call-phone' else set()
    if (set(credentials)!={'p0-commission-v1','p0-ca-journey','p0-ca-android-pin',*extra} or
            (extra and credentials['p0-rtc-lan-v1']!=b'v1 02:00:00:52:54:02 172.31.251.2/30\n') or
            credentials['p0-ca-journey'] not in (b'installed-android-media',b'installed-android-template',b'manual-home-phone',b'manual-media-phone',b'manual-social-phone',b'manual-files-phone',b'manual-chat-phone',b'manual-call-phone') or
            (credentials['p0-ca-journey'] in (b'manual-home-phone',b'manual-media-phone',b'manual-social-phone',b'manual-files-phone',b'manual-chat-phone',b'manual-call-phone') and not credentials['p0-commission-v1'].startswith(
                b'P0-COMMISSION-FULLSSO13\nowner-login=labowner\n')) or
            not re.fullmatch(rb'[0-9a-f]{64}',credentials['p0-ca-android-pin'])):
        return False
    from android_media import MAX
    if not path.is_absolute() or path.is_symlink() or not path.is_file():return False
    st=path.stat()
    if st.st_mode&0o222 or not 0<st.st_size<=MAX or st.st_size%4096:return False
    return digest(path).encode()==credentials['p0-ca-android-pin'] and path.stat()==st


def development_site(work, disk, backing):
    """Accept only a private, standalone two-layer development site chain."""
    for path in (disk, backing):
        st=path.lstat()
        need(path.is_absolute() and path.resolve()==path and path.is_file() and
             st.st_uid==os.getuid() and st.st_nlink==1 and path.parent.stat().st_uid==os.getuid() and
             not path.parent.stat().st_mode & 0o077 and not any(c in str(path) for c in ',\n\r'),
             'unsafe development site')
    need(disk.parent==work and disk.name.endswith('.qcow2') and disk.stat().st_mode & 0o7777==0o600 and
         not disk.samefile(backing) and backing.name=='site.raw','wrong development site files')
    info=json.loads(call(['qemu-img','info','-f','qcow2','--output=json',disk],capture=True))
    need(info.get('format')=='qcow2' and info.get('backing-filename')==str(backing) and
         info.get('backing-filename-format')=='raw' and info.get('virtual-size')==backing.stat().st_size and
         not info.get('format-specific',{}).get('data',{}).get('data-file') and not info.get('snapshots'),
         'wrong development site backing')


def boot(w, root, disk, name, marker, phase=None, while_running=None, observer=None, memory_mib=2048,
         boot_seconds=150, observe_mount=False, *, cpus=2, observer_seconds=60, observer_args=(),
         independent=False, public_credentials=None, import_credentials=(), serial_project=None,
         shutdown_seconds=35, site_format='raw', observer_uart=False, hold_prepare=False,
         check_payload=None, elastic=None, android_image=None, os_phase=None,
         sibling=None, maintenance=False, search_port=None, edit_port=None, development_backing=None,
         cold_fixture=None, domain_edge=None, flight_peer=None, image_store=None):
    # Report-only experiments may use a new private qcow2 overlay above an image-only cache.
    # Blank-disk and independent cold-restore witnesses always use standalone raw P0SITE.
    need(site_format in ('raw', 'qcow2'), 'unsupported disposable site format')
    image_table=False
    if image_store is not None:
        need(isinstance(image_store,tuple) and len(image_store)==2 and isinstance(image_store[0],Path)
             and isinstance(image_store[1],str) and re.fullmatch('[0-9a-f]{64}',image_store[1]),'unbound image generation')
        image_store,image_table=image_store
    returning_peer=False
    if development_backing is not None and sibling is not None:
        from workplace_plan import RW_MATRIX,sibling_site
        need(observer_uart and elastic is not None and independent and phase=='services' and os_phase=='restart' and
             site_format=='qcow2' and marker=='P0-SIBLING ' and check_payload and
             not any((maintenance,hold_prepare,edit_port,search_port,while_running,android_image)) and
             observer_args[:2]==(digest(check_payload),RW_MATRIX) and
             (len(observer_args)==2 or (len(observer_args)==5 and all(re.fullmatch('[a-f0-9]{64}',v) for v in observer_args[2:]))) and
             sibling_site(RW_MATRIX,public_credentials or {}) and
             tuple(public_credentials)==import_credentials,'isolated returning Matrix restore required')
        development_site(w,disk,development_backing)
        returning_peer=True
    elif development_backing is not None:
        need(site_format=='qcow2' and independent and phase=='services' and os_phase=='restart' and
             observer and observer_args==('returning',) and serial_project and
             not any((maintenance,hold_prepare,observer_uart,edit_port,search_port,sibling,while_running,check_payload)) and
             public_credentials and 'p0-ca-disposable' not in public_credentials and marker=='RW43 done',
             'development site requires isolated returning observer')
        development_site(w,disk,development_backing)
    if hold_prepare:
        need(phase and observer and site_format == 'raw' and not while_running, 'invalid component smoke')
    if observer_uart:
        need(phase and observer and serial_project and not while_running, 'invalid dedicated observer boot')
        need(re.fullmatch(r'[a-z][a-z0-9-]{0,39}', name) and
             all(c not in str(path) for path in (w, root, disk) for c in ',\n\r'), 'unsafe observer boot path')
    qmp = w / (name + '.sock')
    need(len(os.fsencode(qmp)) < 108, 'run path too long for QMP socket')
    memory = None
    ram_args = ['-m', str(memory_mib)]
    pass_fds = ()
    if elastic is not None:
        need(serial_project and (not observer_uart or sibling is not None) and not hold_prepare and memory_mib is None,
             'elastic boot requires filtered serial and no fixed allocation')
        memory, peer, guest_args = elastic
        if flight_peer is not None:memory.supervised=True
        pass_fds = (peer.fileno(),)
        ram_args = memory.policy.arguments() + (guest_args(peer.fileno(),import_watch=True,image_store=image_table)
                                                if flight_peer is not None else guest_args(peer.fileno()))
    if flight_peer is not None:
        need(memory is not None and independent and (returning_peer or (public_credentials or {}).get('p0-regression')),
             'diagnostics require independent campaign')
        serial_project = ActivityGuard(serial_project, observer_uart, flight_peer.decision)
        pass_fds += (flight_peer.fileno(),)
        ram_args += ['-chardev',f'socket,id=flight,fd={flight_peer.fileno()}',
                     '-device','virtserialport,chardev=flight,name=net.p0.flight']
    variables = w / (name + '.vars.fd')
    if observer_uart:
        with variables.open('xb') as dst, (FIRMWARE / 'OVMF_VARS_4M.fd').open('rb') as src:
            shutil.copyfileobj(src, dst)
    else:
        shutil.copyfile(FIRMWARE / 'OVMF_VARS_4M.fd', variables)
    serial = w / (name + '.serial.log')
    args = ['qemu-system-x86_64', '-name', 'p0-canonical-' + name, '-nodefaults', '-machine', 'q35,accel=kvm',
            '-cpu', 'host', *ram_args, '-smp', str(cpus), '-display', 'none', '-monitor', 'none', '-nic', 'none',
            '-qmp', f'unix:{qmp},server=on,wait=off', '-serial', 'stdio' if serial_project else f'file:{serial}',
            '-drive', f'if=pflash,format=raw,readonly=on,file={FIRMWARE / "OVMF_CODE_4M.fd"}',
            '-drive', f'if=pflash,format=raw,file={variables}',
            '-drive', os_drive(w, root, os_phase), '-drive', f'if=virtio,format={site_format},file={disk}']
    unmount = _UNMOUNT
    if image_store is not None:
        from assurance_campaign import image_drive
        need(flight_peer is not None and phase=='services' and site_format=='raw' and
             not observer_uart and domain_edge is None and (cold_fixture is not None or android_image is not None),
             'isolated Services image store required')
        args += image_drive(image_store)
    if cold_fixture is not None or domain_edge is not None:
        from assurance_campaign import devices
        need(phase=='services' and independent and serial_project and elastic and site_format=='raw' and
             not any((maintenance, hold_prepare, observer_uart, edit_port, search_port, sibling, while_running,
                      android_image, check_payload, development_backing)), 'isolated provider boot required')
        more, descriptors = devices(observer, observer_args, public_credentials, cold_fixture, domain_edge)
        need(len(set(pass_fds+descriptors))==len(pass_fds+descriptors), 'reused transport')
        pass_fds += descriptors
        args += more
    if android_image is not None:
        need(independent and serial_project and phase=='services' and not observer_uart and
             not check_payload and all(c not in str(android_image) for c in ',\n\r') and
             ((public_credentials.get('p0-ca-disposable')==b'fresh-v1' and
               public_credentials.get('p0-ca-journey') in (b'integrated',b'element.phone-reply',b'homeassistant.phone-trigger',
                 b'jellyfin.phone-play',b'mastodon.phone-mention',b'seafile.phone-transfer',b'livekit.phone-call')) or
              (os_phase=='restart' and observer_args==('returning',) and not maintenance and not hold_prepare and
               not any((edit_port,search_port,sibling,while_running)) and (site_format=='raw' or development_backing is not None) and
               installed_android_media(android_image,public_credentials))), 'invalid disposable Android input')
        args += ['-drive',f'if=none,id=android,format=raw,readonly=on,file={android_image}',
                 '-device','virtio-blk-pci,drive=android,serial=p0-ca-android']
    if edit_port is not None:
        from development import FINISHED,PORT
        need(marker==FINISHED and independent and serial_project and phase=='services' and not maintenance and
             public_credentials.get('p0-ca-disposable')==b'fresh-v1' and not hold_prepare and search_port is None and
             edit_port.family==socket.AF_UNIX and edit_port.type==socket.SOCK_STREAM and
             not edit_port.getsockname() and not edit_port.getpeername() and edit_port.fileno() not in pass_fds,
             'disposable development input only')
        if sibling is None:
            need(observer_args==('journey','development') and public_credentials.get('p0-ca-edit') in (b'edit',b'warm')
                 and elastic is not None and not observer_uart and os_phase is None,'scoped client required')
        else:
            from workplace_plan import SIBLING_POLICIES
            need(len(observer_args)==3 and observer_args[2]=='edit' and observer_args[1] in SIBLING_POLICIES and
                 elastic is None and edit_port.fileno()!=sibling.fileno(),'single private native client required')
            args += ['-device','virtio-serial-pci']
        pass_fds+=(edit_port.fileno(),)
        args += ['-chardev',f'socket,id=edit,fd={edit_port.fileno()}',
                 '-device',f'virtserialport,chardev=edit,name={PORT}']
    sibling_native=False
    need(search_port is None or sibling is not None,'search requires a separate sibling')
    if sibling is not None:
        from workplace_plan import INSPECTION,INTEGRATED_CYCLE,PRIVATE_CYCLE,PRIVATE_NATIVE,SEARCH,sibling_site
        sibling_native=returning_peer or (not hold_prepare and observer_args[1:2]!=('returning-matrix-restore',) and len(observer_args)==(3 if edit_port is not None else 2) and
                        os_phase==('restart' if observer_args[1]==INSPECTION[1] else 'install') and
                        sibling_site(observer_args[1],public_credentials or {}))
        need(independent and serial_project and phase=='services' and observer_uart and check_payload
             and observer==Path(__file__).resolve().parent/'tests/sibling-observer.sh'
             and ((hold_prepare and not public_credentials) or sibling_native)
             and (elastic is not None)==(returning_peer or sibling_native and observer_args[1] in (INTEGRATED_CYCLE,PRIVATE_CYCLE,PRIVATE_NATIVE,SEARCH,*INSPECTION))
             and (search_port is not None)==(sibling_native and observer_args[1] in (SEARCH,INTEGRATED_CYCLE))
             and android_image is None
             and sibling.family==socket.AF_UNIX and sibling.type==socket.SOCK_STREAM
             and not sibling.getsockname() and not sibling.getpeername(), 'private sibling pair required')
        if search_port is not None:
            from search_link import PORT
            need(search_port.family==socket.AF_UNIX and search_port.type==socket.SOCK_STREAM and
                 not search_port.getsockname() and not search_port.getpeername() and
                 search_port.fileno() not in (*pass_fds,sibling.fileno()),'separate private search port required')
            pass_fds += (search_port.fileno(),)
            args += ['-chardev',f'socket,id=search,fd={search_port.fileno()}',
                     '-device',f'virtserialport,chardev=search,name={PORT}']
        pass_fds += (sibling.fileno(),)
        args += ['-netdev',f'socket,id=workplace,fd={sibling.fileno()}',
                 '-device','virtio-net-pci,netdev=workplace,mac=52:54:00:50:00:03']
    if maintenance:
        need(observer_uart and independent and phase=='services' and hold_prepare and check_payload and
             os_phase is None and sibling is None and android_image is None and
             observer==Path(__file__).resolve().parent/'tests/component-observer.sh', 'offline update helper required')
        target=os_drive(w,root,'restart')
        args += ['-device','virtio-scsi-pci,id=maintenance',
                 '-drive',target.replace('if=virtio,','if=none,id=offline,',1)]
    if check_payload is not None:
        need(observer_uart and independent and phase in ('services', 'workplace') and
             (hold_prepare == (phase == 'services') or sibling_native) and (returning_peer or site_format == 'raw') and
             all(c not in str(check_payload) for c in ',\n\r'), 'invalid runtime check')
        if phase == 'workplace':
            unmount = re.compile(r'Unmounted .*work\.mount.* /work\.')
        args += ['-drive', f'if=virtio,format=raw,readonly=on,file={check_payload}']
    if phase:
        args += diagnostics(phase, observer, observer_seconds, observe_mount, observer_args=observer_args,
                            independent=independent, public_credentials=public_credentials,
                            import_credentials=import_credentials, observer_uart=observer_uart, hold_prepare=hold_prepare, flight=flight_peer is not None)
    if flight_peer is not None:check_flight_credentials(args,image_store=image_table)
    if memory is not None:
        need(sum(len(v.encode())+1 for v in args if v.startswith('type=11,'))<=65525,
             'combined observer credentials exceed SMBIOS table capacity')
    need(not (serial_project and while_running), 'filtered boot does not support a live callback')
    recorded = ['='.join(arg.split('=', 3)[:3]) + '=<omitted>'
                if serial_project and arg.startswith('type=11,value=io.systemd.credential.')
                else arg for arg in args]
    if observer_uart:
        recorded += ['-chardev', 'file,id=observer,path=/proc/self/fd/<inherited-write-end>',
                     '-serial', 'chardev:observer']
    with (w / (name + '.command.json')).open('x' if observer_uart else 'w') as command:
        command.write(json.dumps(recorded, indent=2) + '\n')
    print(f'boot {name} ({"observer" if phase else "release only"}): {serial}', flush=True)
    if observer_uart:
        evidence = boot_observer(args, qmp, serial, w / (name + '.console.log'), marker,
                                 boot_seconds, shutdown_seconds, serial_project, unmount, pass_fds,memory)
        print(evidence, flush=True)
        return evidence
    with (w / (name + '.qemu.log')).open('xb') as errors:
        # -serial stdio otherwise consumes the next reviewed edit as UART
        # keystrokes before the Services observer has requested it.
        p = subprocess.Popen(args, stdin=subprocess.DEVNULL if edit_port is not None else None,
                             stdout=subprocess.PIPE if serial_project else errors, stderr=errors, pass_fds=pass_fds)
        try:
            if serial_project:
                if memory is not None:
                    peer.close()
                    memory.start()
                try:
                    evidence = filtered_console(p, qmp, serial, marker, boot_seconds, shutdown_seconds, serial_project, memory)
                finally:
                    if memory is not None and not memory.done.is_set():
                        memory.stop()
                print(evidence, flush=True)
                return evidence
            deadline = time.monotonic() + boot_seconds
            while time.monotonic() < deadline:
                need(p.poll() is None, f'QEMU exited before observation: {serial}')
                if serial.exists():
                    lines = serial.read_bytes().decode(errors='replace').split('\n')[:-1]
                    need(not any('Canonical observer failed at line' in line for line in lines), f'guest observer failed: {serial}')
                    matches = [line for line in lines if marker in line]
                    if matches:
                        evidence = matches[-1].rstrip('\r')
                        break
                time.sleep(0.25)
            else:
                raise RuntimeError(f'guest {name} timed out; see {serial}')
            if while_running:
                while_running()
            powerdown(qmp)
            need(p.wait(timeout=shutdown_seconds) == 0, 'unclean QEMU shutdown')
            log = serial.read_text(errors='replace')
            need(_UNMOUNT.search(log) and 'System Power Off' in log,
                 f'missing clean site unmount and shutdown: {serial}')
        finally:
            if p.poll() is None:
                try:
                    if not getattr(p,'p0_shutdown_requested',False):powerdown(qmp)
                    if serial_project:
                        # Even on observation failure, drain the console (without
                        # saving it) so ACPI shutdown cannot block on a full pipe.
                        deadline = time.monotonic() + shutdown_seconds
                        while remaining := max(0, deadline - time.monotonic()):
                            if not select.select([p.stdout], [], [], remaining)[0] or not os.read(p.stdout.fileno(), 65536):
                                break
                        p.wait(timeout=max(0, deadline - time.monotonic()))
                    else:
                        p.wait(timeout=10)
                except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                    p.terminate()
                    try:
                        p.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
            if p.stdout is not None:
                p.stdout.close()
            qmp.unlink(missing_ok=True)
    print(evidence, flush=True)
    return evidence
