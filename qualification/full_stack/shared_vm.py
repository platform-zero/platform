"""One private, commissioned Debian site per context. No host command channel."""
import json
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import runpy
import secrets
import select
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
import uuid

from catalog import JOURNEYS, case_roster, required_cases
from pair import CaseFailure, FixtureConflict
from failure_steps import HA_HANDOFF
from terminal_transport import remove_nics, RESTRICTED, RTC
from boot_progress import DIAG, UNITS, Timeline

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(JOURNEYS/'seafile'))
from vm import (FIRMWARE, IMAGE, accept_item, diagnostics, expected_handoff, fixture_inputs,
                install_site_trust, observe_boot, stop_vm, unused_port, vm_slot)

RAM = 32768  # MiB, without modifying any unit's memory limit
DISK = 160 * 1024  # MiB per site, never keep two active site disks


def admit(scratch):
    mem = int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines()
                   if l.startswith('MemAvailable:'))) // 1024
    disk = shutil.disk_usage(scratch).free // 1048576
    # Leave the host margin intact, including QEMU/emulator overhead. No eviction.
    if mem < RAM + 16384 + 5120 or disk < DISK + 10240 + 8192:
        raise RuntimeError(f'host cannot admit full site (available MiB memory={mem}, disk={disk})')


def verify_private_lan():
    # Read from this network namespace, not /sys/class/net (which may
    # still be mounted for the parent namespace after unshare -n).
    devices = json.loads(sp.check_output(['ip','-d','-j','addr','show']))
    if {d['ifname'] for d in devices} != {'lo','rtcpeer'}:
        raise RuntimeError('need an isolated loopback and RTC tap only')
    tap = next(d for d in devices if d['ifname']=='rtcpeer')
    ips = [(a['local'],a['prefixlen']) for a in tap['addr_info'] if a['family']=='inet']
    link = tap.get('linkinfo', {})
    if (ips != [('172.31.251.1',30)] or 'UP' not in tap['flags'] or
            link.get('info_kind') != 'tun' or link.get('info_data', {}).get('type') != 'tap'):
        raise RuntimeError('incorrect RTC tap configuration')
    for family in ('-4','-6'):
        if sp.check_output(['ip',family,'route','show','table','all','default']).strip():
            raise RuntimeError('unexpected uplink route')


def observer(path, suites, *, disjoint=False, files=False, social=False, importer=False, operators=False, board=False, desk=False, chore=False, home=False, terminal=False, media=False):
    scoped = (JOURNEYS/'seafile/guest.sh').read_text()
    text = (HERE/'observer.sh').read_text()
    if text.count('@FULL_BOOT_UNITS@') != 1: raise ValueError('missing boot observation vocabulary')
    text = text.replace('@FULL_BOOT_UNITS@',' '.join(UNITS))
    probe = (HERE/'grafana_probe.py').read_text()
    if ('END_PUBLIC_GRAFANA_SAMPLE' in probe or text.count('@FULL_GRAFANA_INDEX@') != 1 or
            text.count('@FULL_GRAFANA_PROBE@') != 1): raise ValueError('invalid boot probe framing')
    text = text.replace('@FULL_GRAFANA_INDEX@',str(UNITS.index('p0v3-vm-grafana.service')))
    text = text.replace('@FULL_GRAFANA_PROBE@',probe.rstrip('\n'))
    if not suites:
        # Boot-only supervision: no case protocol and no credential handoffs.
        path.write_text(text + '\nexit 0\n'); return
    delimiter = 'END_PUBLIC_P0_SCOPED_OBSERVER'
    if delimiter in scoped: raise ValueError('observer framing collision')
    text += '\nd=$(mktemp -d /run/p0-full-cases.XXXXXXXX)\ntrap \'rm -rf -- "$d"\' EXIT\nobserver=$d/observer\nexport P0_FULL_CLAIMS=$d/claims\nmkdir -m 700 "$P0_FULL_CLAIMS"\n'
    text += f"cat >\"$observer\" <<'{delimiter}'\n" + scoped.rstrip('\n') + f'\n{delimiter}\n'
    from actions import case_suite
    for i,case in enumerate(required_cases(terminal)):
        suite = case_suite(case,suites.get(case, '-'),home,media)
        roles = ()
        if suite != '-':
            native, _, _, roles, kinds = fixture_inputs(suite)
            if (native or set(kinds) != {'issuer','mailbox'} or not re.fullmatch('[a-z0-9-]+',suite)
                    or not roles or not all(re.fullmatch('[a-z-]+',role) for role in roles)):
                raise ValueError('not an SSO handoff')
        items = sorted(expected_handoff(suite)) if suite != '-' else []
        if not all(re.fullmatch('[a-z0-9.-]+',item) for item in items):
            raise ValueError('invalid handoff filename')
        variant = case_roster(case,disjoint,files,social,importer,operators,board,desk,chore,home,terminal,media)
        text += f"P0_CASE_ROSTER='{variant}' P0_FULL_ROLES='{','.join(roles)}' P0_FULL_ITEMS='{','.join(items)}' next_case {i} {suite}\n"
    path.write_text(text+"printf 'FULL-COMPLETE\\n' >&3\n")


class Session:
    def __init__(self, sock, private, web, mail, timeline=None):
        self.sock, self.private, self.web, self.mail = sock, private, web, mail
        self.timeline = timeline
        self.pending = b''
        self.usable = True

    def line(self, until, *, boot=False):
        while b'\n' not in self.pending:
            remaining = until-time.monotonic()
            if remaining <= 0: raise RuntimeError('private observer timeout')
            if boot and self.timeline is not None: self.timeline.waiting()
            if not select.select([self.sock],[],[],min(remaining,5) if boot else remaining)[0]:
                continue
            data = self.sock.recv(8192)
            if not data or len(self.pending)+len(data)>65536:
                raise RuntimeError('invalid observer framing')
            self.pending += data
        line,self.pending=self.pending.split(b'\n',1)
        return line.rstrip(b'\r')

    def ready(self):
        until=time.monotonic()+2260
        while self.line(until,boot=True)!=b'FULL-START': pass  # discard firmware output, never log it
        if self.timeline is not None: self.timeline.event('observer-online')
        samples=diagnostics_count=probe_count=0
        while True:
            line=self.line(until,boot=True)
            if line.startswith(b'FULL-BOOT '):
                samples+=1
                if self.timeline is None or samples>230: raise RuntimeError('unexpected boot snapshot')
                self.timeline.snapshot(line.removeprefix(b'FULL-BOOT '))
            elif line.startswith(b'FULL-GRAFANA '):
                probe_count+=1
                if self.timeline is None or probe_count>74: raise RuntimeError('unexpected Grafana observation')
                self.timeline.grafana(line.removeprefix(b'FULL-GRAFANA '))
            elif line.startswith(b'FULL-DIAG '):
                category=line.removeprefix(b'FULL-DIAG ').decode('ascii',errors='replace')
                diagnostics_count+=1
                if category not in DIAG or diagnostics_count>12: raise RuntimeError('unexpected boot diagnostic')
                if self.timeline is not None: self.timeline.event('guest-diagnostic',category=category)
                print('Guest startup category:',category,flush=True)
            else: break
        if line.startswith(b'FULL-FAIL '):
            value=line.removeprefix(b'FULL-FAIL ').decode('ascii',errors='replace')
            category=value if value in UNITS or value in ('observer','startup-timeout') else 'unclassified'
            if self.timeline is not None: self.timeline.event('guest-failed',unit_or_reason=category)
            print('FULL-FAIL',category,flush=True)
            raise RuntimeError('guest not ready')
        match=re.fullmatch(rb'FULL-SITE ([a-f0-9-]{36})',line)
        if not match: raise RuntimeError('missing site identity')
        identity=uuid.UUID(match[1].decode())
        if identity.version!=4: raise RuntimeError('not an issued site UUID')
        self.site_id=str(identity)
        if self.timeline is not None: self.timeline.event('guest-ready')

    def advance(self,index,run):
        if not self.usable or self.line(time.monotonic()+30)!=f'FULL-CASE {index}'.encode():
            self.usable=False
            raise RuntimeError('case order differs from guest')
        self.sock.sendall(b'run\n' if run else b'skip\n')

    @contextmanager
    def terminal_transport(self):
        if not self.terminal or not self.usable or self.terminal_open:
            raise CaseFailure('fixture-handoff')
        self.terminal_open = True  # Never retry an ambiguous detach.
        with ExitStack() as stack:
            try:
                remove_nics(self.qmp,rtc=self.rtc)
                bridge = runpy.run_path(str(JOURNEYS/'qbittorrent/bridge.py'))
                edge = stack.enter_context(bridge['host'](self.cid,4430))
                mail = stack.enter_context(bridge['host'](self.cid,29930))
            except Exception:
                # The guest is still waiting for the case ACK. Drain precisely
                # the terminal case, even when detach succeeded but bridge setup did not.
                self.advance(len(required_cases(True))-1,False)
                raise CaseFailure('fixture-handoff') from None
            self.web, self.mail = edge, mail
            yield

    @contextmanager
    def handoff(self,index,suite):
        self.advance(index,True)
        # Case-local path is outside evidence, on tmpfs; only exact original
        # human credential files and named public readback inputs are accepted.
        with tempfile.TemporaryDirectory(dir=self.private) as path:
            directory=Path(path); expected=expected_handoff(suite)
            deadline=time.monotonic()+600; total=0; guest_failed=False; offered=False
            while True:
                line=self.line(deadline); total+=len(line)
                if total>65536: raise RuntimeError('oversized handoff')
                if line.startswith(b'ITEM '):
                    offered=True; accept_item(directory,expected,line)
                elif line==b'READY': break
                elif line.startswith(b'FULL-END '):
                    refusals = {f'FULL-END {index} blocked-owner'.encode():'site-owner',
                                f'FULL-END {index} blocked-first-use'.encode():'shared-first-use'}
                    if not offered and not guest_failed:
                        if line in refusals:
                            raise FixtureConflict(refusals[line])
                        if suite == 'homeassistant-sso':
                            for step in HA_HANDOFF:
                                if line == f'FULL-END {index} {step}'.encode():
                                    raise CaseFailure('fixture-handoff',step)
                    raise RuntimeError('guest fixture failed before handoff')
                elif line.startswith(b'FAILED '): guest_failed=True  # never include the payload in evidence
                elif line not in (b'',b'P0-OBSERVER-STARTED'): raise RuntimeError('unexpected fixture phase')
            if guest_failed or expected: raise RuntimeError('incomplete guest fixture')
            install_site_trust(directory,fixture_inputs(suite)[2])
            env={**os.environ,'HOME':path,'PW_SITE':path,'PW_WEB_PORT':str(self.web),'PW_MAIL_PORT':str(self.mail)}
            try:
                yield env
            finally:
                if suite=='qbt-terminal': self.sock.sendall(b'done\n')
                until=time.monotonic()+660
                ok=False; witnessed=False
                while True:
                    line=self.line(until)
                    if line.startswith(b'FULL-END '):
                        ok=line==f'FULL-END {index} ok'.encode(); break
                    if line.startswith(b'FAILED '):
                        guest_failed=True
                        continue
                    if witnessed: raise RuntimeError('duplicate guest witness')
                    if suite=='forgejo-sso' and re.fullmatch(rb'FORGEJO-RETURNED [1-9][0-9]{0,18}',line): witnessed=True
                    elif suite=='element-sso' and line==b'MAS-LINKED': witnessed=True
                    elif suite=='kopia-sso' and re.fullmatch(rb'KOPIA-VERIFIED [a-f0-9]{32} [a-f0-9]{64}',line):
                        if line.split()[1] != (directory/'kopia-receipt-id').read_bytes().strip():
                            raise RuntimeError('missing independent guest readback')
                        witnessed=True
                    else: raise RuntimeError('unrecognized observer result')
                if guest_failed or not ok or (suite in ('forgejo-sso','element-sso','kopia-sso') and not witnessed):
                    raise RuntimeError('missing independent guest readback')


@contextmanager
def fresh(image, number, scratch, suites, *, rtc=False, legacy_boot=False, disjoint=False, files=False, social=False, importer=False, operators=False, board=False, desk=False, chore=False, home=False, terminal=False, media=False):
    if media and not terminal: raise ValueError('incompatible media profile')
    if terminal and (not home or not rtc or not os.access('/dev/vhost-vsock',os.R_OK|os.W_OK)):
        raise ValueError('terminal transfer requires cumulative profile and private RTC/vsock transport')
    if home and not chore: raise ValueError('incompatible Home Assistant profile')
    if chore and not desk: raise ValueError('incompatible DoneTick profile')
    if desk and not board: raise ValueError('incompatible Desk profile')
    if board and not operators: raise ValueError('incompatible board profile')
    if operators and not importer: raise ValueError('incompatible operator profile')
    if importer and not social: raise ValueError('incompatible importer profile')
    if social and not files: raise ValueError('incompatible social profile')
    if files and not disjoint: raise ValueError('incompatible Files profile')
    if legacy_boot and disjoint: raise ValueError('incompatible fixed site profiles')
    if legacy_boot and suites:
        raise ValueError('draft-only commissioning is for boot diagnostics only')
    with vm_slot(), tempfile.TemporaryDirectory(dir=scratch,prefix=f'full-{number}-') as work, tempfile.TemporaryDirectory(dir='/dev/shm',prefix='p0-full-') as private:
        admit(scratch)
        w,p=Path(work),Path(private); disk=w/'site.raw'; qmp=p/'qmp'; vf=w/'vars.fd'
        with disk.open('xb') as f: f.truncate(DISK*1048576)
        sp.run(['/usr/sbin/mke2fs','-q','-F','-m','0','-L','P0SITE','-t','ext4',disk],check=True)
        shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd',vf)
        (p/'notice').write_text('Disposable browser test site.\n')
        sp.run([IMAGE/'build-profile.sh','policy','--owner-login','labowner','--owner-email','labowner@p0.invalid',
                '--private-owner-mail','--planka-notice',p/'notice',
                '--full-stack-sso' if legacy_boot else ('--full-stack-sso-media' if media else '--full-stack-sso-transfer' if terminal else '--full-stack-sso-home' if home else '--full-stack-sso-chore' if chore else '--full-stack-sso-desk' if desk else '--full-stack-sso-board' if board else '--full-stack-sso-operators' if operators else '--full-stack-sso-importer' if importer else '--full-stack-sso-social' if social else '--full-stack-sso-files' if files else '--full-stack-sso-cases' if disjoint else '--full-stack-sso-mail'),'--smbios',p/'policy'],check=True)
        observer(p/'observer',suites,disjoint=disjoint,files=files,social=social,importer=importer,operators=operators,board=board,desk=desk,chore=chore,home=home,terminal=terminal,media=media)
        web,mail=unused_port(),unused_port()
        while web==mail: mail=unused_port()
        forwards=f'restrict=on,hostfwd=tcp:127.0.0.1:{web}-10.0.2.15:443,hostfwd=tcp:127.0.0.1:{mail}-10.0.2.15:2993'
        network=['-nic',f'user,model=virtio-net-pci,mac=52:54:00:70:00:01,{forwards}']
        cid = None
        if terminal:
            cid = 10000+secrets.randbelow(2**30)
            network=['-device','pcie-root-port,id=p0webport,chassis=1',
                     '-netdev',f'user,id=p0web,{forwards}',
                     '-device',f'virtio-net-pci,bus=p0webport,netdev=p0web,id={RESTRICTED},mac=52:54:00:70:00:01',
                     '-device',f'vhost-vsock-pci,guest-cid={cid}']
        host,guest = socket.socketpair()
        phases=set()
        with host, guest, Timeline(scratch,number,phases) as timeline:
            lan_args = []
            credentials = {'p0-full-actor-check': (HERE/'actor_guard.py').read_bytes()} if suites else {}
            if 'localmail-sso' in suites.values():
                credentials['p0-mail-envelope-test'] = (JOURNEYS/'mailserver/envelope.py').read_bytes()
            if terminal and suites:
                for key,name in [('p0-qbt-bridge','bridge.py'),('p0-qbt-native-guest','native-guest.py')]:
                    credentials[key]=(JOURNEYS/'qbittorrent'/name).read_bytes()
            imports = tuple(credentials)
            if rtc:
                verify_private_lan()
                lan_args = ['-netdev','tap,id=rtclan,ifname=rtcpeer,script=no,downscript=no',
                            '-device','virtio-net-pci,netdev=rtclan,mac=02:00:00:52:54:02']
                if terminal:
                    lan_args = ['-device','pcie-root-port,id=p0rtcport,chassis=2',*lan_args[:-1],
                                lan_args[-1]+f',bus=p0rtcport,id={RTC}']
                credentials['p0-rtc-lan-v1'] = b'v1 02:00:00:52:54:02 172.31.251.2/30\n'
            args=['qemu-system-x86_64','-nodefaults','-machine','q35,accel=kvm','-cpu','host',
                  '-smp','6','-m',str(RAM),'-display','none','-monitor','none','-serial','stdio',
                  '-chardev',f'socket,id=wire,fd={guest.fileno()}','-serial','chardev:wire',
                  '-qmp',f'unix:{qmp},server=on,wait=off',*network,
                  '-drive',f'if=pflash,format=raw,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.fd',
                  '-drive',f'if=pflash,format=raw,file={vf}',
                  '-drive',f'if=none,id=root,format=qcow2,readonly=on,file={image}',
                  '-device','virtio-blk-pci,drive=root,bootindex=1','-drive',f'if=virtio,format=raw,file={disk}',
                  '-smbios',(p/'policy').read_text().strip(),*lan_args,*diagnostics('full-sso',p/'observer',86400,independent=True,observer_uart=True,public_credentials=credentials,import_credentials=imports)]
            print(f'Site {number}: live boot timeline {timeline.path}',flush=True)
            proc=sp.Popen(args,pass_fds=(guest.fileno(),),stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.DEVNULL)
            guest.close()
            reader=threading.Thread(target=observe_boot,args=(proc.stdout,phases),daemon=True)
            try:
                reader.start(); timeline.event('vm-launched')
                session=Session(host,p,web,mail,timeline)
                try: session.ready()
                except Exception:
                    timeline.event('readiness-not-reached'); raise
                session.rtc = rtc
                session.disjoint = disjoint
                session.files = files
                session.social = social
                session.importer = importer
                session.operators = operators
                session.board = board
                session.desk = desk
                session.chore = chore
                session.home = home
                session.media = media
                session.terminal, session.qmp, session.cid, session.terminal_open = terminal, qmp, cid, False
                yield session
                if suites and session.line(time.monotonic()+30) != b'FULL-COMPLETE':
                    raise RuntimeError('guest did not finish the case sequence')
            finally:
                try: timeline.event('shutdown-requested')
                finally: failure=stop_vm(proc,qmp,timeout=260)
                reader.join(timeout=5)
                if not reader.is_alive(): proc.stdout.close()
                timeline.event('shutdown-failed' if failure else 'shutdown-clean',console_phases=sorted(phases.copy()))
                if failure: raise RuntimeError('unclean full-site shutdown: '+failure)
                print(f'Site {number}: clean ACPI shutdown',flush=True)
