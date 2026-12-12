#!/usr/bin/env python3
"""Run the browser journey on a new site. Only loopback forwards; no guest Internet."""
import argparse
import base64
import contextlib
import fcntl
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess as sp
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
IMAGE = HERE.parents[2] / 'image'
sys.path.insert(0, str(IMAGE))
from ovmf_test import diagnostics, FIRMWARE, powerdown


def unused_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def vm_slot(*, timeout=1200):
    # Each guest can grow to 16 GiB and imports cold OCI layers from shared
    # media. Bound only our local fixture concurrency; do not stop other VMs.
    state = Path.home() / '.local/state/p0-qualification'
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with contextlib.ExitStack() as locks:
        slots = []
        for number in range(2):
            fd = os.open(state / f'journey-vm-{number}.lock', os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
            locks.callback(os.close, fd)
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_nlink != 1 or stat.S_IMODE(meta.st_mode) != 0o600:
                raise RuntimeError('invalid private VM slot')
            slots.append(fd)
        deadline = time.monotonic() + timeout
        while True:
            for fd in slots:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                yield
                return
            if time.monotonic() >= deadline:
                raise RuntimeError('disposable VM slots are busy')
            time.sleep(1)


def observe_boot(stream, seen):
    # Drain the primary serial port but retain only fixed boot-phase categories.
    # UART1 remains the private credential handoff, never a log source.
    markers = {b'BdsDxe: failed to load': 'uefi-load-failed', b'UEFI Interactive Shell': 'uefi-shell',
               b'Linux version ': 'linux', b'Welcome to Debian': 'debian',
               b'You are in emergency mode': 'emergency-mode', b'Kernel panic': 'kernel-panic',
               b'Reached target multi-user.target': 'multi-user', b'p0-cold-observe.service': 'observer-unit',
               b'Stopping p0v3-vm-sidekiq.service': 'stopping-sidekiq',
               b'Stopped p0v3-vm-sidekiq.service': 'stopped-sidekiq',
               b'Stopping p0v3-vm-postgres.service': 'stopping-postgres',
               b'Stopped p0v3-vm-postgres.service': 'stopped-postgres',
               b'Unmounted var-lib-p0.mount': 'site-unmounted', b'System Power Off': 'power-off'}
    suffix = b''
    while chunk := stream.read1(4096):
        data = suffix + chunk
        for marker, category in markers.items():
            if marker in data:
                seen.add(category)
        suffix = data[-80:]


def stop_vm(proc, qmp, *, timeout=120):
    """Stop one disposable guest and return a fixed failure category, if any."""
    if proc.poll() is not None:
        return 'premature exit'
    reason = 'ACPI request failed'
    try:
        powerdown(qmp, deadline=time.monotonic()+5)
        # Several databases and the import store can still be flushing. Give
        # the running guest a bounded graceful stop, never credit a kill.
        reason = 'ACPI shutdown timed out'
        return 'nonzero exit' if proc.wait(timeout=timeout) else None
    except (OSError, RuntimeError, ValueError, sp.TimeoutExpired):
        proc.kill(); proc.wait()
        return reason


def fixture_inputs(suite):
    """Commissioning choices and exact client handoff; no VM lifecycle here."""
    native_only = suite in ('homeassistant-direct','grafana-direct','forgejo','forgejo-direct','sogo','localmail','localmail-direct','wiki-direct','jellyfin','jellyfin-direct','jupyterhub-direct','planka','mastodon','mastodon-direct','seafile-direct','onlyoffice-direct','donetick-direct','donetick-stock','element-direct','livekit-direct','erpnext-direct','firefly-direct')
    if suite in ('seafile-direct','seafile-sso'):
        roster = ['--seafile-roster','filesreader','filesoutsider']; cas = ('edge','seafile')
        roles = ('owner','reader','outsider'); kinds = ('native',) if native_only else ('issuer','mailbox')
        if not native_only: cas += ('identity',)
    elif suite == 'onlyoffice-sso':
        roster = ['--seafile-roster','filesreader','filesoutsider']; cas = ('identity','edge','seafile','onlyoffice-office')
        roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'onlyoffice-direct':
        roster = ['--seafile-roster','filesreader','filesoutsider']; cas = ('edge','seafile','onlyoffice-office')
        roles = ('owner','reader','outsider'); kinds = ('native',)
    elif suite in ('seafile','onlyoffice'):
        roster = ['--seafile-roster','filesreader','filesoutsider']
        cas = ('identity','edge','seafile'); roles = ('owner','reader','outsider'); kinds = ('issuer','native','mailbox')
        if suite == 'onlyoffice': cas += ('onlyoffice-office',)
    elif suite == 'mastodon-sso':
        roster = ['--social-sso-roster']; cas = ('identity','edge'); roles = ('owner','reader','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite in ('mastodon','mastodon-direct'):
        roster = []; cas = ('edge',); roles = ('owner','reader','outsider'); kinds = ('native',)
    elif suite == 'planka-sso':
        roster = ['--board-sso-roster']; cas = ('identity','edge')
        roles = ('owner','member-a','member-b','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'planka':
        roster = []; cas = ('edge',); roles = ('owner',); kinds = ('native',)
    elif suite in ('jellyfin','jellyfin-direct'):
        roster = []; cas = ('edge',); roles = (); kinds = ()
    elif suite == 'jellyfin-sso':
        roster = ['--media-sso-roster']; cas = ('edge','identity'); roles = ('owner','reader','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite in ('localmail','localmail-direct'):
        roster = ['--sogo-local-delivery']; cas = ('sogo','edge'); roles = ('owner','reader','outsider'); kinds = ('native',)
    elif suite == 'localmail-sso':
        roster = ['--sogo-sso-delivery']; cas = ('sogo','edge','identity'); roles = ('owner','reader','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'sogo-sso':
        roster = ['--sogo-sso-drafts']; cas = ('sogo','edge','identity'); roles = ('owner','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'sogo':
        roster = ['--sogo-private-drafts']; cas = ('sogo','edge'); roles = ('owner','outsider'); kinds = ('native',)
    elif suite == 'forgejo-sso':
        roster = ['--forgejo-sso-roster']; cas = ('identity','edge'); roles = ('owner','reader','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite in ('forgejo','forgejo-direct'):
        roster = ['--forgejo-roster']; cas = ('edge',); roles = ('owner','collaborator','nonmember'); kinds = ('initial',)
    elif suite in ('donetick-direct','donetick-stock'):
        roster = ['--donetick-native-roster','taskdoer','taskvisitor']; cas = () if suite=='donetick-stock' else ('edge',); roles = ('owner','reader','outsider'); kinds = ('native',)
    elif suite == 'jellyfin-case-sso':
        roster=[];cas=('identity','edge');roles=('reader','outsider','nonmember');kinds=('issuer','mailbox')
    elif suite == 'qbt-terminal':
        roster=[]; cas=('identity','edge'); roles=('owner','outsider'); kinds=('issuer','mailbox')
    elif suite == 'donetick-sso':
        roster = ['--donetick-roster','taskdoer','taskvisitor']; cas = ('identity','edge'); roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'donetick':
        roster = ['--donetick-roster','taskdoer','taskvisitor']; cas = ('identity','edge'); roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox','native')
    elif suite == 'firefly-sso':
        roster = ['--finance-sso-roster','ledgerwriter','ledgerpeer','ledgerdenied']; cas = ('finance-ingress','identity','edge'); roles = ('owner','outsider','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'firefly-direct':
        roster = ['--finance-native-roster','ledgerwriter','ledgerpeer']; cas = ('finance-ingress','edge'); roles = ('owner','outsider'); kinds = ('native',)
    elif suite == 'firefly':
        roster = ['--finance-peer','ledgerpeer']; cas = ('finance-ingress','identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'erpnext-direct':
        roster = ['--erp-native-roster','deskvisitor']; cas = ('edge',); roles = ('owner','outsider'); kinds = ('native',)
    elif suite == 'erpnext-sso':
        roster = ['--erp-roster','deskvisitor']; cas = ('identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'erpnext':
        roster = ['--erp-roster','deskvisitor']; cas = ('identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox','native')
    elif suite == 'jupyterhub-direct':
        roster = ['--hub-native-roster']; cas = ('edge',); roles = ('member-a','member-b','outsider'); kinds = ('native',)
    elif suite in ('jupyterhub-sso','jupyter-notebook-sso'):
        roster = ['--hub-sso-roster']; cas=('identity','edge')
        roles = ('member-a','outsider') if suite=='jupyter-notebook-sso' else ('member-a','member-b','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'jupyterhub':
        roster = ['--hub-roster']; cas = ('identity','edge'); roles = ('member-a','member-b','outsider'); kinds = ('issuer','mailbox','native')
    elif suite == 'grafana-sso':
        roster = ['--grafana-sso-roster','dashmaint','dashviewer']; cas = ('identity','edge'); roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'grafana-direct':
        roster = ['--grafana-native-roster','dashmaint','dashviewer']; cas = ('edge',); roles = ('owner','reader'); kinds = ('native',)
    elif suite == 'grafana':
        roster = ['--grafana-roster','dashmaint','dashviewer']; cas = ('identity','edge'); roles = ('owner','reader'); kinds = ('issuer','mailbox','native')
    elif suite == 'alertmanager':
        roster = ['--alertmanager-excluded','alertsvisitor']; cas = ('identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox')
    elif suite in ('prometheus', 'node-exporter-sso', 'crowdsec', 'kopia-sso'):
        roster = ['--prometheus-roster']; cas = ('identity','edge'); roles = ('owner','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'searxng':
        roster = ['--search-roster','searchreader','searchvisitor']
        cas = ('identity','edge'); roles = ('reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'wiki-direct':
        roster=['--wiki-native-roster']; cas=('edge','wikijs'); roles=('member-a','member-b','nonmember'); kinds=('native',)
    elif suite == 'wikijs':
        roster = ['--wiki-roster','handbookalice','handbookbob','handbookvisitor']
        cas = ('identity','edge'); roles = ('member-a','member-b','nonmember'); kinds = ('issuer','mailbox')
    elif suite == 'homeassistant-sso':
        roster = ['--home-sso-roster']; cas = ('identity','edge'); roles = ('owner','reader','outsider'); kinds = ('issuer','mailbox')
    elif suite == 'homeassistant-direct':
        roster = []; cas = ('edge',); roles = (); kinds = ()
    elif suite == 'homeassistant':
        roster = []; cas = ('identity','edge'); roles = ('owner',); kinds = ('issuer','mailbox')
    elif suite == 'ntfy':
        roster = ['--ntfy-roster','ntfyreader','ntfyvisitor']
        cas = ('identity','edge'); roles = ('subscriber','visitor'); kinds = ('issuer','token','mailbox')
    elif suite in ('element-direct','livekit-direct'):
        roster=[]; cas=('edge',); roles=('member-a','member-b','nonmember'); kinds=('native',)
    elif suite in ('element','element-sso','livekit','livekit-sso'):
        roster = ['--element-roster','chatalice','chatbob','chatvisitor']
        cas = ('identity','edge'); roles = ('member-a','member-b','nonmember'); kinds = ('issuer','mailbox')
    else: raise ValueError('unknown site fixture')
    return native_only, roster, cas, roles, kinds


def expected_handoff(suite, *, metrics_workload=False):
    native_only, _, cas, roles, kinds = fixture_inputs(suite)
    expected = {f'{r}-{k}' for r in roles for k in kinds} | {f'{n}-ca.pem' for n in cas}
    if not native_only: expected.add('mail-ca.pem')
    if suite.startswith('localmail'): expected.add('envelope-result')
    if metrics_workload: expected.add('metrics-baseline')
    extra = {'donetick-stock':'chore-origin', 'element-sso':'element-sub', 'firefly-sso':'finance-sub',
             'erpnext-sso':'erp-owner-name', 'forgejo-sso':'forgejo-subs', 'grafana-sso':'grafana-subs',
             'homeassistant-sso':'home-ids', 'jupyterhub-sso':'hub-subject', 'mastodon-sso':'social-bindings',
             'jellyfin-sso':'media-subjects', 'jellyfin-case-sso':'media-subjects', 'ntfy':'publisher'}
    if suite in extra: expected.add(extra[suite])
    return expected


def accept_item(directory, expected, line):
    # Neither an unrecognized filename nor the payload belongs in an exception or log.
    fields = line.split(b' ')
    if len(fields) != 3 or fields[0] != b'ITEM' or not fields[1].isascii():
        raise ValueError('invalid guest fixture item')
    name = fields[1].decode('ascii')
    if name not in expected:
        raise ValueError('unexpected or duplicate guest fixture item')
    data = base64.b64decode(fields[2], validate=True)
    with (directory/name).open('xb') as f:
        f.write(data)
    expected.remove(name)


def install_site_trust(directory, cas):
    nss = directory/'.pki/nssdb'; nss.mkdir(parents=True)
    sp.run(['certutil','-N','-d',f'sql:{nss}','--empty-password'],check=True)
    for name in cas:
        sp.run(['certutil','-A','-d',f'sql:{nss}','-t','C,,','-n',name,'-i',directory/f'{name}-ca.pem'],check=True)
    modern_nss = directory/'.local/share/pki/nssdb'
    modern_nss.parent.mkdir(parents=True)
    modern_nss.symlink_to(nss, target_is_directory=True)


@contextlib.contextmanager
def fixture(root, scratch, suite='seafile', *, metrics_workload=False, social_trace=False, board_trace=False, social_phone_trace=False):
    if social_trace and suite != 'mastodon-direct': raise ValueError('social trace requires generated direct Mastodon')
    if social_phone_trace and (social_trace or suite not in ('mastodon-direct','mastodon-sso')):
        raise ValueError('phone trace requires a generated Mastodon phone fixture')
    if board_trace and suite != 'planka-sso': raise ValueError('board trace requires board SSO')
    if metrics_workload and suite != 'grafana': raise ValueError('metrics workload requires the Grafana roster')
    office_trace = suite in ('onlyoffice-direct', 'onlyoffice-sso')
    native_only, roster, cas, roles, kinds = fixture_inputs(suite)
    os.umask(0o077)
    with vm_slot(), tempfile.TemporaryDirectory(prefix='pw-site-', dir=scratch) as work, tempfile.TemporaryDirectory(prefix='p0-pw-', dir='/dev/shm') as private:
        disk = Path(work) / 'site.raw'
        with disk.open('xb') as f:
            f.truncate(48 << 30)
        sp.run(['mke2fs', '-q', '-F', '-m', '0', '-L', 'P0SITE', '-t', 'ext4', disk], check=True)
        p = Path(private)
        (p/'notice').write_text('Disposable browser test site.\n')
        sp.run([IMAGE/'build-profile.sh','policy','--owner-login','labowner','--owner-email','labowner@p0.invalid',
                '--planka-notice',p/'notice',*([] if native_only else ['--private-owner-mail']),*roster,'--smbios',p/'policy'], check=True)
        varsfile = Path(work) / 'vars.fd'
        shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd', varsfile)
        web, mail = unused_port(), unused_port()
        while web == mail:
            mail = unused_port()
        mail_forward = '' if native_only else f',hostfwd=tcp:127.0.0.1:{mail}-10.0.2.15:2993'
        handoff, qmp = p/'wire', p/'qmp'
        args = ['qemu-system-x86_64','-nodefaults','-machine','q35,accel=kvm','-cpu','host','-smp','6','-m','16384',
                '-display','none','-monitor','none','-serial','stdio','-serial',f'file:{handoff}',
                '-qmp',f'unix:{qmp},server=on,wait=off','-nic',f'user,model=virtio-net-pci,mac=52:54:00:70:00:01,restrict=on,hostfwd=tcp:127.0.0.1:{web}-10.0.2.15:443{mail_forward}',
                '-drive',f'if=pflash,format=raw,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.fd','-drive',f'if=pflash,format=raw,file={varsfile}',
                '-drive',f'if=none,id=p0-root,format=qcow2,readonly=on,file={root}',
                '-device','virtio-blk-pci,drive=p0-root,bootindex=1',
                '-drive',f'if=virtio,format=raw,file={disk}',
                '-smbios',(p/'policy').read_text().strip(), *diagnostics(suite, HERE/'guest.sh', 900, independent=True, observer_uart=True,
                    public_credentials={'p0-mail-envelope-test': (HERE.parent/'mailserver'/'envelope.py').read_bytes()} if suite.startswith('localmail') else {'p0-social-people': (HERE.parent/'mastodon'/'people.rb').read_bytes()} if suite in ('mastodon','mastodon-direct') else None,
                    import_credentials=('p0-mail-envelope-test',) if suite.startswith('localmail') else ('p0-social-people',) if suite in ('mastodon','mastodon-direct') else ('p0-commission-v1',) if suite in ('grafana','grafana-direct') else (),
                    observer_args=('metrics',) if metrics_workload else ('stock-phone-trace',) if social_phone_trace else ('trace',) if social_trace or board_trace or office_trace else ())]
        if suite.startswith('livekit'):
            # The harness attaches a real, isolated /30 tap. The guest owns its own
            # media address/listener; no ICE candidate or WebRTC API is rewritten.
            start = args.index('-smbios') + 2
            args[start:] = ['-netdev','tap,id=rtclan,ifname=rtcpeer,script=no,downscript=no',
                '-device','virtio-net-pci,netdev=rtclan,mac=02:00:00:52:54:02',
                *diagnostics('element-direct' if native_only else 'element', HERE/'guest.sh', 900, independent=True, observer_uart=True,
                    public_credentials={'p0-rtc-lan-v1': b'v1 02:00:00:52:54:02 172.31.251.2/30\n'})]
        started = time.monotonic()
        proc = sp.Popen(args, stdin=sp.DEVNULL, stdout=sp.PIPE)
        boot_seen = set()
        console_reader = threading.Thread(target=observe_boot, args=(proc.stdout, boot_seen), daemon=True)
        console_reader.start()
        forge_witness = None
        completed = False
        waiting = None
        try:
            print(f'Commissioning disposable {suite} VM', flush=True)
            while time.monotonic()-started < 900 and proc.poll() is None:
                wire = handoff.read_bytes() if handoff.exists() else b''
                if len(wire) > 65536:
                    raise RuntimeError('oversized VM handoff')
                matches = re.findall(rb'^P0-WAIT (no-jobs|p0[-.a-z0-9]+(?: p0[-.a-z0-9]+){0,11})\r?$', wire, re.M)
                if matches and matches[-1] != waiting:
                    waiting = matches[-1]
                    print('VM waiting for: ' + waiting.decode('ascii'), flush=True)
                if b'FAILED ' in wire:
                    reason = re.search(rb'FAILED (line [0-9]+|p0[-.a-z0-9 ]+)\r?\n', wire)
                    raise RuntimeError('guest fixture failed: ' + (reason[1].decode() if reason else 'observer error'))
                ready = wire.find(b'\nREADY\n')
                if ready >= 0:
                    wire = wire[:ready+len(b'\nREADY\n')]
                    break
                time.sleep(1)
            else:
                status = proc.poll()
                if status is not None:
                    raise RuntimeError(f'VM exited before qualification handoff (status {status})')
                phase = 'observer started' if b'\nP0-OBSERVER-STARTED\n' in wire else 'no observer marker'
                boot = ','.join(sorted(boot_seen.copy())) or 'no console witness'
                raise RuntimeError(f'VM failed to commission before deadline ({phase}; {boot})')
            expected = expected_handoff(suite, metrics_workload=metrics_workload)
            # Firmware can write ANSI terminal initialization to the second UART before Linux.
            payload = wire[wire.index(b'ITEM '):]
            for line in payload.splitlines()[:-1]:
                accept_item(p, expected, line)
            if expected:
                raise ValueError('incomplete guest fixture')
            if suite == 'forgejo-sso':
                forge_witness = handoff.open('rb'); forge_witness.seek(len(wire))
            if suite not in ('element-sso','kopia-sso') and not (social_trace or board_trace or office_trace or social_phone_trace): handoff.unlink()
            # Chromium uses the NSS user database; do not change the host user's trust store.
            install_site_trust(p, cas)
            print(f'VM ready ({time.monotonic()-started:.1f}s)', flush=True)
            try:
                env = {**os.environ, 'HOME':private, 'PW_SITE':private,'PW_WEB_PORT':str(web),'PW_MAIL_PORT':str(mail)}
                if suite.startswith('livekit'): env['PW_LIVEKIT_MODE']='direct' if native_only else 'sso'
                if suite=='wiki-direct': env['PW_WIKI_MODE']='direct'
                if suite in ('sogo-sso','localmail-sso'): env['PW_SOGO_MODE']='sso'
                if suite=='localmail-sso': env['PW_SOGO_DELIVERY']='sso'
                if suite in ('seafile-direct','seafile-sso'): env['PW_FILES_MODE'] = suite.removeprefix('seafile-')
                yield env
            finally:
                if office_trace:
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(4096)
                    lines = [line for line in result.splitlines()
                             if re.fullmatch(rb'OFFICE-OBS (?:callback|tls|converter|storage|ledger) [a-z0-9 -]{1,130}',line)]
                    for line in sorted(set(lines))[-12:]: print(line.decode(),flush=True)
                if board_trace:
                    time.sleep(2)
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(300)
                    for line in result.splitlines():
                        if re.fullmatch(rb'BOARD-OIDC [A-Za-z0-9 -]{1,120}',line): print(line.decode(),flush=True)
                if social_trace:
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(1600)
                    for line in result.splitlines():
                        if re.fullmatch(rb'SOCIAL-ERROR [ A-Za-z0-9:/_.-]{1,1100}',line):
                            print(line.decode(),flush=True)
                if social_phone_trace:
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(4096)
                    for line in result.splitlines():
                        if re.fullmatch(rb'SOCIAL-PHONE (?:authorize|token|verify|home) [1-5][0-9]{2}',line):
                            print(line.decode('ascii'),flush=True)
            if forge_witness is not None:
                marker = b''
                for _ in range(12):
                    marker += forge_witness.read(64)
                    if marker.endswith(b'\n') or len(marker) > 64: break
                    time.sleep(1)
                result = re.fullmatch(rb'FORGEJO-RETURNED ([1-9][0-9]{0,18})\n',marker)
                if not result: raise RuntimeError('missing two-login, subject-bound Forgejo native row witness')
                print('Forgejo returning non-admin native ID:',int(result[1]),flush=True)
            if suite == 'kopia-sso':
                expected_id = (p/'kopia-receipt-id').read_text().strip().encode('ascii')
                if not re.fullmatch(rb'[a-f0-9]{32}',expected_id): raise RuntimeError('invalid browser receipt ID')
                for _ in range(40):
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); trailer=f.read(160)
                    result=re.fullmatch(rb'KOPIA-VERIFIED ([a-f0-9]{32}) ([a-f0-9]{64})\n',trailer)
                    if result and result[1]==expected_id:
                        print('Kopia independent snapshot and repository digest:',result[2].decode(),flush=True)
                        break
                    if trailer.startswith(b'FAILED '): raise RuntimeError('native Kopia readback failed')
                    time.sleep(1)
                else: raise RuntimeError('missing native Kopia readback')
            if suite == 'element-sso':
                for _ in range(12):
                    if handoff.read_bytes().endswith(b'\nMAS-LINKED\n'): break
                    time.sleep(1)
                else: raise RuntimeError('missing read-only MAS upstream subject witness')
                print('MAS: non-admin link matches commissioned issuer subject',flush=True)
            completed = True
        finally:
            if forge_witness is not None: forge_witness.close()
            # Mastodon's worker and database can stop in sequence. Each unit
            # has a 120 s systemd stop budget; allow both plus shutdown IO.
            social = suite.startswith('mastodon')
            stop_failure = stop_vm(proc, qmp, timeout=260 if social else 120)
            console_reader.join(timeout=5)
            if not console_reader.is_alive():
                proc.stdout.close()
            if stop_failure and social:
                phases = sorted(k for k in boot_seen.copy()
                                if k.startswith(('stopping-', 'stopped-')) or k in {'site-unmounted', 'power-off'})
                print('VM shutdown observation: ' + (','.join(phases) or 'no shutdown witness'), flush=True)
            if completed:
                if stop_failure is not None:
                    raise RuntimeError('disposable VM did not exit cleanly after qualification: ' + stop_failure)
                print('VM teardown: clean exit', flush=True)


if __name__ == '__main__':
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('image', type=Path); a.add_argument('scratch', type=Path)
    args = a.parse_args()
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True)) as env:
        sp.run(['node',HERE/'journey.cjs'],env=env,check=True,timeout=600)
