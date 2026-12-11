#!/usr/bin/env python3
"""Run the browser journey on a new site. Only loopback forwards; no guest Internet."""
import argparse
import base64
import contextlib
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import tempfile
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
def fixture(root, scratch, suite='seafile', *, metrics_workload=False, social_trace=False, board_trace=False):
    if social_trace and suite != 'mastodon-direct': raise ValueError('social trace requires generated direct Mastodon')
    if board_trace and suite != 'planka-sso': raise ValueError('board trace requires board SSO')
    if metrics_workload and suite != 'grafana': raise ValueError('metrics workload requires the Grafana roster')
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
    elif suite == 'jupyterhub-sso':
        roster = ['--hub-sso-roster']; cas = ('identity','edge'); roles = ('member-a','member-b','outsider'); kinds = ('issuer','mailbox')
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
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='pw-site-', dir=scratch) as work, tempfile.TemporaryDirectory(prefix='p0-pw-', dir='/dev/shm') as private:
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
                '-display','none','-monitor','none','-serial','null','-serial',f'file:{handoff}',
                '-qmp',f'unix:{qmp},server=on,wait=off','-nic',f'user,model=virtio-net-pci,mac=52:54:00:70:00:01,restrict=on,hostfwd=tcp:127.0.0.1:{web}-10.0.2.15:443{mail_forward}',
                '-drive',f'if=pflash,format=raw,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.fd','-drive',f'if=pflash,format=raw,file={varsfile}',
                '-drive',f'if=virtio,format=qcow2,readonly=on,file={root}','-drive',f'if=virtio,format=raw,file={disk}',
                '-smbios',(p/'policy').read_text().strip(), *diagnostics(suite, HERE/'guest.sh', 900, independent=True, observer_uart=True,
                    public_credentials={'p0-mail-envelope-test': (HERE.parent/'mailserver'/'envelope.py').read_bytes()} if suite.startswith('localmail') else {'p0-social-people': (HERE.parent/'mastodon'/'people.rb').read_bytes()} if suite in ('mastodon','mastodon-direct') else None,
                    import_credentials=('p0-mail-envelope-test',) if suite.startswith('localmail') else ('p0-social-people',) if suite in ('mastodon','mastodon-direct') else ('p0-commission-v1',) if suite in ('grafana','grafana-direct') else (),
                    observer_args=('metrics',) if metrics_workload else ('trace',) if social_trace or board_trace else ())]
        if suite.startswith('livekit'):
            # The harness attaches a real, isolated /30 tap. The guest owns its own
            # media address/listener; no ICE candidate or WebRTC API is rewritten.
            start = args.index('-smbios') + 2
            args[start:] = ['-netdev','tap,id=rtclan,ifname=rtcpeer,script=no,downscript=no',
                '-device','virtio-net-pci,netdev=rtclan,mac=02:00:00:52:54:02',
                *diagnostics('element-direct' if native_only else 'element', HERE/'guest.sh', 900, independent=True, observer_uart=True,
                    public_credentials={'p0-rtc-lan-v1': b'v1 02:00:00:52:54:02 172.31.251.2/30\n'})]
        started = time.monotonic()
        proc = sp.Popen(args)
        forge_witness = None
        try:
            print(f'Commissioning disposable {suite} VM', flush=True)
            while time.monotonic()-started < 900 and proc.poll() is None:
                wire = handoff.read_bytes() if handoff.exists() else b''
                if len(wire) > 65536:
                    raise RuntimeError('oversized VM handoff')
                if b'FAILED ' in wire:
                    import re
                    reason = re.search(rb'FAILED (line [0-9]+|p0[-.a-z0-9 ]+)\r?\n', wire)
                    raise RuntimeError('guest fixture failed: ' + (reason[1].decode() if reason else 'observer error'))
                ready = wire.find(b'\nREADY\n')
                if ready >= 0:
                    wire = wire[:ready+len(b'\nREADY\n')]
                    break
                time.sleep(1)
            else:
                raise RuntimeError('VM exited or failed to commission before deadline')
            expected = {f'{r}-{k}' for r in roles for k in kinds} | {f'{n}-ca.pem' for n in cas}
            if not native_only: expected.add('mail-ca.pem')
            if suite.startswith('localmail'): expected.add('envelope-result')
            if metrics_workload: expected.add('metrics-baseline')
            if suite == 'donetick-stock': expected.add('chore-origin')
            if suite == 'element-sso': expected.add('element-sub')
            if suite == 'firefly-sso': expected.add('finance-sub')
            if suite == 'forgejo-sso': expected.add('forgejo-subs')
            if suite == 'grafana-sso': expected.add('grafana-subs')
            if suite == 'homeassistant-sso': expected.add('home-ids')
            if suite == 'jupyterhub-sso': expected.add('hub-subject')
            if suite == 'mastodon-sso': expected.add('social-bindings')
            if suite == 'jellyfin-sso': expected.add('media-subjects')
            if suite == 'ntfy': expected.add('publisher')
            # Firmware can write ANSI terminal initialization to the second UART before Linux.
            payload = wire[wire.index(b'ITEM '):]
            for line in payload.splitlines()[:-1]:
                marker, key, value = line.split(b' ')
                name = key.decode('ascii'); expected.remove(name)
                if marker != b'ITEM':
                    raise ValueError('invalid handoff marker')
                (p/name).write_bytes(base64.b64decode(value, validate=True))
            if expected:
                raise ValueError('incomplete guest fixture')
            if suite == 'forgejo-sso':
                forge_witness = handoff.open('rb'); forge_witness.seek(len(wire))
            if suite not in ('element-sso','kopia-sso') and not (social_trace or board_trace): handoff.unlink()
            # Chromium uses the NSS user database; do not change the host user's trust store.
            nss = p/'.pki/nssdb'; nss.mkdir(parents=True)
            sp.run(['certutil','-N','-d',f'sql:{nss}','--empty-password'],check=True)
            for name in cas:
                sp.run(['certutil','-A','-d',f'sql:{nss}','-t','C,,','-n',name,'-i',p/f'{name}-ca.pem'],check=True)
            modern_nss = p/'.local/share/pki/nssdb'
            modern_nss.parent.mkdir(parents=True)
            modern_nss.symlink_to(nss, target_is_directory=True)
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
                if board_trace:
                    import re
                    time.sleep(2)
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(300)
                    for line in result.splitlines():
                        if re.fullmatch(rb'BOARD-OIDC [A-Za-z0-9 -]{1,120}',line): print(line.decode(),flush=True)
                if social_trace:
                    import re
                    with handoff.open('rb') as f:
                        f.seek(len(wire)); result = f.read(1600)
                    for line in result.splitlines():
                        if re.fullmatch(rb'SOCIAL-ERROR [ A-Za-z0-9:/_.-]{1,1100}',line):
                            print(line.decode(),flush=True)
            if forge_witness is not None:
                import re
                marker = b''
                for _ in range(12):
                    marker += forge_witness.read(64)
                    if marker.endswith(b'\n') or len(marker) > 64: break
                    time.sleep(1)
                result = re.fullmatch(rb'FORGEJO-RETURNED ([1-9][0-9]{0,18})\n',marker)
                if not result: raise RuntimeError('missing two-login, subject-bound Forgejo native row witness')
                print('Forgejo returning non-admin native ID:',int(result[1]),flush=True)
            if suite == 'kopia-sso':
                import re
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
        finally:
            if forge_witness is not None: forge_witness.close()
            if proc.poll() is None:
                try:
                    powerdown(qmp, deadline=time.monotonic()+5); proc.wait(timeout=60)
                except (OSError, RuntimeError, sp.TimeoutExpired):
                    proc.kill(); proc.wait()


if __name__ == '__main__':
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('image', type=Path); a.add_argument('scratch', type=Path)
    args = a.parse_args()
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True)) as env:
        sp.run(['node',HERE/'journey.cjs'],env=env,check=True,timeout=600)
