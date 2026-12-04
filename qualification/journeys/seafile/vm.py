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
def fixture(root, scratch, suite='seafile'):
    if suite == 'seafile':
        roster = ['--seafile-roster','filesreader','filesoutsider']
        cas = ('identity','edge','seafile'); roles = ('owner','reader','outsider'); kinds = ('issuer','native','mailbox')
    elif suite == 'ntfy':
        roster = ['--ntfy-roster','ntfyreader','ntfyvisitor']
        cas = ('identity','edge'); roles = ('subscriber','visitor'); kinds = ('issuer','token','mailbox')
    elif suite in ('element','livekit'):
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
                '--planka-notice',p/'notice','--private-owner-mail',*roster,'--smbios',p/'policy'], check=True)
        varsfile = Path(work) / 'vars.fd'
        shutil.copyfile(FIRMWARE/'OVMF_VARS_4M.fd', varsfile)
        web, mail = unused_port(), unused_port()
        while web == mail:
            mail = unused_port()
        handoff, qmp = p/'wire', p/'qmp'
        args = ['qemu-system-x86_64','-nodefaults','-machine','q35,accel=kvm','-cpu','host','-smp','6','-m','16384',
                '-display','none','-monitor','none','-serial','null','-serial',f'file:{handoff}',
                '-qmp',f'unix:{qmp},server=on,wait=off','-nic',f'user,model=virtio-net-pci,mac=52:54:00:70:00:01,restrict=on,hostfwd=tcp:127.0.0.1:{web}-10.0.2.15:443,hostfwd=tcp:127.0.0.1:{mail}-10.0.2.15:2993',
                '-drive',f'if=pflash,format=raw,readonly=on,file={FIRMWARE}/OVMF_CODE_4M.fd','-drive',f'if=pflash,format=raw,file={varsfile}',
                '-drive',f'if=virtio,format=qcow2,readonly=on,file={root}','-drive',f'if=virtio,format=raw,file={disk}',
                '-smbios',(p/'policy').read_text().strip(), *diagnostics(suite, HERE/'guest.sh', 900, independent=True, observer_uart=True)]
        if suite == 'livekit':
            # The harness attaches a real, isolated /30 tap. The guest owns its own
            # media address/listener; no ICE candidate or WebRTC API is rewritten.
            start = args.index('-smbios') + 2
            args[start:] = ['-netdev','tap,id=rtclan,ifname=rtcpeer,script=no,downscript=no',
                '-device','virtio-net-pci,netdev=rtclan,mac=02:00:00:52:54:02',
                *diagnostics('element', HERE/'guest.sh', 900, independent=True, observer_uart=True,
                    public_credentials={'p0-rtc-lan-v1': b'v1 02:00:00:52:54:02 172.31.251.2/30\n'})]
        started = time.monotonic()
        proc = sp.Popen(args)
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
                if wire.endswith(b'READY\n'):
                    break
                time.sleep(1)
            else:
                raise RuntimeError('VM exited or failed to commission before deadline')
            expected = {f'{r}-{k}' for r in roles for k in kinds} | {f'{n}-ca.pem' for n in (*cas,'mail')}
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
            handoff.unlink()
            # Chromium uses the NSS user database; do not change the host user's trust store.
            nss = p/'.pki/nssdb'; nss.mkdir(parents=True)
            sp.run(['certutil','-N','-d',f'sql:{nss}','--empty-password'],check=True)
            for name in cas:
                sp.run(['certutil','-A','-d',f'sql:{nss}','-t','C,,','-n',name,'-i',p/f'{name}-ca.pem'],check=True)
            modern_nss = p/'.local/share/pki/nssdb'
            modern_nss.parent.mkdir(parents=True)
            modern_nss.symlink_to(nss, target_is_directory=True)
            print(f'VM ready ({time.monotonic()-started:.1f}s)', flush=True)
            yield {**os.environ, 'HOME':private, 'PW_SITE':private,'PW_WEB_PORT':str(web),'PW_MAIL_PORT':str(mail)}
        finally:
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
