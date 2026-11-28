"""Disposable OVMF test transport. Never installed in the appliance."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import time

FIRMWARE = Path('/usr/share/OVMF')


def need(condition, error):
    if not condition:
        raise RuntimeError(error)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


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


def powerdown(path):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(4)
        conn.connect(str(path))
        with conn.makefile('rwb') as wire:
            wire.readline()
            for command in ('qmp_capabilities', 'system_powerdown'):
                wire.write(json.dumps({'execute': command}).encode() + b'\n')
                wire.flush()
                while True:
                    reply = json.loads(wire.readline())
                    need('error' not in reply, f'QMP {command} failed')
                    if 'return' in reply:
                        break


def diagnostics(phase, observer, seconds=60, observe_mount=False):
    ordering = ('Requires=var-lib-p0.mount\nAfter=var-lib-p0.mount p0-site-prepare.service' if observe_mount
                else 'Requires=p0-appliance.service\nAfter=p0-appliance.service')
    unit = f'''[Unit]
Description=Disposable guest observer
ConditionPathExists=!/etc/initrd-release
{ordering}
[Service]
Type=oneshot
LoadCredential=p0-cold-script
ExecStart=/bin/bash %d/p0-cold-script {phase}
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec={seconds}
'''
    values = {'systemd.extra-unit.p0-cold-observe.service': unit.encode(),
              'systemd.unit-dropin.multi-user.target': b'[Unit]\nWants=p0-cold-observe.service\n',
              'p0-cold-script': observer.read_bytes()}
    args = []
    for name, value in values.items():
        args += ['-smbios', f'type=11,value=io.systemd.credential.binary:{name}={base64.b64encode(value).decode()}']
    return args


def boot(w, root, disk, name, marker, phase=None, while_running=None, observer=None, memory_mib=2048, boot_seconds=150, observe_mount=False):
    qmp = w / (name + '.sock')
    need(len(os.fsencode(qmp)) < 108, 'run path too long for QMP socket')
    variables = w / (name + '.vars.fd')
    shutil.copyfile(FIRMWARE / 'OVMF_VARS_4M.fd', variables)
    serial = w / (name + '.serial.log')
    args = ['qemu-system-x86_64', '-name', 'p0-canonical-' + name, '-nodefaults', '-machine', 'q35,accel=kvm',
            '-cpu', 'host', '-m', str(memory_mib), '-smp', '2', '-display', 'none', '-monitor', 'none', '-nic', 'none',
            '-qmp', f'unix:{qmp},server=on,wait=off', '-serial', f'file:{serial}',
            '-drive', f'if=pflash,format=raw,readonly=on,file={FIRMWARE / "OVMF_CODE_4M.fd"}',
            '-drive', f'if=pflash,format=raw,file={variables}',
            '-drive', f'if=virtio,format=qcow2,readonly=on,file={root}', '-drive', f'if=virtio,format=raw,file={disk}']
    if phase:
        args += diagnostics(phase, observer, observe_mount=observe_mount)
    (w / (name + '.command.json')).write_text(json.dumps(args, indent=2) + '\n')
    print(f'boot {name} ({"observer" if phase else "release only"}): {serial}', flush=True)
    with (w / (name + '.qemu.log')).open('xb') as errors:
        p = subprocess.Popen(args, stdout=errors, stderr=errors)
        try:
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
            need(p.wait(timeout=35) == 0, 'unclean QEMU shutdown')
            log = serial.read_text(errors='replace')
            need(re.search(r'Unmounted .*var-lib-p0\.mount.* /var/lib/p0\.', log) and 'System Power Off' in log,
                 f'missing clean site unmount and shutdown: {serial}')
        finally:
            if p.poll() is None:
                try:
                    powerdown(qmp)
                    p.wait(timeout=10)
                except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                    p.terminate()
                    try:
                        p.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
            qmp.unlink(missing_ok=True)
    print(evidence, flush=True)
    return evidence
