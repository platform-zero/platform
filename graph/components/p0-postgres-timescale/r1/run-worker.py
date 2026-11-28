#!/usr/bin/env python3
"""Run a disposable no-NIC Debian builder."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from acquire import GIB, RECIPE, require

OUTPUTS = {'postgres-timescale.oci', 'build.log', 'manifest.digest', 'manifest.json', 'config.json',
           'context.sha256', 'buildah.version', 'worker-environment.json', 'SHA256SUMS'}


def cmd(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def mkraw(path, size, label, root=None):
    with path.open('xb') as f:
        f.truncate(size)
    cmd('/usr/sbin/mke2fs', '-q', '-F', '-t', 'ext4', '-L', label, '-m', '0', '-E',
        'lazy_itable_init=0,lazy_journal_init=0', *(['-d', root] if root else []), path)


def stage_input(t, base, debs, inputs, worker, oci_lock):
    staged = t / 'input'
    staged.mkdir()
    for name in ('recipe', 'debs', 'oci'):
        (staged / name).mkdir()
    for package in sorted(debs.glob('*.deb')):
        shutil.copyfile(package, staged / 'debs' / package.name)
    with (staged / 'debs/Packages').open('xb') as f:
        cmd('dpkg-scanpackages', '--multiversion', '.', '/dev/null', cwd=staged / 'debs', stdout=f)
    oci_names = [entry['name'] for entry in oci_lock['files']]
    oci_names += [name + '.oci' for name in oci_lock['images']]
    for name in oci_names:
        shutil.copyfile(inputs / name, staged / 'oci' / name)
    for name in ('Containerfile', 'inputs.lock.json', 'worker-media.lock.json', 'product.json', 'smoke.sh',
                 'build-on-worker.sh', 'worker-guest.sh'):
        shutil.copyfile(RECIPE / name, staged / 'recipe' / name)
    (staged / 'worker').write_text(worker)
    mkraw(t / 'input.raw', 1536 * (1 << 20), 'P0BUILDIN', staged)
    shutil.rmtree(staged)
    mkraw(t / 'scratch.raw', 100 * GIB, 'P0BUILDTMP')
    cmd('qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', t / 'scratch.raw', t / 'scratch.qcow2')
    (t / 'scratch.raw').unlink()
    mkraw(t / 'output.raw', 2 * GIB, 'P0BUILDOUT')
    cmd('qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', base, t / 'root.qcow2', '5G')
    shutil.copyfile('/usr/share/OVMF/OVMF_VARS_4M.fd', t / 'vars.fd')
    (t / 'user-data').write_text('''#cloud-config
ssh_pwauth: false
disable_root: true
ssh_deletekeys: true
ssh_genkeytypes: []
runcmd:
  - |
    if mkdir -p /input && mount -o ro,nodev,nosuid LABEL=P0BUILDIN /input; then
      exec bash /input/recipe/worker-guest.sh
    fi
    printf 'P0-R1-WORKER input mount failed\\n' >/dev/ttyS0
    systemctl poweroff --no-block
''')
    (t / 'meta-data').write_text('instance-id: p0-builder-' + t.name + '\nlocal-hostname: p0-builder\n')
    cmd('cloud-localds', t / 'cidata.iso', t / 'user-data', t / 'meta-data')


def launch(t, work):
    serial = work / 'serial.log'
    args = ['qemu-system-x86_64', '-nodefaults', '-nic', 'none', '-machine', 'q35,accel=kvm', '-cpu', 'host', '-m', '4096',
            '-smp', '2', '-no-reboot', '-display', 'none', '-monitor', 'none', '-serial', 'file:' + str(serial),
            '-drive', 'if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd',
            '-drive', 'if=pflash,format=raw,file=' + str(t / 'vars.fd')]
    for filename, fmt, ro in [('root.qcow2', 'qcow2', False), ('input.raw', 'raw', True), ('scratch.qcow2', 'qcow2', False),
                              ('output.raw', 'raw', False), ('cidata.iso', 'raw', True)]:
        args += ['-drive', f'if=virtio,format={fmt},readonly={"on" if ro else "off"},file={t / filename}']
    (work / 'command.json').write_text(json.dumps(args, indent=2) + '\n')
    with (work / 'qemu.log').open('xb') as log:
        process = subprocess.Popen(args, stdout=log, stderr=log)
        try:
            require(process.wait() == 0, 'worker did not power off normally')
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    lines = serial.read_bytes().replace(b'\r', b'').splitlines()
    require(lines.count(b'P0-R1-WORKER exit=0') == 1 and
            lines.count(b'P0-R1-WORKER candidate copied to standalone output') == 1, 'worker build failed; see serial.log')


def retrieve(t, out):
    tar_path = t / 'candidate.tar'
    cmd('/usr/sbin/debugfs', '-R', f'dump /candidate.tar {tar_path}', t / 'output.raw')
    out.mkdir()
    seen = set()
    with tarfile.open(tar_path, 'r:') as tar:
        for member in tar:
            if member.name == '.' and member.isdir():
                continue
            name = member.name.removeprefix('./')
            require(name in OUTPUTS and name not in seen and member.isfile(), 'unexpected worker output member')
            seen.add(name)
            with tar.extractfile(member) as src, (out / name).open('xb') as dst:
                shutil.copyfileobj(src, dst, length=1 << 20)
    require(seen == OUTPUTS, 'incomplete worker output')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('worker', help='label recorded with the build output')
    for name in ('base', 'debs', 'inputs', 'work'):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    base, debs, inputs, work = (x.resolve() for x in (a.base, a.debs, a.inputs, a.work))
    oci_lock = json.loads((RECIPE / 'inputs.lock.json').read_bytes())
    work.mkdir()
    with TemporaryDirectory(dir=work, prefix='worker.') as tmp:
        t = Path(tmp)
        stage_input(t, base, debs, inputs, a.worker, oci_lock)
        launch(t, work)
        retrieve(t, t / 'candidate')
        (t / 'candidate').rename(work / 'candidate')
    manifest = (work / 'candidate/manifest.digest').read_text().strip()
    print(f'{a.worker}: candidate {manifest} (not admitted)')


if __name__ == '__main__':
    main()
