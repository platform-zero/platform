#!/usr/bin/env python3
"""Prove the full wave-7 QCOW2 seed and its isolated cold recovery."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import signal
from tempfile import TemporaryDirectory
import uuid

HERE = Path(__file__).resolve().parent
common = runpy.run_path(str(HERE / 'test-cold-recovery-ovmf.py'))
boot, call, digest, need = (common[k] for k in ('boot', 'call', 'digest', 'need'))
GIB = 1024**3
SITE_GIB = 12


def proof(work, root, bundle, key):
    manifest = digest(bundle / 'bundle.json')
    release = json.loads((bundle / 'bundle.json').read_text())
    expected = json.loads((HERE.parent / 'release/p0-appliance-wave7.json').read_text())['services']
    need(release['sequence'] == 7 and set(release['images']) == set(expected), 'expected full wave 7')
    tool = HERE.parent / 'runtime/build/install/p0-runtime/bin/p0-runtime'
    call([tool, 'verify', bundle, key])
    info = json.loads(call(['qemu-img', 'info', '--output=json', '-f', 'qcow2', root], capture=True))
    need('backing-filename' not in info, 'expected standalone release QCOW2')
    root_hash = digest(root)
    print(f'QCOW2 SHA-256 {root_hash}; seed manifest {manifest}; {len(expected)} services; '
          f'{SITE_GIB} GiB P0SITE; 4096 MiB VM', flush=True)
    site_id = str(uuid.uuid4())
    admission = f'active sequence=7 manifest={manifest}'
    probes = {name: (HERE / 'tests' / f'{name}-probe.sh').read_text()
              for name in ('appliance-wave', 'mariadb', 'searxng', 'homeassistant')}

    def observe(disk, phase):
        phases = ('seed' if phase == 'origin' else phase, phase, phase, phase)
        descriptor = work / f'{phase}.observer.sh'
        descriptor.write_text('#!/bin/bash\nset -e\n' + '\n'.join(
            f'(\nset -- {arg}\n{script}\n)' for arg, script in zip(phases, probes.values())))
        boot(work, root, disk, phase, f'P0-HOMEASSISTANT {phase} ', phase, observer=descriptor, memory_mib=4096)
        log = (work / f'{phase}.serial.log').read_text(errors='replace')
        markers = []
        for tag, arg in zip(('WAVE', 'MARIA', 'SEARCH', 'HOMEASSISTANT'), phases):
            matches = re.findall(rf'P0-{tag} {arg} ([^\r\n]+)', log)
            need(len(matches) == 1, f'missing or ambiguous {tag} witness for {phase}')
            markers.append(matches[0])
        wave, maria, search, home = markers
        need(wave.startswith(f'{site_id} 7 {manifest} ') and maria.startswith(f'{site_id} {manifest} ')
             and home == f'{site_id} {manifest} switch-on' and maria.endswith(' absent')
             and re.fullmatch('[0-9a-f]{64}', search) is not None, 'unexpected site identity or state witness')
        return markers

    # The retained evidence directory never holds duplicate raw disks. Cleanup is
    # scoped to this mkdtemp only and runs after the boot helper has stopped QEMU.
    with TemporaryDirectory(dir=work, prefix='scratch.') as temp:
        scratch = Path(temp)
        provision = scratch / 'provision'
        provision.mkdir()
        (provision / 'site-id').write_text(site_id + '\n')
        source, archive, restored, identity = (scratch / name for name in
                                                ('source.raw', 'site.age', 'restored.raw', 'disposable.key'))
        with source.open('xb') as fd:
            fd.truncate(SITE_GIB * GIB)
        call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E',
              'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', '-d', provision, source])
        boot(work, root, source, 'seed-release', admission, memory_mib=4096, boot_seconds=240)
        witness = observe(source, 'origin')
        need(observe(source, 'retained') == witness, 'witness changed after reboot')
        call(['e2fsck', '-fn', source])
        source_hash = digest(source)
        call(['age-keygen', '-o', identity], capture=True)
        recipient = call(['age-keygen', '-y', identity], capture=True).strip()
        call([HERE / 'cold-site.py', 'backup', source, recipient, archive], timeout=600)
        print(f'archive SHA-256 {digest(archive)}', flush=True)
        call([HERE / 'cold-site.py', 'restore', archive, identity, restored], timeout=600)
        need(not source.samefile(restored) and digest(restored) == source_hash, 'restore differs from source')
        boot(work, root, restored, 'restore-release', admission, memory_mib=4096)
        need(observe(restored, 'restore') == witness, 'restored witness changed')
        call(['e2fsck', '-fn', restored])
        need(digest(source) == source_hash and digest(root) == root_hash, 'source or root changed')
        print(f'cold source SHA-256 unchanged {source_hash}', flush=True)
    print('PASS: direct full wave-7 seed, authenticated functionality, retained reboot and isolated cold restore', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'bundle', 'public_key', 'work'):
        parser.add_argument(name, type=Path)
    a = parser.parse_args()
    os.umask(0o077)
    work = a.work.absolute()
    root = a.root.resolve(strict=True)
    need(not any(c in str(p) for c in ',\n' for p in (root, work)), 'invalid QEMU path')

    def interrupted(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, interrupted)
    work.mkdir()
    proof(work, root, a.bundle.resolve(strict=True), a.public_key.resolve(strict=True))


if __name__ == '__main__':
    main()
