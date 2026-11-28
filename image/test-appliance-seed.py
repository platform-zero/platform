#!/usr/bin/env python3
"""Prove the full wave-7 QCOW2 seed and its isolated cold recovery."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import time
from tempfile import TemporaryDirectory
import uuid

HERE = Path(__file__).resolve().parent
common = runpy.run_path(str(HERE / 'test-cold-recovery-ovmf.py'))
boot, call, digest, need = (common[k] for k in ('boot', 'call', 'digest', 'need'))
GIB = 1024**3
SITE_GIB = 12
RESERVE_GIB = 80
# Worst case: source and restore each fully allocated, full encrypted archive,
# plus age framing, filesystem overhead, firmware/logs and other run scratch.
PROOF_GIB = 3 * SITE_GIB + 2


def require_space(parent, additional_gib):
    free = shutil.disk_usage(parent).free
    required = (RESERVE_GIB + additional_gib) * GIB
    need(free >= required, f'need {required} available bytes; deficit={max(0, required-free)} bytes')
    return free


def preflight(parent, *, proof_gib=PROOF_GIB):
    free = require_space(parent, proof_gib)
    print(f'host available={free} bytes; disk reserve={RESERVE_GIB} GiB; '
          f'concurrent proof budget={proof_gib} GiB', flush=True)
    def swap_io():
        return {name: int(value) for name, value in (line.split() for line in Path('/proc/vmstat').read_text().splitlines()
                if line.startswith(('pswpin ', 'pswpout ')))}

    before = swap_io()
    time.sleep(2)
    after = swap_io()
    mem = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    def kib(field):
        return int(mem[field].split()[0])

    idle = kib('SwapTotal') - kib('SwapFree')
    pressure = Path('/proc/pressure/memory').read_text().splitlines()
    # Admission measurements detect current contention. Occupancy is telemetry, not evidence of I/O.
    need(kib('MemAvailable') >= 8 * 1024**2, f'need 8 GiB available memory; MemAvailable={kib("MemAvailable")} KiB')
    need(len(before) == 2 and after == before, f'need no observed swap I/O; counters {before} -> {after}')
    need(len(pressure) == 2 and all('avg10=0.00 ' in line for line in pressure),
         f'need no recent memory pressure; PSI={pressure}')
    print(f'host MemAvailable={kib("MemAvailable")} KiB; idle swap={idle} KiB; no observed swap I/O', flush=True)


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
        require_space(work, 2 * SITE_GIB + 1)
        call([HERE / 'cold-site.py', 'backup', source, recipient, archive], timeout=600)
        print(f'archive SHA-256 {digest(archive)}', flush=True)
        require_space(work, SITE_GIB + 1)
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
    preflight(work.parent)

    def interrupted(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, interrupted)
    work.mkdir()
    proof(work, root, a.bundle.resolve(strict=True), a.public_key.resolve(strict=True))


if __name__ == '__main__':
    main()
