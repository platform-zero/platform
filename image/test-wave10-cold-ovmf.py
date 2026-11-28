#!/usr/bin/env python3
"""Cumulative wave 10 direct admission and cold recovery of Notebook and qBittorrent."""
import argparse
import json
import os
from pathlib import Path
import resource
import runpy
import signal
from tempfile import TemporaryDirectory
import uuid

HERE = Path(__file__).resolve().parent
seed = runpy.run_path(str(HERE / 'test-appliance-seed.py'))
qbit = runpy.run_path(str(HERE / 'test-qbittorrent-ovmf.py'))
boot, call, digest, need = (seed[k] for k in ('boot', 'call', 'digest', 'need'))
GIB = 1024**3


def proof(work, root, bundle, key):
    call([HERE.parent / 'runtime/build/install/p0-runtime/bin/p0-runtime', 'verify', bundle, key])
    manifest = digest(bundle / 'bundle.json')
    release = json.loads((bundle / 'bundle.json').read_text())
    expected = json.loads((HERE.parent / 'release/p0-appliance-wave10.json').read_text())['services']
    need(release['sequence'] == 10 and release['images'].keys() == expected.keys(), 'expected signed wave 10')
    need('backing-filename' not in json.loads(call(['qemu-img', 'info', '--output=json', '-f', 'qcow2', root], capture=True)),
         'expected standalone release QCOW2')
    root_hash = digest(root)
    admission = f'active sequence=10 manifest={manifest}'
    print(f'{admission}; QCOW2 SHA-256 {root_hash}', flush=True)

    def notebook(disk, phase):
        boot(work, root, disk, phase, f'P0-NOTEBOOK {phase}', phase, memory_mib=4096,
             observer=HERE / 'tests/jupyter-notebook-probe.sh')
        need(admission in (work / f'{phase}.serial.log').read_text(errors='replace'), 'Notebook observer used wrong release')

    def torrent(disk, origin):
        phase = 'qbit-origin' if origin else 'qbit-retained'
        custody = work / (phase + '.wire')
        try:
            boot(work, root, disk, phase, 'P0-QBIT ready', phase, memory_mib=4096, custody=custody,
                 observer=HERE / 'tests/qbittorrent-probe.sh', while_running=lambda: qbit['observe'](custody, origin))
        finally:
            custody.unlink(missing_ok=True)
        need(admission in (work / f'{phase}.serial.log').read_text(errors='replace'), 'qBittorrent observer used wrong release')

    with TemporaryDirectory(dir=work, prefix='scratch.') as tmp:
        scratch = Path(tmp)
        provision = scratch / 'provision'
        provision.mkdir()
        (provision / 'site-id').write_text(str(uuid.uuid4()) + '\n')
        source, archive, restored, identity = (scratch / name for name in ('source.raw', 'site.age', 'restored.raw', 'archive.key'))
        with source.open('xb') as out:
            out.truncate(12 * GIB)
        # A disposable data-only ext4 site does not need the default 5% root reserve.
        # Keep 1% reserved without changing the signed import guard or cold format bound.
        call(['mke2fs', '-q', '-F', '-m', '1', '-t', 'ext4', '-L', 'P0SITE', '-E',
              'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', '-d', provision, source])
        boot(work, root, source, 'seed-release', admission, memory_mib=4096, boot_seconds=360)
        notebook(source, 'notebook-origin')
        torrent(source, True)
        call(['e2fsck', '-fn', source])
        before = digest(source)
        call(['age-keygen', '-o', identity], capture=True)
        recipient = call(['age-keygen', '-y', identity], capture=True).strip()
        seed['require_space'](work, 25)
        call([HERE / 'cold-site.py', 'backup', source, recipient, archive], timeout=600)
        print(f'archive SHA-256 {digest(archive)}', flush=True)
        seed['require_space'](work, 13)
        call([HERE / 'cold-site.py', 'restore', archive, identity, restored], timeout=600)
        need(not source.samefile(restored) and digest(restored) == before, 'restore is not a distinct exact copy')
        boot(work, root, restored, 'restore-release', admission, memory_mib=4096)
        notebook(restored, 'notebook-retained')
        torrent(restored, False)
        call(['e2fsck', '-fn', restored])
        need(digest(source) == before and digest(root) == root_hash, 'source site or root changed')
        print(f'unchanged source SHA-256 {before}', flush=True)
    print('PASS: cumulative wave 10 direct admission and independent archive restore of Notebook and qBittorrent state', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'bundle', 'key', 'work'):
        parser.add_argument(name, type=Path)
    a = parser.parse_args()
    root, bundle, key, work = (p.resolve() for p in (a.root, a.bundle, a.key, a.work))
    need(not any(c in str(p) for p in (root, work) for c in ',\n'), 'invalid QEMU path')
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    seed['preflight'](work.parent, idle_swap_mib=512)
    work.mkdir(mode=0o700)
    proof(work, root, bundle, key)


if __name__ == '__main__':
    main()
