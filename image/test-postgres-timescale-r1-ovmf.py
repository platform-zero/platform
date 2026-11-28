#!/usr/bin/env python3
"""Signed standalone PostgreSQL appliance SQL/TLS and encrypted cold restore proof."""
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
seed = runpy.run_path(str(HERE / 'test-appliance-seed.py'))
boot, call, digest, need = (seed[k] for k in ('boot', 'call', 'digest', 'need'))
GIB = 1024**3


def proof(work, root, bundle, key):
    call([HERE.parent / 'runtime/build/install/p0-runtime/bin/p0-runtime', 'verify', bundle, key])
    release = json.loads((bundle / 'bundle.json').read_text())
    need(release['sequence'] == 1 and set(release['images']) == {'p0-postgres-timescale'}, 'expected standalone r1 fixture')
    manifest = digest(bundle / 'bundle.json')
    admission = f'active sequence=1 manifest={manifest}'
    root_hash = digest(root)
    need('backing-filename' not in json.loads(call(['qemu-img', 'info', '--output=json', '-f', 'qcow2', root], capture=True)),
         'expected standalone release QCOW2')
    print(f'{admission}; QCOW2 SHA-256 {root_hash}', flush=True)
    site_id = str(uuid.uuid4())

    def witness(disk, tag):
        boot(work, root, disk, tag, f'P0-PG-R1 {tag} ', tag, memory_mib=2048, boot_seconds=180,
             observer=HERE / 'tests/postgres-timescale-r1-probe.sh')
        log = (work / f'{tag}.serial.log').read_text(errors='replace')
        need(admission in log, 'observer used wrong release')
        rows = re.findall(rf'P0-PG-R1 {tag} (\S+) (\S+) ([a-f0-9]{{64}}) ([a-f0-9]{{64}})', log)
        need(len(rows) == 1 and rows[0][:2] == (site_id, manifest), 'invalid SQL witness identity')
        return rows[0]

    with TemporaryDirectory(dir=work, prefix='scratch.') as tmp:
        t = Path(tmp)
        prep = t / 'provision'
        prep.mkdir()
        (prep / 'site-id').write_text(site_id + '\n')
        source, archive, restored, identity = (t / n for n in ('source.raw', 'site.age', 'restored.raw', 'archive.key'))
        with source.open('xb') as f:
            f.truncate(3 * GIB)
        call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E',
              'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', '-d', prep, source])
        boot(work, root, source, 'seed-release', admission, memory_mib=2048, boot_seconds=180)
        origin = witness(source, 'pg-origin')
        call(['e2fsck', '-fn', source])
        before = digest(source)
        call(['age-keygen', '-o', identity], capture=True)
        recipient = call(['age-keygen', '-y', identity], capture=True).strip()
        seed['require_space'](work, 7)
        call([HERE / 'cold-site.py', 'backup', source, recipient, archive], timeout=600)
        print(f'archive SHA-256 {digest(archive)}', flush=True)
        seed['require_space'](work, 4)
        call([HERE / 'cold-site.py', 'restore', archive, identity, restored], timeout=600)
        need(not source.samefile(restored) and digest(restored) == before, 'restore does not match source in a distinct disk')
        boot(work, root, restored, 'restore-release', admission, memory_mib=2048, boot_seconds=180)
        need(witness(restored, 'pg-restored') == origin, 'CA or SQL witness changed on restore')
        call(['e2fsck', '-fn', restored])
        need(digest(source) == before and digest(root) == root_hash, 'source site or root changed')
        print(f'unchanged source SHA-256 {before}', flush=True)
    print('PASS: standalone PostgreSQL r1 verified TLS, SQL hypertable and scoped denials, encrypted cold restore', flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'bundle', 'key', 'work'):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    work = a.work.resolve()
    seed['preflight'](work.parent, proof_gib=12)
    work.mkdir()
    proof(work, a.root.resolve(), a.bundle.resolve(), a.key.resolve())


if __name__ == '__main__':
    main()
