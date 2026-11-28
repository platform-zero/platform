#!/usr/bin/env python3
"""Signed local application and provider fixtures on a no-NIC guest."""
import argparse
import json
import os
from pathlib import Path
import runpy
import signal
from tempfile import TemporaryDirectory
import uuid

HERE = Path(__file__).resolve().parent
seed = runpy.run_path(str(HERE / 'test-appliance-seed.py'))
boot, call, digest, need = (seed[k] for k in ('boot', 'call', 'digest', 'need'))


FIXTURES = {
    'bookstack-cache': ({'bookstack', 'mariadb', 'valkey', 'valkey-app'},
                        ('book-origin', 'book-retained'), 'P0-BOOKSTACK', 'bookstack-cache-probe.sh'),
    'crowdsec': ({'crowdsec'}, ('crowd-origin', 'crowd-retained'), 'P0-CROWDSEC', 'crowdsec-local-probe.sh'),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'bundle', 'key', 'work'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--fixture', choices=FIXTURES, default='bookstack-cache')
    a = parser.parse_args()
    services, phases, marker, observer = FIXTURES[a.fixture]
    root, bundle, key, work = (p.resolve() for p in (a.root, a.bundle, a.key, a.work))
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    seed['preflight'](work.parent, idle_swap_mib=512, proof_gib=6)
    work.mkdir(mode=0o700)
    call([HERE.parent / 'runtime/build/install/p0-runtime/bin/p0-runtime', 'verify', bundle, key])
    manifest = digest(bundle / 'bundle.json')
    selected = json.loads((bundle / 'bundle.json').read_text())
    need(selected['sequence'] == 1 and selected['images'].keys() == services,
         'unexpected local fixture selection or sequence')
    root_hash = digest(root)
    print(f'QCOW2 SHA-256 {root_hash}; sequence 1 manifest {manifest}', flush=True)
    with TemporaryDirectory(dir=work, prefix='scratch.') as tmp:
        scratch = Path(tmp)
        provision = scratch / 'provision'
        provision.mkdir()
        (provision / 'site-id').write_text(str(uuid.uuid4()) + '\n')
        site = scratch / 'site.raw'
        with site.open('xb') as out:
            out.truncate(4 * 1024**3)
        call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E',
              'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', '-d', provision, site])
        admission = f'active sequence=1 manifest={manifest}'
        boot(work, root, site, 'seed-release', admission, boot_seconds=190)
        for phase in phases:
            boot(work, root, site, phase, f'{marker} {phase}', phase, boot_seconds=140,
                 observer=HERE / 'tests' / observer)
        call(['e2fsck', '-fn', site])
    need(digest(root) == root_hash, 'immutable local fixture release changed')
    print(f'PASS: {a.fixture} signed admission, native authorization and retained state', flush=True)


if __name__ == '__main__':
    main()
