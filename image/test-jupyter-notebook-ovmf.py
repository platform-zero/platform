#!/usr/bin/env python3
"""Independent signed no-NIC Notebook (not JupyterHub) proof with a retained restart."""
import argparse
import os
from pathlib import Path
import runpy
import signal
from tempfile import TemporaryDirectory
import uuid

HERE = Path(__file__).resolve().parent
common = runpy.run_path(str(HERE / 'test-cold-recovery-ovmf.py'))
boot, call, digest, need = (common[k] for k in ('boot', 'call', 'digest', 'need'))
preflight = runpy.run_path(str(HERE / 'test-appliance-seed.py'))['preflight']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ('root', 'bundle', 'key', 'work'):
        parser.add_argument(argument, type=Path)
    a = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    root, bundle, key, work = (p.resolve() for p in (a.root, a.bundle, a.key, a.work))
    preflight(work.parent, idle_swap_mib=512, proof_gib=6)
    work.mkdir(mode=0o700)
    call([HERE.parent / 'runtime/build/install/p0-runtime/bin/p0-runtime', 'verify', bundle, key])
    root_hash = digest(root)
    print(f'QCOW2 SHA-256 {root_hash}', flush=True)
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
        boot(work, root, site, 'seed-release', f"active sequence=1 manifest={digest(bundle / 'bundle.json')}", boot_seconds=180)
        for phase in ('notebook-origin', 'notebook-retained'):
            boot(work, root, site, phase, f'P0-NOTEBOOK {phase}', phase, observer=HERE / 'tests/jupyter-notebook-probe.sh')
        call(['e2fsck', '-fn', site])
    need(digest(root) == root_hash, 'immutable Notebook root changed')
    print('PASS: independent native Notebook admission, token denials, kernel execution and retained notebook', flush=True)


if __name__ == '__main__':
    main()
