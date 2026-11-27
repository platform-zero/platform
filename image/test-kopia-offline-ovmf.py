#!/usr/bin/env python3
"""Diagnostic-only native Kopia CLI proof; transfers only the encrypted repository."""
import argparse
import base64
from itertools import islice
import json
import os
from pathlib import Path
import re
import resource
import runpy
import shutil
import signal
import socket
from tempfile import TemporaryDirectory
import uuid

HERE = Path(__file__).resolve().parent
fixture = runpy.run_path(str(HERE / 'test-cold-recovery-ovmf.py'))
boot, call, digest, need = (fixture[key] for key in ('boot', 'call', 'digest', 'need'))
GIB = 1024**3


def proof(work, root, artifact):
    script = (HERE / 'tests/kopia-offline-probe.sh').read_text().replace('@P0_KOPIA_ARCHIVE_SHA@', digest(artifact))
    observer = work / 'observer.sh'
    observer.write_text(script)
    before = digest(root)
    password = expected = object_id = None

    def exchange(port, phase):
        nonlocal password, expected, object_id
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(70)
            client.connect(str(port))
            with client.makefile('rwb') as wire:
                need(wire.readline(32) == b'P0-KOPIA-WIRE\n', 'custody port not ready')
                if phase == 'origin':
                    password = wire.readline(66).strip()
                    expected = wire.readline(66).strip()
                    need(re.fullmatch(b'[a-f0-9]{64}', password) and re.fullmatch(b'[a-f0-9]{64}', expected),
                         'bad custody result')
                    snapshots = json.loads(base64.b64decode(wire.readline(16386).strip(), validate=True))
                    need(isinstance(snapshots, list) and len(snapshots) == 1, 'expected exactly one snapshot')
                    snap = snapshots[0]
                    need(snap['source']['path'] == '/input/witness' and not snap.get('incomplete'), 'unexpected snapshot source')
                    object_id = snap['rootEntry']['obj'].encode()
                    need(re.fullmatch(b'[a-z0-9]{20,100}', object_id), 'unexpected native snapshot object')
                else:
                    wire.write(password + b'\n' + object_id + b'\n')
                    wire.flush()
                    need(wire.readline(66).strip() == expected, 'restored file bytes differ')
                wire.write(b'DONE\n')
                wire.flush()
                need(wire.readline(16) == b'DONE\n', 'guest did not confirm completion')

    with TemporaryDirectory(dir=work, prefix='scratch.') as scratch:
        scratch = Path(scratch)
        tree = scratch / 'provision'
        tree.mkdir()
        shutil.copyfile(artifact, tree / 'kopia.oci')  # One bounded 128 MiB staging slot, reused for both disks.
        (tree / 'repository').mkdir()

        def create(phase):
            disk = scratch / f'{phase}.raw'
            (tree / 'site-id').write_text(str(uuid.uuid4()) + '\n')
            with disk.open('xb') as fd:
                fd.truncate(2 * GIB)
            call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E',
                  'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', '-d', tree, disk])
            return disk

        def observe(site, phase):
            port = work / f'{phase}.custody'
            boot(work, root, site, phase, 'P0-KOPIA-CUSTODY ready', phase, observer=observer,
                 while_running=lambda: exchange(port, phase), custody=port, boot_seconds=180)

        source = create('source')
        observe(source, 'origin')
        call(['e2fsck', '-fn', source])
        source_hash = digest(source)
        extract = scratch / 'extract'
        extract.mkdir()
        call(['fakeroot', '--', 'debugfs', '-R', f'rdump /repository "{extract}"', source])
        repo = extract / 'repository'
        entries = list(islice(repo.rglob('*'), 257))
        need(0 < len(entries) <= 256 and all(not f.is_symlink() and (f.is_dir() or f.is_file()) for f in entries)
             and sum(f.stat().st_size for f in entries if f.is_file()) <= 64 * 1024**2
             and (repo / 'kopia.repository.f').is_file(),
             'encrypted fixture repository exceeds its envelope')
        (tree / 'repository').rmdir()
        repo.rename(tree / 'repository')
        target = create('target')
        need(not target.samefile(source), 'restore source cannot be attached')
        observe(target, 'restore')
        call(['e2fsck', '-fn', target])
        need(digest(source) == source_hash and digest(root) == before, 'original disk changed')
        print(f'PASS: native encrypted Kopia snapshot; wrong password rejected; restored-only file SHA-256 '
              f'{expected.decode()}; unchanged source {source_hash}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'oci', 'work'):
        parser.add_argument(name, type=Path)
    a = parser.parse_args()
    root, artifact = (p.resolve(strict=True) for p in (a.root, a.oci))
    work = a.work.absolute()
    need(not any(c in str(p) for c in ',"\n' for p in (root, artifact, work)), 'invalid local proof path')
    need(artifact.is_file() and 0 < artifact.stat().st_size <= 128 * 1024**2 and
         artifact.stat().st_dev == work.parent.stat().st_dev, 'expected bounded local OCI on the same filesystem')
    need(shutil.disk_usage(work.parent).free >= 86 * GIB, 'need 86 GiB available (80 GiB reserve and 6 GiB proof)')
    need(next(int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines()
              if line.startswith('MemAvailable:')) >= 6 * 1024**2, 'need 6 GiB available RAM for a 2 GiB guest')
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    def interrupted(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, interrupted)
    work.mkdir()
    proof(work, root, artifact)


if __name__ == '__main__':
    main()
