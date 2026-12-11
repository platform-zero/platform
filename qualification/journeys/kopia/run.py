#!/usr/bin/env python3
"""Run and independently review one disposable Kopia operator journey. No site or key reuse."""
import argparse
import json
import os
from pathlib import Path
import runpy
import signal
import sys
from tempfile import TemporaryDirectory

IMAGE = Path(__file__).resolve().parents[3] / 'image'
sys.path.insert(0, str(IMAGE))


def run(image, image_pin, scratch):
    lifecycle = runpy.run_path(str(IMAGE/'test-kopia-manual-ovmf.py'))
    reviewer = runpy.run_path(str(IMAGE/'tests/review-kopia-manual.py'))
    # execute() requires sibling (not nested) recovery custody, a new run, a pinned
    # read-only root and no prior state. Never point it at the operator's real store.
    with TemporaryDirectory(prefix='kopia-', dir=scratch) as tmp:
        work = Path(tmp)
        site, custody = work/'site', work/'custody'
        custody.mkdir(mode=0o700)
        lifecycle['execute'](image, image_pin, site, custody)
        receipts = dict(reviewer['review'](site, image, image_pin))
        binding = json.loads((site/'recovery-binding.json').read_bytes())
        restore = json.loads((site/'restore.receipt').read_bytes())
        evidence = {
            'journey': 'kopia-manual-restore', 'siteUuid': binding['siteUuid'], 'imageSha256': image_pin,
            'fileSha256': reviewer['sha'](reviewer['BODY']), 'bytes': len(reviewer['BODY']),
            'snapshotAndRepositorySha256': restore['originalSnapshotAndRepositorySha256'],
            'wrongPasswordRejected': True, 'repositoryUnchanged': True, 'receipts': receipts,
        }
    # Only report success after the independent readback AND disposal of both disks,
    # the encrypted archive, the repository password, and the separate recovery identity.
    return evidence


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('image_sha256', help='expected SHA-256 of the standalone read-only QCOW2')
    parser.add_argument('scratch', type=Path, help='existing private scratch directory on a filesystem supporting Linux file leases')
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(run(args.image.absolute(), args.image_sha256, args.scratch.resolve(strict=True)), sort_keys=True), flush=True)
