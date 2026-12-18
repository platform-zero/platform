#!/usr/bin/python3 -IB
"""Generate synthetic compiler inputs or return their two raw OCI records. No image execution."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tarfile


def create(directory):
    fixtures = runpy.run_path('image/tests/test-guest-oci-inputs.py')
    for artifact in sys.stdin.read().splitlines():
        layer = fixtures['tar']([('test-only', artifact.encode())])
        fixtures['fixture'](directory / (artifact + '.oci'), [layer], env=['P0_TEST_ONLY=' + artifact])


def inspect(path, config):
    with tarfile.open(path, 'r:') as archive:
        def blob(descriptor):
            raw = archive.extractfile('blobs/sha256/' + descriptor['digest'].removeprefix('sha256:')).read()
            if len(raw) != descriptor['size'] or 'sha256:' + hashlib.sha256(raw).hexdigest() != descriptor['digest']:
                raise ValueError('corrupt test fixture')
            return raw
        selected, = json.load(archive.extractfile('index.json'))['manifests']
        manifest = blob(selected)
        return blob(json.loads(manifest)['config']) if config else manifest


if sys.argv[1:2] == ['create']:
    create(Path(sys.argv[2]))
elif sys.argv[1:-1] in (['inspect', '--raw'], ['inspect', '--raw', '--config']) and sys.argv[-1].startswith('oci-archive:'):
    sys.stdout.buffer.write(inspect(sys.argv[-1].removeprefix('oci-archive:'), '--config' in sys.argv))
else:
    raise SystemExit('unsupported fixture operation')
