#!/usr/bin/env python3
"""Assemble the pinned linux/amd64 Python base and an allowlisted, deterministic payload layer."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import runpy
import tarfile

BASE = 'docker.io/library/python@sha256:1284ed9f6807edb3fb05db99bce501971395b964ea445bc6d19d4eb5712ffeb6'
MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
CONFIG = 'application/vnd.oci.image.config.v1+json'
LAYER = 'application/vnd.oci.image.layer.v1.tar+gzip'
HERE = Path(__file__).resolve().parent
PACKS = HERE.parents[2] / 'resources/rss-packs/v1'
PACKS_SHA256 = '90e1a1f904b08dff04c4e3d1cc10e207243b19f7e624da8e33a183daa33488b6'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'


def add(tar, name, data, mode=0o644):
    info = tarfile.TarInfo(name)
    info.mode = mode
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def desc(media, data):
    return {'mediaType': media, 'digest': 'sha256:' + digest(data), 'size': len(data)}


def catalog():
    manifest = (PACKS / 'manifest.json').read_bytes()
    if digest(manifest) != PACKS_SHA256:
        raise ValueError('canonical RSS pack manifest changed')
    feeds = []
    for entry in json.loads(manifest)['packs']:
        raw = (PACKS / (entry['name'] + '.json')).read_bytes()
        if digest(raw) != entry['sha256']:
            raise ValueError('RSS pack differs from the canonical manifest')
        feeds += [row | {'pack': entry['name']} for row in json.loads(raw)['feeds']]
    if len(feeds) != 47 or len({row['account'] for row in feeds}) != 47:
        raise ValueError('expected the canonical 47 distinct RSS accounts')
    return encode(sorted(feeds, key=lambda row: row['account']))


def build(base, wheel, out):
    def blob(expected):
        key = expected['digest'].removeprefix('sha256:')
        data = (base / 'blobs/sha256' / key).read_bytes()
        if digest(data) != key or len(data) != expected['size']:
            raise ValueError('input OCI descriptor failed verification')
        return data

    index = json.loads((base / 'index.json').read_bytes())
    [pinned] = index['manifests']
    if pinned['digest'] != BASE.split('@')[1] or pinned['mediaType'] != MANIFEST:
        raise ValueError('expected the exact linux/amd64 Python OCI base manifest')
    base_manifest = json.loads(blob(pinned))
    config = json.loads(blob(base_manifest['config']))
    if (config['os'], config['architecture']) != ('linux', 'amd64'):
        raise ValueError('wrong base config platform')

    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        add(tar, 'usr/local/libexec/p0-rss/publisher.py', (HERE / 'publisher.py').read_bytes())
        add(tar, 'usr/local/libexec/p0-rss/feeds.json', catalog())
        driver = runpy.run_path(str(HERE.parents[1] / 'postgres-clients/driver.py'))
        driver['install']('mastodon-rss-publisher', wheel, tar, add)
    raw = payload.getvalue()
    layer = gzip.compress(raw, compresslevel=9, mtime=0)
    config['rootfs']['diff_ids'].append('sha256:' + digest(raw))
    config.setdefault('history', []).append({'created_by': 'p0 canonical RSS payload r1'})
    config['config'] = {
        'Env': ['PATH=/usr/local/bin:/usr/bin:/bin', 'LANG=C.UTF-8'],
        'WorkingDir': '/', 'User': '10000:10000',
        'Entrypoint': ['/usr/local/bin/python3', '-I', '/usr/local/libexec/p0-rss/publisher.py'],
        'Cmd': ['serve-disabled'],
        'Labels': {'org.opencontainers.image.title': 'P0 private Mastodon RSS publisher',
                   'org.opencontainers.image.version': '1',
                   'org.opencontainers.image.base.digest': BASE.split('@')[1]},
    }
    cb = encode(config)
    ld = desc(LAYER, layer)
    cd = desc(CONFIG, cb)
    manifest = encode({'schemaVersion': 2, 'mediaType': MANIFEST, 'config': cd,
                       'layers': base_manifest['layers'] + [ld]})
    md = desc(MANIFEST, manifest)
    with out.open('xb') as stream, tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        # Explicit directory headers allow containers/image to unpack rootlessly.
        for name in ('blobs', 'blobs/sha256'):
            directory = tarfile.TarInfo(name)
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            tar.addfile(directory)
        add(tar, 'oci-layout', encode({'imageLayoutVersion': '1.0.0'}))
        add(tar, 'index.json', encode({'schemaVersion': 2, 'manifests': [md]}))
        for descriptor in base_manifest['layers']:
            add(tar, 'blobs/sha256/' + descriptor['digest'][7:], blob(descriptor))
        for descriptor, data in ((cd, cb), (ld, layer), (md, manifest)):
            add(tar, 'blobs/sha256/' + descriptor['digest'][7:], data)
    print(f'OCI manifest {md["digest"]}; config {cd["digest"]}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base_layout', type=Path)
    parser.add_argument('wheel', type=Path)
    parser.add_argument('new_archive', type=Path)
    args = parser.parse_args()
    build(args.base_layout, args.wheel, args.new_archive)
