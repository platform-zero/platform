#!/usr/bin/env python3
"""Package the pinned linux/amd64 static session bridge; no registry pulls."""
import argparse
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import tarfile


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def entry(tar, name, data, mode=0o444):
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), mode, 1764201600
    tar.addfile(info, io.BytesIO(data))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('binary', type=Path)
    p.add_argument('out', type=Path)
    p.add_argument('--name', choices=('qbittorrent-session','sogo-session'), default='qbittorrent-session')
    args = p.parse_args()
    binary = args.binary.read_bytes()
    if not binary.startswith(b'\x7fELF\x02\x01') or binary[18:20] != b'\x3e\x00':
        p.error('expected a linux/amd64 static build')
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode='w', format=tarfile.USTAR_FORMAT) as t:
        entry(t, args.name, binary, 0o555)
    prefix = 'application/vnd.oci.image.'
    blobs = {}

    def descriptor(kind, data):
        h = sha256(data).hexdigest()
        blobs[h] = data
        return dict(digest='sha256:' + h, size=len(data), mediaType=prefix + kind)

    raw = layer.getvalue()
    ld = descriptor('layer.v1.tar+gzip', gzip.compress(raw, mtime=0))
    cd = descriptor('config.v1+json', encode(dict(architecture='amd64', os='linux',
        config={'Entrypoint': ['/' + args.name], 'User': '65532'},
        rootfs={'type': 'layers', 'diff_ids': ['sha256:' + sha256(raw).hexdigest()]})))
    md = descriptor('manifest.v1+json', encode(dict(schemaVersion=2, mediaType=prefix+'manifest.v1+json', config=cd, layers=[ld])))
    md['annotations'] = {'org.opencontainers.image.ref.name': args.name}
    with args.out.open('xb') as f, tarfile.open(fileobj=f, mode='w', format=tarfile.USTAR_FORMAT) as t:
        entry(t, 'oci-layout', encode({'imageLayoutVersion': '1.0.0'}))
        entry(t, 'index.json', encode(dict(schemaVersion=2, manifests=[md])))
        for dirname in ('blobs', 'blobs/sha256'):
            d = tarfile.TarInfo(dirname)
            d.type, d.mode, d.mtime = tarfile.DIRTYPE, 0o700, 1764201600
            t.addfile(d)
        for h, data in sorted(blobs.items()):
            entry(t, 'blobs/sha256/' + h, data)
    print('config', cd['digest'], 'manifest', md['digest'], 'archive', sha256(args.out.read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
