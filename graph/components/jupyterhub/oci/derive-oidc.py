#!/usr/bin/env python3
"""Add a verified PyJWT wheel as a private zipimport input to the pinned Hub OCI."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile

BASE = 'sha256:f669aa09ac72264227e2be9e40ce149cc3ac0ca19cf7c04fc157b3b4105a96cc'
CONFIG = 'sha256:aa55d9e11e14a4b1f33de16760d6135d21077da56a8dfb5436c98bd332a969b7'
WHEEL = '42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193'


def desc(data):
    return dict(digest='sha256:' + hashlib.sha256(data).hexdigest(), size=len(data))


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def put(out, name, data):
    info = tarfile.TarInfo(name); info.mode = 0o644; info.size = len(data)
    out.addfile(info, io.BytesIO(data))


def require(ok, message):
    if not ok: raise ValueError(message)


def derive(base, wheel, output):
    require(not os.path.lexists(output), 'output must not exist')
    dependency = wheel.read_bytes()
    require(desc(dependency)['digest'] == 'sha256:' + WHEEL, 'unexpected PyJWT wheel')
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode='w:', format=tarfile.USTAR_FORMAT) as layer:
        put(layer, 'opt/p0/hub/pyjwt-2.15.1-py3-none-any.whl', dependency)
    raw = b.getvalue(); packed = gzip.compress(raw, mtime=0)
    with tarfile.open(base, 'r:') as source, tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        def blob(d):
            digest = d['digest']
            require(digest.startswith('sha256:') and len(digest) == 71, 'invalid descriptor')
            item = source.getmember('blobs/sha256/'+digest[7:])
            require(item.isfile() and item.size == d['size'], 'invalid blob')
            return source.extractfile(item)

        def load(d):
            with blob(d) as content: data = content.read()
            require(desc(data)['digest'] == d['digest'], 'wrong blob digest')
            return json.loads(data)

        index = json.load(source.extractfile('index.json')); manifest_desc, = index['manifests']
        require(manifest_desc['digest'] == BASE, 'unexpected base manifest')
        manifest = load(manifest_desc)
        require(manifest['config']['digest'] == CONFIG, 'unexpected base config')
        config = load(manifest['config']); require((config['os'], config['architecture']) == ('linux','amd64'), 'unexpected platform')
        config['rootfs']['diff_ids'].append(desc(raw)['digest'])
        config['history'].append(dict(created_by='P0: install pinned PyJWT for the explicit Hub OIDC profile'))
        cfg = encode(config); manifest['config'].update(desc(cfg))
        layers = manifest['layers'].copy()
        manifest['layers'].append(dict(mediaType=layers[-1]['mediaType'], **desc(packed)))
        mf = encode(manifest); manifest_desc.update(desc(mf))
        dest = Path(tmp)/'hub.oci'
        with tarfile.open(dest, 'w:', format=tarfile.USTAR_FORMAT) as out:
            for name in ('blobs','blobs/sha256'):
                entry = tarfile.TarInfo(name); entry.type = tarfile.DIRTYPE; entry.mode = 0o700; out.addfile(entry)
            put(out, 'oci-layout', encode({'imageLayoutVersion':'1.0.0'})); put(out, 'index.json', encode(index))
            for d in layers:
                with blob(d) as f:
                    require('sha256:'+hashlib.file_digest(f,'sha256').hexdigest() == d['digest'], 'wrong base layer digest')
                    f.seek(0); i = tarfile.TarInfo('blobs/'+d['digest'].replace(':','/')); i.size = d['size']; out.addfile(i,f)
            for data in (cfg,mf,packed): put(out, 'blobs/sha256/'+desc(data)['digest'][7:], data)
        os.link(dest,output)
        print(json.dumps(dict(manifest=desc(mf)['digest'],config=desc(cfg)['digest'])))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('base','wheel','output'): p.add_argument(name,type=Path)
    os.umask(0o077); derive(**vars(p.parse_args()))
