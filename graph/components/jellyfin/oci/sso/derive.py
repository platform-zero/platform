#!/usr/bin/env python3
"""Append the tested offline plugin staging directory to the pinned Jellyfin candidate."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile

BASE = 'cb7eb6203ef4e07cde8bc3ca38960f17502cae559f728654b56b8e625cdca9a7'
CONFIG = 'a81663f07062e519e0caabb60c00f5e76730e47e66e317ecc5a416791cc8cf09'
PINS = {
    'P0.Media.Sso.dll': '7ba22a7e733e89131328db9a62960023d77c1d6a5c8eb79fa3205e1857a33ca0',
    'Duende.IdentityModel.OidcClient.dll': '2a0d119a3d004f8ac8e815569c8d327580790491008d140a8458f9ce49ad02ae',
    'Duende.IdentityModel.dll': '60796e3daeaa9a1620c8996698af239cedbcd6a89fc8bc8289290531f02c0183',
    'Microsoft.IdentityModel.Abstractions.dll': '84a6c307fe84453c9fc3a1af45bf2302b5d2aba4d5b9bfb7d581d6a28787461f',
    'Microsoft.IdentityModel.JsonWebTokens.dll': '4f61fd3d3f5003951a09cdd27ffdc3c4841a158d27a6d7247be3e5939e7dab32',
    'Microsoft.IdentityModel.Logging.dll': '2bc4582ae62236f066901a7dcb2a88d04a181ad1978f2db2f4314df6ae1a50c6',
    'Microsoft.IdentityModel.Tokens.dll': '106db045348a9b767f3002d4ec3bb582c9141f6d8e9966e1e0ad58a71ba42b8b',
    'meta.json': '7ddb6979bd7ed4a0c0334b3d73615c4b9bf2390b9bdb7b671afc9ca7b9842f64',
}


def sha(data): return hashlib.sha256(data).hexdigest()
def encode(o): return json.dumps(o, sort_keys=True, separators=(',', ':')).encode()
def desc(data): return {'size': len(data), 'digest': 'sha256:' + sha(data)}
def require(ok, why):
    if not ok: raise ValueError(why)


def put(archive, name, data):
    item = tarfile.TarInfo(name); item.size = len(data); item.mode = 0o644
    archive.addfile(item, io.BytesIO(data))


def build(base, plugin, output):
    require(not os.path.lexists(output), 'output must be a new file')
    require({p.name for p in plugin.iterdir()} == PINS.keys(), 'unexpected plugin file list')
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:', format=tarfile.USTAR_FORMAT) as layer:
        for name, digest in sorted(PINS.items()):
            file = plugin/name
            require(file.is_file() and not file.is_symlink() and file.stat().st_size < 2**22, 'unexpected plugin file')
            data = file.read_bytes(); require(sha(data) == digest, 'unexpected plugin digest')
            put(layer, 'opt/p0/jellyfin/P0Media_1.0.0.0/' + name, data)
    raw = buf.getvalue()
    with tarfile.open(base, 'r:') as source, tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        def open_blob(d):
            digest = d['digest']; require(digest.startswith('sha256:') and len(digest) == 71, 'invalid descriptor')
            item = source.getmember('blobs/sha256/' + digest[7:]); require(item.isfile() and item.size == d['size'], 'bad blob')
            return source.extractfile(item)
        def read(d):
            with open_blob(d) as f: data = f.read()
            require(desc(data) == {k:d[k] for k in ('size','digest')}, 'bad digest')
            return data
        index = json.load(source.extractfile('index.json')); original, = index['manifests']
        require(original['digest'] == 'sha256:' + BASE, 'unexpected playback base')
        manifest = json.loads(read(original)); layers = manifest['layers'].copy()
        require(manifest['config']['digest'] == 'sha256:' + CONFIG, 'unexpected playback config')
        cfg = json.loads(read(manifest['config']))
        require((cfg['os'],cfg['architecture']) == ('linux','amd64'), 'unexpected platform')
        cfg['rootfs']['diff_ids'].append('sha256:' + sha(raw)); cfg['history'].append({'created_by':'P0 scoped Jellyfin media OIDC plugin'})
        config = encode(cfg); manifest['config'].update(desc(config))
        packed = gzip.compress(raw, mtime=0)
        manifest['layers'].append({'mediaType':layers[-1]['mediaType'], **desc(packed)})
        mf = encode(manifest); original.update(desc(mf))
        staged = Path(tmp)/'candidate.oci'
        with tarfile.open(staged, 'w:', format=tarfile.USTAR_FORMAT) as out:
            for name in ('blobs', 'blobs/sha256'):
                entry = tarfile.TarInfo(name); entry.type = tarfile.DIRTYPE; entry.mode = 0o700; out.addfile(entry)
            put(out,'oci-layout',encode({'imageLayoutVersion':'1.0.0'})); put(out,'index.json',encode(index))
            for d in layers:
                with open_blob(d) as f:
                    require('sha256:' + hashlib.file_digest(f,'sha256').hexdigest() == d['digest'], 'bad layer digest')
                    f.seek(0); item=tarfile.TarInfo('blobs/'+d['digest'].replace(':','/')); item.size=d['size']; out.addfile(item,f)
            for data in (packed,config,mf): put(out,'blobs/sha256/'+sha(data),data)
        os.link(staged,output)
        print(json.dumps({'manifest':sha(mf),'config':sha(config)}))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('base','plugin','output'): p.add_argument(arg,type=Path)
    os.umask(0o077); build(**vars(p.parse_args()))
