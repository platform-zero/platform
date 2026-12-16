#!/usr/bin/env python3
"""Offline, additive application layers for the Debian guest's verified PostgreSQL clients."""
import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import runpy

HERE = Path(__file__).resolve().parent
DT = HERE.parent / 'donetick/oci'
BASE = {
    'donetick': 'e1a14fc91c25b218c68e28d553895f55f24b2ac7e35dc08329e95f39c77a7534',
    'jupyterhub': '8e6c0abca363f7cc1e01029e4ebed88093b9e059ba4d66a86b919157d5d41f0a',
    'searxng': 'eb77135f06a2af8b586fd3eecc476bf24e91b337b39624bff4dc4b93bd95c09f',
}
install_driver = runpy.run_path(str(HERE/'driver.py'))['install']


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def desc(data):
    return {'digest': 'sha256:' + sha(data), 'size': len(data)}


def put(tar, name, data, mode=0o644):
    info = tarfile.TarInfo(name)
    info.mode, info.size, info.mtime = mode, len(data), 1780000000
    tar.addfile(info, io.BytesIO(data))


def donetick(args, work, stock):
    spec = importlib.util.spec_from_file_location('circle', DT / 'derive-circle.py')
    circle = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(circle)
    circle.unpack(args.source, 'ff69bfe0ea3bb3c980ab1372bd23a0714df2a10b6690c8275d68a5521f03f312', work)
    tree = work / 'donetick-0.1.91'
    circle.web_assets(stock, tree / 'frontend', file_count=259,
                      expected_binary='71ecd21f98506600d7dcd7e63f87b03c7f6f19125418f3617921ffa76f58c40a',
                      expected_assets='bcda1f55900ea1913ca88292198c436808ee8ec7dbdf901aceef64aec5b91cb8')
    patches = ['get-chore-not-found', 'circle-detail-not-found', 'postgres']
    if args.sso:
        patches.append('sso/subject-0.1.91')
        for file in ('subject.go', 'subject_test.go'):
            shutil.copyfile(DT / 'sso' / file, tree / 'internal/user' / file)
    for patch in patches:
        subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i', DT / (patch+'.patch')], cwd=tree, check=True)
    go = args.go.resolve(strict=True)
    env = dict(HOME=str(work), PATH=str(go.parent)+':/usr/bin:/bin', GOTOOLCHAIN='local', GOOS='linux', GOARCH='amd64',
               GOCACHE=str(work/'cache'), GOMODCACHE=str(args.modules.resolve(strict=True)), GOPROXY='off', CGO_ENABLED='0',
               GOMAXPROCS='4', TMPDIR=str(work))
    def run(*cmd):
        subprocess.run([go, *cmd], cwd=tree, env=env, check=True)
    require(subprocess.check_output([go, 'version'], env=env).strip() == b'go version go1.25.12 linux/amd64', 'unexpected SDK')
    run('mod', 'verify')
    if args.sso:
        run('test', '-mod=readonly', '-run', '^TestSiteIdentityBelongsToOriginalAccount$', './internal/user')
    version = 'v0.1.91-p0.pg.' + ('subject' if args.sso else 'circle')
    run('build', '-trimpath', '-mod=readonly', '-buildvcs=false', '-ldflags=-s -w -X donetick.com/core/config.Version='+version,
        '-o', work / 'server', '.')
    return (work/'server').read_bytes()


def derive(args):
    output = args.output.absolute()
    require(not os.path.lexists(output), 'output exists')
    app = args.app
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp, tarfile.open(args.base, 'r:') as src:
        work = Path(tmp)
        def read(d):
            item = src.getmember('blobs/'+d['digest'].replace(':', '/'))
            require(item.isfile() and item.size == d['size'], 'bad blob metadata')
            data = src.extractfile(item).read()
            require(desc(data)['digest'] == d['digest'], 'wrong blob digest')
            return data
        index = json.load(src.extractfile('index.json'))
        md, = index['manifests']
        require(md['digest'] == 'sha256:'+BASE[app], 'unexpected base manifest')
        manifest = json.loads(read(md))
        layers = manifest['layers'].copy()
        config = json.loads(read(manifest['config']))
        require((config['os'], config['architecture']) == ('linux', 'amd64'), 'wrong platform')
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:', format=tarfile.GNU_FORMAT) as layer:
            if app == 'donetick':
                servers = []
                for d in layers:
                    with tarfile.open(fileobj=io.BytesIO(read(d))) as old:
                        for entry in old:
                            if entry.name in ('donetick', './donetick') and entry.isfile():
                                servers.append(old.extractfile(entry).read())
                stock, = servers
                binary = donetick(args, work, stock)
                put(layer, 'donetick', binary, 0o755)
                config['config'].setdefault('Labels', {})['net.datamancy.donetick.backend.sha256'] = sha(binary)
            else:
                install_driver(app, args.wheel, layer, put)
                if app == 'searxng':
                    # Preserve the stock PostgreSQL engine's parameterized query and paging. The
                    # fixed private corpus returns URL/title/content (MainResult), not KeyValue.
                    # The base ships unchecked-hash bytecode (PEP 552, flags=1).
                    # Replacing its .py alone still executes the original .pyc,
                    # including its empty password and KeyValue output. Give the
                    # derivative a new module name with no inherited bytecode.
                    directory = 'usr/local/searxng/searx/engines/'
                    path = directory+'postgresql.py'
                    engines = []
                    for d in layers:
                        with tarfile.open(fileobj=io.BytesIO(read(d))) as old:
                            for entry in old:
                                name = entry.name.removeprefix('./')
                                require(not name.startswith((directory+'p0_corpus.', directory+'__pycache__/p0_corpus.')),
                                        'unexpected pre-existing corpus engine')
                                if name == path and entry.isfile():
                                    engines.append(old.extractfile(entry).read())
                    engine, = engines
                    require(sha(engine) == 'cfdd19cbc695e6b1f052fcd1f20ae42fcec5f04bc3ea3d9567b5121897e6a803',
                            'unexpected engine source')
                    engine = engine.replace(b'        password=password,\n', b'')  # libpq PGPASSWORD
                    engine = engine.replace(b'from searx.result_types import EngineResults',
                                            b'from searx.result_types import EngineResults, MainResult')
                    put(layer, directory+'p0_corpus.py',
                        engine.replace(b'res.types.KeyValue(kvmap=kvmap)', b'MainResult(**kvmap)'))
        raw = buf.getvalue()
        packed = gzip.compress(raw, mtime=0)
        config['rootfs']['diff_ids'].append('sha256:'+sha(raw))
        config['history'].append({'created_by': 'P0: verified PostgreSQL client for '+app})
        cfg = encode(config)
        manifest['config'].update(desc(cfg))
        manifest['layers'].append(dict(mediaType='application/vnd.oci.image.layer.v1.tar+gzip', **desc(packed)))
        mf = encode(manifest)
        md.update(desc(mf))
        dest = work/'client.oci'
        with tarfile.open(dest, 'w:', format=tarfile.USTAR_FORMAT) as out:
            for name in ('blobs', 'blobs/sha256'):
                entry = tarfile.TarInfo(name)
                entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                out.addfile(entry)
            put(out, 'oci-layout', encode({'imageLayoutVersion':'1.0.0'}))
            put(out, 'index.json', encode(index))
            for d in layers:
                put(out, 'blobs/'+d['digest'].replace(':', '/'), read(d))
            for data in (cfg, mf, packed):
                put(out, 'blobs/sha256/'+sha(data), data)
        os.link(dest, output)
        print(json.dumps(dict(app=app, manifest=sha(mf), config=sha(cfg), archive=sha(output.read_bytes())), sort_keys=True))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('app', choices=BASE)
    p.add_argument('base', type=Path)
    p.add_argument('output', type=Path)
    for key in ('source', 'go', 'modules', 'wheel'):
        p.add_argument('--'+key, type=Path)
    p.add_argument('--sso', action='store_true')
    args = p.parse_args()
    if args.app == 'donetick':
        if not (args.source and args.go and args.modules) or args.wheel:
            p.error('provide --go, --modules, --source for DoneTick')
    elif not args.wheel or args.sso or args.source or args.go or args.modules:
        p.error('provide only --wheel for Python clients')
    os.umask(0o077)
    derive(args)
