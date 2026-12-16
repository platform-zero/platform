#!/usr/bin/env python3
"""Offline, reproducible rebuild of clients which compile the OIDC authority into code."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
COMPONENTS = HERE.parents[1] / 'graph/components'
# Pinned canonical private SSO archives, not any running site's images.
BASES = {
    'donetick': 'e834a92f948269dc46a93905bd88acaff2ffa7e7447956360617c737bac1d3ee',
    'sogo-session': '48f836ca1777ccd9511a4c594961551ebd1c75a8ebc78b4f019ea85422edb4e6',
    'qbittorrent-session': '3b0560b460fc7f34b8649e0442803827a675b393bd5c430db6949b5bf9f89d10',
    'jellyfin': '98a73a160b194e95313b30608c11846422d8b8b43442726cf9b320c3c6f9ab57',
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def adapt(path, host):
    text = path.read_text()
    require(text.count('.p0.home.arpa') == 2 and
            'https://auth.p0.home.arpa/realms/p0v3' in text and
            host + '.p0.home.arpa' in text, 'unrecognized adapter origins')
    path.write_text(text.replace('.p0.home.arpa', '.datamancy.net'))


def chore(work, archive, source):
    recipe = COMPONENTS / 'donetick/oci'
    circle = module(recipe / 'derive-circle.py')
    circle.unpack(source, 'ff69bfe0ea3bb3c980ab1372bd23a0714df2a10b6690c8275d68a5521f03f312', work)
    tree = work / 'donetick-0.1.91'
    with tarfile.open(archive, 'r:') as oci:
        def payload(desc):
            return oci.extractfile('blobs/' + desc['digest'].replace(':', '/')).read()
        manifest, = json.load(oci.extractfile('index.json'))['manifests']
        servers = []
        # Recover only the shipped web assets, not the private OIDC executable.
        for layer in json.loads(payload(manifest))['layers'][:-1]:
            with tarfile.open(fileobj=io.BytesIO(payload(layer))) as files:
                servers.extend(files.extractfile(f).read() for f in files if f.isfile() and f.name in ('donetick', './donetick'))
        stock, = servers
        circle.web_assets(stock, tree / 'frontend', file_count=259,
            expected_binary='71ecd21f98506600d7dcd7e63f87b03c7f6f19125418f3617921ffa76f58c40a',
            expected_assets='bcda1f55900ea1913ca88292198c436808ee8ec7dbdf901aceef64aec5b91cb8')
    for patch in (recipe/'get-chore-not-found.patch', recipe/'circle-detail-not-found.patch',
                  recipe/'postgres.patch', recipe/'sso/subject-0.1.91.patch'):
        sp.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1'], cwd=tree, input=patch.read_bytes(), check=True)
    for name in ('subject.go', 'subject_test.go'):
        shutil.copyfile(recipe/'sso'/name, tree/'internal/user'/name)
    adapt(tree/'internal/user/subject.go', 'donetick')
    return tree


def build(oci, source, sdk, plugin_zip, modules, output):
    archives = {name: oci/(name+'.oci') for name in BASES}
    for name, path in archives.items():
        require(digest(path) == BASES[name], 'wrong private archive: ' + name)
    env = dict(os.environ, GOPROXY='off', GOMODCACHE=str(modules.resolve(strict=True)), GOTOOLCHAIN='local',
               CGO_ENABLED='0', GOOS='linux', GOARCH='amd64', GOWORK='off', GOENV='off', GOFLAGS='')
    require(sp.check_output(['go', 'env', 'GOVERSION'], env=env).strip() == b'go1.25.12', 'expected Go 1.25.12')
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        work = Path(directory)
        stage = work/'adapters'; stage.mkdir()
        for name, host in [('sogo', 'groupware'), ('qbittorrent', 'qbittorrent'), ('donetick', 'donetick')]:
            flags = '-s -w'
            if name == 'donetick':
                tree = chore(work, archives[name], source)
                tests = ['-run', '^TestSiteIdentityBelongsToOriginalAccount$', './internal/user']
                flags += ' -X donetick.com/core/config.Version=v0.1.91-p0.pg.subject'
            else:
                tree = shutil.copytree(COMPONENTS/name/'sso', work/name)
                adapt(tree/'main.go', host)
                name += '-session'
                tests = ['.']
            for command in (['mod', 'verify'], ['test', '-p', '4', '-mod=readonly', *tests],
                            ['build', '-p', '4', '-mod=readonly', '-trimpath', '-buildvcs=false', '-ldflags='+flags, '-o', stage/name, '.']):
                sp.run(['go', *command], cwd=tree, env=env, check=True)
        media = shutil.copytree(COMPONENTS/'jellyfin/oci', work/'media', ignore=shutil.ignore_patterns('__pycache__'))
        adapt(media/'sso/Issuer.cs', 'jellyfin')
        abi = module(media/'sso/build-plugin.py')
        # This locked derivative retains the identical, separately checked server ABI layer.
        abi.MANIFEST = 'cf102548a5c48f0e2e84bec8facc9f5cb707fab41a8df4157503a9eaa1c266a2'
        abi.CONFIG = 'd7770624addca31d82d7509f28ca12c494fde0511fed6ece8ebc952398b99ce0'
        abi.build(archives['jellyfin'], sdk, plugin_zip, work/'plugin')
        shutil.copyfile(work/'plugin'/abi.PACKAGE, stage/'jellyfin')
        output.mkdir(mode=0o700)
        for name in BASES:
            print(name, digest(stage/name))
            (stage/name).rename(output/name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('oci', 'source', 'sdk', 'plugin_zip', 'modules', 'output'):
        parser.add_argument(arg, type=lambda p: Path(p).resolve())
    os.umask(0o077)
    build(**vars(parser.parse_args()))
