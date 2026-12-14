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
    'donetick': '1c093906403d8e867b93d3ed95afb082354bb904a4c9a772d22329ba45cf0d5e',
    'sogo-session': '48f836ca1777ccd9511a4c594961551ebd1c75a8ebc78b4f019ea85422edb4e6',
    'qbittorrent-session': '3b0560b460fc7f34b8649e0442803827a675b393bd5c430db6949b5bf9f89d10',
    'jellyfin': '034757b5b31f837289d97a80cf7afc2923a9ba7ccc7b863b8e83b262235659cf',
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
    for patch in (recipe/'get-chore-not-found.patch', recipe/'circle-detail-not-found.patch', recipe/'sso/subject.patch'):
        change = patch.read_bytes()
        if patch.name == 'subject.patch':
            # v0.1.91 adds Timezone in the signup record. Keep that upstream
            # field: replace just the old initializer hunk with one insertion.
            require(hashlib.sha256(change).hexdigest() == 'db827be1b773cff26b9b60391bb538cd16643ab8f747bc166352463c25457dc6',
                    'unreviewed subject patch')
            start = change.index(b'@@ -158,12 +164,13 @@')
            end = change.index(b'@@ -1946,7 +1953,11 @@', start)
            change = (change[:start] + b'@@ -180,2 +186,3 @@\n'
                      b' \tif insertedUser, err = h.userRepo.CreateUser(c, &uModel.User{\n'
                      b'+\t\tSiteIdentity: &key,\n \t\tUsername:    signupReq.Username,\n' + change[end:])
        sp.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1'], cwd=tree, input=change, check=True)
    for name in ('subject.go', 'subject_test.go'):
        shutil.copyfile(recipe/'sso'/name, tree/'internal/user'/name)
    adapt(tree/'internal/user/subject.go', 'donetick')
    return tree


def build(oci, source, sdk, plugin_zip, modules, output):
    archives = {name: oci/(name+'.oci') for name in BASES}
    for name, path in archives.items():
        require(digest(path) == BASES[name], 'wrong private archive: ' + name)
    env = dict(os.environ, GOPROXY='off', GOTOOLCHAIN='local', CGO_ENABLED='0', GOOS='linux', GOARCH='amd64', GOWORK='off')
    require(sp.check_output(['go', 'env', 'GOVERSION'], env=env).strip() == b'go1.25.12', 'expected Go 1.25.12')
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        work = Path(directory)
        stage = work/'adapters'; stage.mkdir()
        for name, host in [('sogo', 'groupware'), ('qbittorrent', 'qbittorrent'), ('donetick', 'donetick')]:
            flags = '-s -w'
            if name == 'donetick':
                tree = chore(work, archives[name], source)
                env['GOMODCACHE'] = str(modules)
                tests = ['-run', '^TestSiteIdentityBelongsToOriginalAccount$', './internal/user']
                flags += ' -X donetick.com/core/config.Version=v0.1.91-p0.subject'
            else:
                tree = shutil.copytree(COMPONENTS/name/'sso', work/name)
                adapt(tree/'main.go', host)
                name += '-session'
                tests = ['.']
            for command in (['test', '-p', '4', '-mod=readonly', *tests],
                            ['build', '-p', '4', '-mod=readonly', '-trimpath', '-buildvcs=false', '-ldflags='+flags, '-o', stage/name, '.']):
                sp.run(['go', *command], cwd=tree, env=env, check=True)
        media = shutil.copytree(COMPONENTS/'jellyfin/oci', work/'media', ignore=shutil.ignore_patterns('__pycache__'))
        adapt(media/'sso/Issuer.cs', 'jellyfin')
        abi = module(media/'sso/build-plugin.py')
        # This locked derivative retains the identical, separately checked server ABI layer.
        abi.MANIFEST = '46729bbf48280456df04164ac3e64654aef1cedee8bb59572603662601a7bef9'
        abi.CONFIG = '53ce948c63c3fffab681fac9ff6bf24fb553264df1b0fc8c3a0418de747446f8'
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
