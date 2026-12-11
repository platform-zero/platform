#!/usr/bin/env python3
"""Offline, deterministic linux/amd64 candidate. Never execute the source image or replace an input."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
BASE = '7da5184caa38c553f219f6772476540081f392a68049e2b68c923f6daf877f8e'
CONFIG = '995797bf87597b4247190e0034827f7887b34e75a4f603374591eab4f44172cb'
SOURCE = '83d0d0e7f76e23e2e085c8ff67d28b772d35967d'
SOURCE_SHA256 = 'fa96b3e173525c871d3d0b2b3afd512bd692e2b2314935c223c1c44035ec7ea1'
SDK_VERSION = '10.0.403'
SDK_SHA512 = 'b7b3d8461cf98b07d2552ce9199702fa3ad010ac2671a5f8cd5136f7534e50f6855ba7bbb02b11494563f1d04156276a31cda1103b900e5eecd0d9473dc7b9c5'
SERVER_LAYER = 'da8ad6b417985357bc88c0d3d9c127bf2ad48beff5f69dbbfdc804392fe8ce99'
ORIGINAL_DLL = '4b072eaaa02732744ed9180c16418a4af739b376afa43e0a33d26bd262e71a19'
PATCHED_SOURCE = '8358b87553148d5495b37ce89790560ce99b6147a691bb6592e42c7e7a9ba356'
PATCHED_DLL = '1f3af632a2f2213f5f525b47d28a43da161a9e2e2d8a8a71553307af0d70d417'
DLL = 'Jellyfin.Api.dll'
EPOCH = 1793047785


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def add(archive, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = EPOCH
    info.mode = 0o644
    archive.addfile(info, io.BytesIO(data))


def check_archive(path, algorithm, expected):
    with path.open('rb') as f:
        require(hashlib.file_digest(f, algorithm).hexdigest() == expected, 'unexpected ' + path.name)
        f.seek(0)
        return tarfile.open(fileobj=io.BytesIO(f.read()), mode='r:gz')


def build_api(work, source, sdk_file, libraries):
    with check_archive(source, 'sha256', SOURCE_SHA256) as t:
        prefix = f'jellyfin-{SOURCE}/Jellyfin.Api/'
        for member in t:
            if member.name.startswith(prefix) and member.name.endswith('.cs') and member.isfile():
                relative = Path(member.name).relative_to(prefix)
                require('..' not in relative.parts, 'invalid source path')
                out = work/'src/Jellyfin.Api'/relative
                out.parent.mkdir(parents=True, exist_ok=True)
                with out.open('xb') as f:
                    shutil.copyfileobj(t.extractfile(member), f)
    subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-s', '-p1', '-i', str(HERE/'library-playback.patch')],
                   cwd=work/'src', check=True)
    require(sha((work/'src/Jellyfin.Api/Helpers/StreamingHelpers.cs').read_bytes()) == PATCHED_SOURCE,
            'unexpected patched streaming helper')
    with check_archive(sdk_file, 'sha512', SDK_SHA512) as sdk:
        sdk.extractall(work/'sdk', filter='data')
    # Compile the tagged API sources against the exact managed dependencies already
    # shipped by the base, without NuGet resolution, a plugin loader, or runtime patching.
    with tarfile.open(fileobj=io.BytesIO(libraries), mode='r:gz') as layer:
        (work/'ref').mkdir()
        for member in layer:
            path = Path(member.name)
            if member.isfile() and path.parent == Path('jellyfin') and path.suffix == '.dll':
                with (work/'ref'/path.name).open('xb') as f:
                    shutil.copyfileobj(layer.extractfile(member), f)
    require(sha((work/'ref'/DLL).read_bytes()) == ORIGINAL_DLL, 'wrong original Jellyfin.Api')
    (work/'AssemblyInfo.cs').write_text('[assembly:System.Reflection.AssemblyVersion("1.0.0.0")]\n'
        '[assembly:System.Reflection.AssemblyFileVersion("1.0.0.0")]\n'
        '[assembly:System.Runtime.CompilerServices.InternalsVisibleTo("Jellyfin.Api.Tests")]\n'
        '[assembly:System.Runtime.Versioning.TargetFramework(".NETCoreApp,Version=v10.0")]\n')
    args = ['-nologo', '-nostdlib+', '-target:library', '-nullable:enable', '-optimize+', '-deterministic+',
            '-langversion:14', '-define:RELEASE;NET;NETCOREAPP;NET10_0;NET10_0_OR_GREATER',
            f'"-pathmap:{work}=/build"', '-out:' + DLL]
    args += ['-r:' + str(f.relative_to(work)) for f in sorted((work/'ref').glob('*.dll')) if f.name not in (DLL, 'jellyfin.dll')]
    args += [str(f.relative_to(work)) for f in sorted((work/'src').rglob('*.cs'))] + ['AssemblyInfo.cs']
    (work/'csc.rsp').write_text('\n'.join(args) + '\n')
    subprocess.run([work/'sdk/dotnet', work/'sdk/sdk'/SDK_VERSION/'Roslyn/bincore/csc.dll', '@csc.rsp'],
                   cwd=work, env={'HOME': str(work), 'PATH': '/usr/bin:/bin', 'DOTNET_CLI_TELEMETRY_OPTOUT':'1'}, check=True)
    assembly = (work/DLL).read_bytes()
    require(sha(assembly) == PATCHED_DLL, 'unexpected compiled API assembly')
    return assembly


def derive(base, source, sdk, output):
    require(not output.exists() and not output.is_symlink(), 'output must be new')
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp, tarfile.open(base, 'r:') as archive:
        work = Path(tmp).resolve(); entries = archive.getmembers()
        require(len(entries) == len({m.name for m in entries}), 'duplicate archive entry')
        def read(name):
            member = archive.getmember(name)
            require(member.isfile() and member.size <= 512 * 1024**2, 'invalid input member')
            return archive.extractfile(member).read()
        def blob(digest):
            data = read('blobs/sha256/' + digest)
            require(sha(data) == digest, 'OCI blob digest mismatch')
            return data
        index = json.loads(read('index.json'))
        require(len(index['manifests']) == 1 and index['manifests'][0]['digest'] == 'sha256:' + BASE, 'wrong base manifest')
        manifest = json.loads(blob(BASE))
        require(manifest['config']['digest'] == 'sha256:' + CONFIG, 'wrong base config')
        config = json.loads(blob(CONFIG)); require(config['architecture'] == 'amd64' and config['os'] == 'linux', 'wrong platform')
        require(any(x['digest'] == 'sha256:' + SERVER_LAYER for x in manifest['layers']), 'missing server layer')
        api = build_api(work, source, sdk, blob(SERVER_LAYER))
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as layer:
            add(layer, 'jellyfin/' + DLL, api)
        raw = buf.getvalue(); packed = gzip.compress(raw, mtime=0)
        config['rootfs']['diff_ids'].append('sha256:' + sha(raw))
        config['history'].append({'created_by':'P0 local library authorization for Jellyfin ' + SOURCE})
        labels = config['config'].setdefault('Labels', {})
        labels.update({'org.opencontainers.image.base.digest':'sha256:' + BASE,
                       'net.datamancy.jellyfin.source': SOURCE,
                       'net.datamancy.jellyfin.patch.sha256': sha((HERE/'library-playback.patch').read_bytes())})
        cfg = encode(config)
        manifest['config'].update(digest='sha256:' + sha(cfg), size=len(cfg))
        manifest['layers'].append({'mediaType':manifest['layers'][-1]['mediaType'], 'digest':'sha256:' + sha(packed), 'size':len(packed)})
        mf = encode(manifest); index['manifests'][0].update(digest='sha256:' + sha(mf), size=len(mf))
        staged = work/'candidate.oci'
        with tarfile.open(staged, 'w:', format=tarfile.USTAR_FORMAT) as out:
            for directory in ('blobs', 'blobs/sha256'):
                info = tarfile.TarInfo(directory); info.type = tarfile.DIRTYPE; info.mode = 0o700
                info.mtime = EPOCH; out.addfile(info)
            add(out, 'oci-layout', encode({'imageLayoutVersion':'1.0.0'})); add(out, 'index.json', encode(index))
            for desc in manifest['layers'][:-1]:
                digest = desc['digest'].removeprefix('sha256:'); data = blob(digest)
                require(len(data) == desc['size'], 'layer size mismatch')
                add(out, 'blobs/sha256/' + digest, data)
            for data in (packed, cfg, mf):
                add(out, 'blobs/sha256/' + sha(data), data)
        os.link(staged, output)  # exclusive publication, same filesystem
        return {'source': SOURCE, 'baseManifest': BASE, 'patch': labels['net.datamancy.jellyfin.patch.sha256'],
                'api': sha(api), 'config': sha(cfg), 'manifest': sha(mf)}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('base', 'source', 'sdk', 'output'):
        p.add_argument(name, type=Path)
    os.umask(0o077)
    print(json.dumps(derive(**vars(p.parse_args())), sort_keys=True))
