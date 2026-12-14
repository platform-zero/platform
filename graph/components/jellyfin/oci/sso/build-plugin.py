#!/usr/bin/env python3
"""Build the unshipped Quick Connect adapter against pinned offline inputs.

Creates an isolated plugin staging directory, not a generated stack. No package
restore, plugin installation, source image execution, or implicit activation.
"""
import argparse
import hashlib
import html
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from derive import SDK_VERSION, SDK_SHA512, SERVER_LAYER

# Locally acquired OCI archive manifest and the original config digest of 12.4.
MANIFEST = 'cf863eefc5fa7d2b8fa23bd8682807b2b94bd74a955efe947dd1127222199fb7'
CONFIG = '995797bf87597b4247190e0034827f7887b34e75a4f603374591eab4f44172cb'
OIDC_ZIP = 'c09f16ba31059a434ddd7f811e4f9608d4b4c4514cc80a5bf1ca33bee61e1107'
PACKAGE = 'P0.Media.Sso.dll'
DUENDE = ('Duende.IdentityModel.dll', 'Duende.IdentityModel.OidcClient.dll')
IDENTITY = tuple('Microsoft.IdentityModel.' + n + '.dll' for n in
                 ('Abstractions', 'JsonWebTokens', 'Logging', 'Tokens'))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_member(tar, name, limit):
    item = tar.getmember(name)
    require(item.isfile() and item.size <= limit, 'unexpected OCI member')
    return tar.extractfile(item).read()


def libraries(image, work):
    with tarfile.open(image, 'r:') as source:
        def blob(digest, limit):
            data = read_member(source, 'blobs/sha256/' + digest, limit)
            require(hashlib.sha256(data).hexdigest() == digest, 'unexpected OCI blob')
            return data

        index = json.loads(read_member(source, 'index.json', 16_384))
        entry, = index['manifests']
        require(entry['digest'] == 'sha256:' + MANIFEST, 'unexpected Jellyfin manifest')
        manifest = json.loads(blob(MANIFEST, 32_768))
        require(manifest['config']['digest'] == 'sha256:' + CONFIG, 'unexpected Jellyfin config')
        require(sum(x['digest'] == 'sha256:' + SERVER_LAYER for x in manifest['layers']) == 1,
                'Jellyfin server layer missing')
        with (work/'server.tar.gz').open('xb') as f:
            f.write(blob(SERVER_LAYER, 512 * 1024**2))
    refs = work/'ref'; refs.mkdir()
    with tarfile.open(work/'server.tar.gz', 'r:gz') as layer:
        for item in layer:
            path = Path(item.name)
            if (item.isfile() and path.parent == Path('jellyfin') and path.suffix == '.dll'
                    and path.name.startswith(('Jellyfin.', 'MediaBrowser.'))):
                with (refs/path.name).open('xb') as f:
                    shutil.copyfileobj(layer.extractfile(item), f)
    (work/'server.tar.gz').unlink()
    return list(refs.glob('*.dll'))


def checked(path, expected, algorithm):
    with path.open('rb') as f:
        require(hashlib.file_digest(f, algorithm).hexdigest() == expected, 'unexpected offline input')


def build(image, sdk, oidc_zip, output):
    require(not os.path.lexists(output), 'output path must be new')
    checked(sdk, SDK_SHA512, 'sha512')
    checked(oidc_zip, OIDC_ZIP, 'sha256')
    with tempfile.TemporaryDirectory(prefix='media-sso-', dir=output.parent) as tmp:
        work = Path(tmp); refs = libraries(image, work)
        with tarfile.open(sdk, 'r:gz') as archive:
            archive.extractall(work/'sdk', filter='data')
        staged = work/'plugin'; staged.mkdir()
        with zipfile.ZipFile(oidc_zip) as archive:
            require(len(archive.namelist()) == len(set(archive.namelist())), 'duplicate dependency')
            for name in DUENDE:
                (staged/name).write_bytes(archive.read(name))
        for name in IDENTITY:
            source, = (work/'sdk/sdk'/SDK_VERSION/'DotnetTools/dotnet-user-jwts').glob('*/tools/net10.0/any/'+name)
            shutil.copyfile(source, staged/name)
        refs += list(staged.glob('*.dll'))
        assemblies = ''.join(f'<Reference Include="{html.escape(p.stem)}"><HintPath>{html.escape(str(p))}</HintPath></Reference>'
                             for p in sorted(refs))
        sources = ''.join(f'<Compile Include="{html.escape(str(p))}"/>' for p in sorted(HERE.glob('*.cs')))
        (work/'NuGet.Config').write_text('<configuration><packageSources><clear/></packageSources></configuration>')
        dotnet = work/'sdk/dotnet'
        env = {'HOME': str(work), 'PATH': '/usr/sbin:/usr/bin:/bin', 'DOTNET_CLI_HOME': str(work),
               'DOTNET_CLI_TELEMETRY_OPTOUT': '1', 'DOTNET_SKIP_FIRST_TIME_EXPERIENCE': '1'}
        for test in (False, True):
            dest = work / ('checks' if test else 'out'); dest.mkdir()
            more = (f'<Compile Include="{html.escape(str(HERE/"tests/IssuerChecks.cs"))}"/>' if test else '')
            (dest/'Media.csproj').write_text(f'''<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>
                <TargetFramework>net10.0</TargetFramework><AssemblyName>P0.Media.Sso</AssemblyName>
                <OutputType>{'Exe' if test else 'Library'}</OutputType><Nullable>enable</Nullable>
                <PathMap>{html.escape(str(HERE))}=/src,{html.escape(str(work))}=/build</PathMap>
                <NuGetAudit>false</NuGetAudit><TreatWarningsAsErrors>true</TreatWarningsAsErrors>
                </PropertyGroup><ItemGroup><FrameworkReference Include="Microsoft.AspNetCore.App"/>
                {assemblies}{sources}{more}</ItemGroup></Project>''')
            subprocess.run(['unshare', '-Urn', dotnet, 'build', 'Media.csproj', '-c', 'Release', '--nologo',
                            '--disable-build-servers', '--configfile', work/'NuGet.Config'], cwd=dest, env=env, check=True)
            assembly = dest/'bin/Release/net10.0'/PACKAGE
            if test:
                subprocess.run(['unshare', '-Urn', dotnet, assembly], env=env, check=True)
            else:
                shutil.copyfile(assembly, staged/PACKAGE)
        (staged/'meta.json').write_text(json.dumps(dict(guid='91eff829-1239-4f33-8722-126b393e4da4',
            name='P0 Media OIDC', version='1.0.0.0', targetAbi='12.4.0.0', status='Active', autoUpdate=False), sort_keys=True)+'\n')
        output.mkdir(mode=0o700)
        for file in sorted(staged.iterdir()):
            os.link(file, output/file.name)
            print(hashlib.sha256(file.read_bytes()).hexdigest(), file.name)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for field in ('image', 'sdk', 'oidc_zip', 'output'):
        p.add_argument(field, type=lambda path: Path(path).absolute())
    os.umask(0o077)
    build(**vars(p.parse_args()))
