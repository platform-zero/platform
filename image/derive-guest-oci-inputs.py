#!/usr/bin/env python3
"""Read-only source proof for the off-guest compiler. Stdout is one JSON input on success.

Inventory identities are the compiler's local archive manifest/config identities,
not registry tags. No member is extracted to disk and no image code is executed.
"""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import zlib
from email.parser import BytesHeaderParser


MAX_JSON = 1024 * 1024
MAX_SOURCE = 1024 * 1024
MAX_LAYER = 12 * 1024**3
HASH = re.compile(r'[a-f0-9]{64}')
DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
DOCKER_MANIFEST = 'application/vnd.docker.distribution.manifest.v2+json'
CONFIG_TYPES = {
    OCI_MANIFEST: 'application/vnd.oci.image.config.v1+json',
    DOCKER_MANIFEST: 'application/vnd.docker.container.image.v1+json',
}
LAYER_TYPES = {
    'application/vnd.oci.image.layer.v1.tar': False,
    'application/vnd.oci.image.layer.v1.tar+gzip': True,
    'application/vnd.docker.image.rootfs.diff.tar': False,
    'application/vnd.docker.image.rootfs.diff.tar.gzip': True,
}


class NoProof(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise NoProof(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_object(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'duplicate JSON key')
        return obj

    obj = json.loads(data, object_pairs_hook=unique)
    require(isinstance(obj, dict), 'expected JSON object')
    return obj


def pathname(name):
    while name.startswith('./'):
        name = name[2:]
    if name in ('.', ''):
        return ''
    require(len(name) <= 4096 and '\\' not in name and
            all(part not in ('', '.', '..') for part in name.split('/')),
            'unsafe tar path')
    return name


class StrictHeader(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf, encoding, errors):
        try:
            member = super().frombuf(buf, encoding, errors)
        except (tarfile.InvalidHeaderError, tarfile.EmptyHeaderError,
                tarfile.TruncatedHeaderError) as exc:
            # tarfile normally treats these as end-of-archive after the first member.
            raise tarfile.ReadError('invalid or missing tar header') from exc
        require(0 <= member.size <= MAX_LAYER, 'invalid tar member size')
        require(member.type not in (tarfile.GNUTYPE_SPARSE, tarfile.XGLTYPE),
                'unsupported tar extension')
        if member.type in (tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE,
                           tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            require(member.size <= MAX_JSON, 'unbounded tar extension')
        return member


def regular(member):
    return member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and member.sparse is None


class HashedReader:
    def __init__(self, stream, limit):
        self.stream = stream
        self.limit = limit
        self.count = 0
        self.hash = hashlib.sha256()

    def read(self, size):
        data = self.stream.read(size)
        self.count += len(data)
        require(self.count <= self.limit, 'layer exceeds size bound')
        self.hash.update(data)
        return data

    def verify(self, digest):
        require('sha256:' + self.hash.hexdigest() == digest, 'layer digest mismatch')


def ancestors(path):
    while '/' in path:
        path = path.rsplit('/', 1)[0]
        yield path
    yield ''


class Sources:
    """Exact files and/or branches to prove. No overlay reconstruction or link resolution.

    Relevant replacement files, links, whiteouts and opaque directories are refused,
    even if a later layer would restore the expected bytes.
    """
    def __init__(self, files=(), branches=(), inspect_path=None):
        self.files = set(files)
        self.branches = set(branches)
        self.parents = {parent for p in self.files | self.branches for parent in ancestors(p)}
        self.inspect_path = inspect_path
        self.contents = {}

    def in_branch(self, path):
        return any(path.startswith(branch + '/') for branch in self.branches)

    def overlaps(self, path):
        return (path in self.files or path in self.branches or path in self.parents or
                self.in_branch(path))

    def visit(self, layer, member):
        path = pathname(member.name)
        require(not any(parent in self.files for parent in ancestors(path)),
                'tar path descends through attested file')
        if self.inspect_path is not None:
            self.inspect_path(path)
        parent, _, base = path.rpartition('/')
        if base.startswith('.wh.'):
            target = parent if base == '.wh..wh..opq' else '/'.join(filter(None, (parent, base[4:])))
            require(not self.overlaps(target), 'whiteout affects attested source')
            return
        if not self.overlaps(path):
            return
        require(not any('overlay.' in key for key in member.pax_headers),
                'overlay metadata affects attested source')
        if path in self.parents or path in self.branches:
            require(member.isdir(), 'attested source ancestor is not a directory')
        elif path in self.files or not member.isdir():
            require(regular(member) and 0 < member.size <= MAX_SOURCE and path not in self.contents,
                    'changed, linked or duplicate attested source file')
            with layer.extractfile(member) as stream:
                data = stream.read()
            require(len(data) == member.size and len(self.contents) < 128, 'invalid source closure size')
            self.contents[path] = data

    def complete(self):
        require(self.files <= self.contents.keys(), 'missing attested source file')
        return self.contents


def end_of_tar(stream):
    # tarfile consumed the first zero block; require the second and only padding.
    require(stream.read(512) == bytes(512), 'missing tar end marker')
    while block := stream.read(1024 * 1024):
        require(not block.strip(b'\0'), 'data after tar end marker')


def read_layer(stream, descriptor, diff_id, sources):
    raw = HashedReader(stream, descriptor['size'])
    zipper = gzip.GzipFile(fileobj=raw) if LAYER_TYPES[descriptor['mediaType']] else None
    decoded = HashedReader(zipper if zipper is not None else raw, MAX_LAYER)
    try:
        with tarfile.open(fileobj=decoded, mode='r|', tarinfo=StrictHeader) as layer:
            count = 0
            while (entry := layer.next()) is not None:
                count += 1
                require(count <= 1_000_000, 'too many layer members')
                sources.visit(layer, entry)
                layer.members.clear()  # no filesystem extraction or hardlink resolution
            end_of_tar(layer.fileobj)
        decoded.verify(diff_id)
        raw.verify(descriptor['digest'])
        require(raw.count == descriptor['size'], 'truncated layer blob')
    finally:
        if zipper is not None:
            zipper.close()


def read_oci(path, manifest_digest, config_id, sources):
    require(DIGEST.fullmatch(manifest_digest) and HASH.fullmatch(config_id), 'invalid inventory identity')
    # Nonblocking open prevents a replaced archive (e.g. FIFO) from hanging before fstat.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as disk:
        st = os.fstat(disk.fileno())
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= MAX_LAYER, 'not a bounded regular OCI archive')
        with tarfile.open(fileobj=disk, mode='r:', tarinfo=StrictHeader) as outer:
            members = {}
            for entry in outer:
                name = pathname(entry.name)
                require(name not in members and len(members) < 512, 'ambiguous OCI archive members')
                members[name] = entry
            end_of_tar(disk)

            def member_for(name, limit):
                member = members.get(name)
                require(member is not None and regular(member) and 0 < member.size <= limit and
                        member.offset_data + member.size <= st.st_size, 'missing or invalid OCI member')
                return member

            def descriptor_member(descriptor, limit):
                digest = descriptor['digest']
                require(DIGEST.fullmatch(digest) and type(descriptor['size']) is int and
                        'urls' not in descriptor and 'data' not in descriptor, 'unsupported OCI descriptor')
                member = member_for('blobs/sha256/' + digest[7:], limit)
                require(member.size == descriptor['size'], 'OCI descriptor size mismatch')
                return member

            def read_json(member, digest=None):
                with outer.extractfile(member) as stream:
                    data = stream.read()
                require(len(data) == member.size, 'truncated OCI JSON')
                require(digest is None or 'sha256:' + sha(data) == digest, 'OCI manifest/config digest mismatch')
                return json_object(data)

            require(read_json(member_for('oci-layout', MAX_JSON)) == {'imageLayoutVersion': '1.0.0'},
                    'unsupported OCI layout')
            index = read_json(member_for('index.json', MAX_JSON))
            require(index['schemaVersion'] == 2 and len(index['manifests']) == 1,
                    'need an unambiguous single OCI manifest')
            selected = index['manifests'][0]
            kind = selected['mediaType']
            platform = selected.get('platform', {'os': 'linux', 'architecture': 'amd64'})
            require(kind in CONFIG_TYPES and selected['digest'] == manifest_digest and
                    (platform['os'], platform['architecture']) == ('linux', 'amd64'),
                    'archive index differs from selected linux/amd64 image')
            manifest = read_json(descriptor_member(selected, MAX_JSON), manifest_digest)
            config_desc = manifest['config']
            require(manifest['schemaVersion'] == 2 and manifest.get('mediaType', kind) == kind and
                    config_desc['mediaType'] == CONFIG_TYPES[kind] and config_desc['digest'] == 'sha256:' + config_id,
                    'manifest differs from selected image config')
            config = read_json(descriptor_member(config_desc, MAX_JSON), config_desc['digest'])
            require((config['os'], config['architecture']) == ('linux', 'amd64'), 'wrong OCI image platform')
            layers = manifest['layers']
            rootfs = config['rootfs']
            diff_ids = rootfs['diff_ids']
            require(rootfs['type'] == 'layers' and len(layers) == len(diff_ids) and 0 < len(layers) < 128,
                    'invalid OCI layer closure')
            for descriptor, diff_id in zip(layers, diff_ids):
                require(descriptor['mediaType'] in LAYER_TYPES and DIGEST.fullmatch(diff_id), 'unsupported OCI layer')
                with outer.extractfile(descriptor_member(descriptor, MAX_LAYER)) as blob:
                    read_layer(blob, descriptor, diff_id, sources)
            return config, sources.complete()


GEMS = 'usr/local/bundle/gems/'
SUJ = GEMS + 'sidekiq-unique-jobs-8.1.0/lib/sidekiq_unique_jobs/'
LUA = SUJ + 'lua/'
MASTODON_FILES = {
    'opt/mastodon/Gemfile.lock', 'opt/mastodon/lib/mastodon/version.rb',
    GEMS + 'sidekiq-8.1.6/lib/sidekiq/version.rb',
    GEMS + 'sidekiq-scheduler-6.0.2/lib/sidekiq-scheduler/version.rb',
    SUJ + 'version.rb', SUJ + 'script.rb',
}
MASTODON_VERSIONS = ['mastodon-4.7.4', 'sidekiq-8.1.6', 'sidekiq-unique-jobs-8.1.0', 'sidekiq-scheduler-6.0.2']
# Reviewed closure from the selected 4.7.4 archive: version sources / lockfile,
# SUJ script path, loader and renderer, 13 Lua scripts and 9 shared partials.
# SHA256 of sorted lines '<file SHA256>  <archive path>\n', not a script allowlist.
MASTODON_SOURCE_SHA = '349df174eee9f5bbdd13a3cd14d28c2ea3cfbd2378f6a48be50d53944fd463fb'


def mastodon_scripts(path, manifest, config, generation):
    require(re.fullmatch(r'q-[a-f0-9]{12}', generation), 'invalid guest namespace')
    image, files = read_oci(path, manifest, config, Sources(MASTODON_FILES, (LUA[:-1], SUJ + 'script')))
    source_index = ''.join(f'{sha(data)}  {name}\n' for name, data in sorted(files.items())).encode()
    require(sha(source_index) == MASTODON_SOURCE_SHA, 'Mastodon version or SUJ source closure changed')
    env = image['config']['Env']
    for name in ('MASTODON_VERSION_PRERELEASE=', 'MASTODON_VERSION_METADATA='):
        require([v for v in env if v.startswith(name)] == [name], 'Mastodon version override')
    # Load only our checkout's pure renderer. Never invoke the historical main/custody path.
    script = Path(__file__).resolve().parents[1] / 'scripts/derive_r9_mastodon_rendered_lua.py'
    spec = importlib.util.spec_from_file_location('p0_suj_renderer', script)
    renderer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(renderer)
    rows = renderer.rendered_lua_hashes({name[len(LUA):]: data for name, data in files.items() if name.startswith(LUA)})
    require(len(rows) == 13, 'incomplete Mastodon script closure')
    return dict(schemaVersion=1, generation=generation, versions=MASTODON_VERSIONS,
                imageManifestSha256=manifest[7:], renderedSha256=rows)


def valkey_version(path, manifest, config):
    image, _ = read_oci(path, manifest, config, Sources())
    values = [v for v in image['config']['Env'] if v.startswith('VALKEY_VERSION=')]
    require(values == ['VALKEY_VERSION=7.2.15'], 'Valkey provider version changed')
    return values[0].split('=', 1)[1]


BENCH = 'home/frappe/frappe-bench/'
FRAPPE = BENCH + 'apps/frappe/'
SITE_PACKAGES = BENCH + 'env/lib/python3.11/site-packages/'
ERP_VERSIONS = {'frappe': '15.125.0', 'rq': '1.15.1', 'redis': '4.5.5'}


def erp_attestation(path, manifest, config, expected):
    versions = {name + 'Version': version for name, version in ERP_VERSIONS.items()}
    require(expected.keys() == versions.keys() | {'hashes'} and all(expected[k] == v for k, v in versions.items()),
            'unexpected ERP attestation versions')
    hashes = expected['hashes']
    require(isinstance(hashes, dict) and len(hashes) == 18 and
            {n for n in hashes if n.startswith('rq/')} == {'rq/queue.py', 'rq/worker.py', 'rq/command.py'} and
            all(pathname(n) == n and re.fullmatch(r'[a-z_]+(?:/[a-z_]+)*\.(?:py|js|json)', n) and
                HASH.fullmatch(h) for n, h in hashes.items()), 'unexpected ERP source paths')
    paths = {n: (SITE_PACKAGES if n.startswith('rq/') else FRAPPE) + n for n in hashes}
    metadata_dirs = {name: f'{name}-{version}.dist-info' for name, version in ERP_VERSIONS.items()}
    metadata = {name: SITE_PACKAGES + directory + '/METADATA' for name, directory in metadata_dirs.items()}

    def check_distribution(p):
        if p.startswith(SITE_PACKAGES):
            directory = p[len(SITE_PACKAGES):].split('/', 1)[0]
            candidate = re.fullmatch(r'(frappe|rq|redis)(?:[-_].*)?\.(?:dist-info|egg-info|egg-link)', directory, re.I)
            if candidate:
                require(directory == metadata_dirs[candidate[1].lower()], 'ambiguous ERP distribution version')

    _, contents = read_oci(path, manifest, config, Sources(set(paths.values()) | set(metadata.values()),
                                                          inspect_path=check_distribution))
    for name, file in metadata.items():
        headers = BytesHeaderParser().parsebytes(contents[file])
        require(not headers.defects and headers.get_all('Name') == [name] and
                headers.get_all('Version') == [ERP_VERSIONS[name]],
                f'ERP {name} distribution metadata changed')
    observed = {name: sha(contents[file]) for name, file in paths.items()}
    for name, digest in observed.items():
        require(digest == hashes[name], f'ERP source hash mismatch: {name}')
    return {**versions, 'hashes': observed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('product', choices=['mastodon', 'erpnext', 'valkey'])
    parser.add_argument('archive', type=Path)
    parser.add_argument('manifest')
    parser.add_argument('config')
    parser.add_argument('context', nargs='?', default='')
    args = parser.parse_args()
    identity = args.archive, args.manifest, args.config
    try:
        if args.product == 'mastodon':
            result = mastodon_scripts(*identity, args.context)
        elif args.product == 'erpnext':
            result = erp_attestation(*identity, json_object(args.context))
        else:
            require(not args.context, 'unexpected provider context')
            result = valkey_version(*identity)
    except NoProof as exc:
        print(f'{args.product}: no OCI source proof: {exc}', file=sys.stderr)
        return 1
    except (OSError, ValueError, tarfile.TarError, EOFError, zlib.error, KeyError, TypeError, IndexError,
            RecursionError, OverflowError) as exc:
        print(f'{args.product}: no OCI source proof ({type(exc).__name__})', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    sys.exit(main())
