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
    def __init__(self, files=(), branches=(), inspect_path=None, unrelated_literals=()):
        self.files = set(files)
        self.branches = set(branches)
        self.parents = {parent for p in self.files | self.branches for parent in ancestors(p)}
        self.inspect_path = inspect_path
        self.unrelated_literals = frozenset(unrelated_literals)
        require(not any(self.overlaps(p) for p in self.unrelated_literals), 'ignored path affects attested source')
        self.contents = {}

    def in_branch(self, path):
        return any(path.startswith(branch + '/') for branch in self.branches)

    def overlaps(self, path):
        return (path in self.files or path in self.branches or path in self.parents or
                self.in_branch(path))

    def visit(self, layer, member):
        # Exact unrelated Unix filenames in a pinned image; never interpret a
        # backslash as a separator or ignore a link, whiteout or ancestor.
        if member.name.removeprefix('./') in self.unrelated_literals and regular(member):
            return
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


MASTODON_501 = ('sha256:645998ff36f073dae35ac876816897bb3e0c2b4af5341a0e94a91a67be31dae0',
                'd19245006a8797489a87d2b8f6170d2eab751876da765499a751cbfe1a2f0755')
VALKEY_922 = ('sha256:f5b61579b758a1fbaba19e06b7d75159a3ef280a7a856d3018aa11fab34447eb',
              '49f05e9f9c266a353089ba55ebf9c199d7eebfbb80f0d2926f70ed59763ed4e3')


def mastodon_scripts(path, manifest, config, generation):
    require(re.fullmatch(r'q-[a-f0-9]{12}', generation), 'invalid guest namespace')
    files_to_check, expected, versions = MASTODON_FILES, MASTODON_SOURCE_SHA, MASTODON_VERSIONS
    if (manifest, config) == MASTODON_501:
        files_to_check = {name.replace('sidekiq-8.1.6', 'sidekiq-8.1.8') for name in MASTODON_FILES}
        expected = '41b95921bd9f3044d6c6bbf33f5a0cb05ca125bfc54d3af93654abd3b1aed3fe'
        versions = ['mastodon-5.0.1', 'sidekiq-8.1.8', *MASTODON_VERSIONS[2:]]
    poller = GEMS + 'sidekiq-8.1.8/lib/sidekiq/scheduled.rb' if (manifest, config) == MASTODON_501 else None
    image, files = read_oci(path, manifest, config, Sources(files_to_check | ({poller} if poller else set()), (LUA[:-1], SUJ + 'script')))
    if poller:
        require(sha(files.pop(poller)) == 'a13b5e7b7302adf532419cea5a42f2b440ca5eb209ca2d065fca1d3f1e388f2d',
                'Mastodon scheduled poller source changed')
    source_index = ''.join(f'{sha(data)}  {name}\n' for name, data in sorted(files.items())).encode()
    require(sha(source_index) == expected, 'Mastodon version or SUJ source closure changed')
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
    return dict(schemaVersion=1, generation=generation, versions=versions,
                imageManifestSha256=manifest[7:], renderedSha256=rows)


def valkey_version(path, manifest, config):
    image, _ = read_oci(path, manifest, config, Sources())
    values = [v for v in image['config']['Env'] if v.startswith('VALKEY_VERSION=')]
    version = '9.2.2' if (manifest, config) == VALKEY_922 else '7.2.15'
    require(values == [f'VALKEY_VERSION={version}'], 'Valkey provider version changed')
    return values[0].split('=', 1)[1]


BENCH = 'home/frappe/frappe-bench/'
FRAPPE = BENCH + 'apps/frappe/'
SITE_PACKAGES = BENCH + 'env/lib/python3.11/site-packages/'
ERP_VERSIONS = {'frappe': '15.125.0', 'rq': '1.15.1', 'redis': '4.5.5'}


ERP_16 = ('sha256:b44e7281ad29d608199923f7bfdb3667e361ee741641d0d4f55193462164b329',
          'f86b255a903e6936dca15b7c87e5442a36556f366a66c322a177ae28b1cc87bc')
ERP_16_PROFILE = 'e4dccad9cd9c9de39ba6a89371f5af6c5404d0a0a4213468a08d87c48b1617bc'


def erp_attestation(path, manifest, config, expected):
    refreshed = (manifest, config) == ERP_16
    packages = BENCH + 'env/lib/python3.14/site-packages/' if refreshed else SITE_PACKAGES
    pinned = {'frappe': '16.65.0', 'rq': '2.6.1', 'redis': '7.1.1'} if refreshed else ERP_VERSIONS
    versions = {name + 'Version': version for name, version in pinned.items()}
    require(expected.keys() == versions.keys() | {'hashes'} and all(expected[k] == v for k, v in versions.items()),
            'unexpected ERP attestation versions')
    hashes = expected['hashes']
    if refreshed:
        require(sha(json.dumps(expected, sort_keys=True, separators=(',', ':')).encode()) == ERP_16_PROFILE,
                'unreviewed ERP 16 source profile')
    else:
        require(isinstance(hashes, dict) and len(hashes) == 18 and
                {n for n in hashes if n.startswith('rq/')} == {'rq/queue.py', 'rq/worker.py', 'rq/command.py'} and
                all(pathname(n) == n and re.fullmatch(r'[a-z_]+(?:/[a-z_]+)*\.(?:py|js|json)', n) and
                    HASH.fullmatch(h) for n, h in hashes.items()), 'unexpected ERP source paths')
    paths = {n: (packages if n.startswith(('rq/', 'redis/')) else FRAPPE) + n for n in hashes}
    metadata_dirs = {name: f'{name}-{version}.dist-info' for name, version in pinned.items()}
    metadata = {name: packages + directory + '/METADATA' for name, directory in metadata_dirs.items()}

    def check_distribution(p):
        if p.startswith(packages):
            directory = p[len(packages):].split('/', 1)[0]
            # Bench and Flow are independent distributions, not alternate Frappe
            # installations. The exceptions are limited to the reviewed v16 OCI.
            if refreshed and directory in {'frappe_bench-5.31.1.dist-info', 'frappe_flow-0.1.30.dist-info'}:
                return
            candidate = re.fullmatch(r'(frappe|rq|redis)(?:[-_].*)?\.(?:dist-info|egg-info|egg-link)', directory, re.I)
            if candidate:
                require(directory == metadata_dirs[candidate[1].lower()], 'ambiguous ERP distribution version')

    _, contents = read_oci(path, manifest, config, Sources(set(paths.values()) | set(metadata.values()),
                                                          inspect_path=check_distribution))
    for name, file in metadata.items():
        headers = BytesHeaderParser().parsebytes(contents[file])
        require(not headers.defects and headers.get_all('Name') == [name] and
                headers.get_all('Version') == [pinned[name]],
                f'ERP {name} distribution metadata changed')
    observed = {name: sha(contents[file]) for name, file in paths.items()}
    for name, digest in observed.items():
        require(digest == hashes[name], f'ERP source hash mismatch: {name}')
    return {**versions, 'hashes': observed}


WIKI_390 = ('sha256:3919984ce06c6d124da5bda510fdffaeffef52db8b13c9e599f0125531166b8f',
            '62b2fc07e984027e10c7e5407148f52ebc2b95e59743291096ed356aa98ca1ff')
WIKI_SOURCE = {
    'index.ts': '35442f6b4ab42840c0f067da892c96dc90dc62e6c71dec17d7f1cdcf5c01face',
    'core/db.ts': 'd0250efc52e0cd86c061a6346c3fd558ed37cbb825fe565d0889c87d2c2b58b5',
    'models/users.ts': '2dff342f752288a97088dba24fe6279a3a8a933069e195008e22b3ca66f75f88',
    'modules/authentication/oidc/authentication.ts': '7c03c66e9cd5323c1681816edc6a1f35aebe074e8b13ca91cbef13c9df87f4b9',
}


def wiki390_overlay(path, manifest, config):
    require((manifest, config) == WIKI_390, 'foreign Wiki.js OCI identity')
    prefix = 'wiki/backend/'
    _, contents = read_oci(path, manifest, config, Sources({prefix + k for k in WIKI_SOURCE}))
    files = {}
    for name, digest in WIKI_SOURCE.items():
        payload = contents[prefix + name]
        require(sha(payload) == digest, 'changed Wiki.js source')
        files[name] = payload.decode('utf8')

    def change(name, before, after):
        require(files[name].count(before) == 1, 'unexpected Wiki.js source anchor')
        files[name] = files[name].replace(before, after, 1)

    def with_import(name, statement):
        files[name] = statement + '\n' + files[name]

    def replace_tail(name, before, following, payload):
        text = files[name]
        require(text.count(before) == text.count(following) == 1, 'unexpected Wiki.js source boundary')
        a, b = text.index(before), text.index(following)
        require(a < b, 'Wiki.js source boundary is reversed')
        files[name] = text[:a] + payload + text[b:]

    with_import('index.ts', "import { initializing, provision, tls } from './p0-wiki.ts'")
    change('index.ts', '  const app = fastify({', '  const app = fastify({\n    ...tls(),')
    change('index.ts', 'await postBoot()', 'await postBoot()\nif (initializing) {\n  await provision(WIKI)\n  process.exit(0)\n}')
    with_import('core/db.ts', "import { initializing, verifyDatabase } from '../p0-wiki.ts'")
    change('core/db.ts', '      await this.syncSchemas(db)',
           '      await verifyDatabase(db)\n      if (initializing) await this.syncSchemas(db)')
    with_import('models/users.ts', "import { boundPerson } from '../p0-wiki.ts'")
    replace_tail('models/users.ts', '    const email = profile.email.toLowerCase().trim()',
                 '  /**\n   * Write the handle the provider reported over the account',
                 '    const person = await boundPerson(WIKI, siteId, strategy, profile)\n'
                 '    return this.afterLoginChecks(person, strategy.id, { ip, siteId }, { skipTFA: true, skipChangePwd: true }, req)\n'
                 '  }\n\n')
    oidc = 'modules/authentication/oidc/authentication.ts'
    with_import(oidc, "import { boundClaims } from '../../../p0-wiki.ts'")
    change(oidc, '    let tokens\n', '    client.enableNonRepudiationChecks(config)\n    let tokens\n')
    replace_tail(oidc, '    this.checkAuthContext(claims)\n',
                 '  /**\n   * The authentication contexts this wiki asks for',
                 '    this.checkAuthContext(claims)\n    return boundClaims(this.conf, claims)\n  }\n\n')
    return dict(zip(('wikijs-v3-index.ts', 'wikijs-v3-db.ts', 'wikijs-v3-users.ts', 'wikijs-v3-oidc.ts'), files.values()))


OFFICE_100 = ('sha256:bff1a9fd46f2b79ada776fd0447c3fccf66cbf44c1996ec9316efa8ac4ee3fd5',
              '82ba611d7112e642a06c900d6a6ba652f852a21db90ba6524516ed85ebdf655d')
OFFICE_API_TEMPLATE = 'var/www/onlyoffice/documentserver/web-apps/apps/api/documents/api.js.tpl'
OFFICE_API_SHA256 = 'a54b6f7f9686bae8b66495103608f46211ecff5d443b60db52d70b34867cbf7f'


def office100_api(path, manifest, config):
    require((manifest, config) == OFFICE_100, 'foreign ONLYOFFICE OCI identity')
    base_units = (r'usr/lib/systemd/system/system-systemd\x2dcryptsetup.slice',
                  r'usr/lib/systemd/system/system-systemd\x2dveritysetup.slice')
    _, contents = read_oci(path, manifest, config,
                           Sources({OFFICE_API_TEMPLATE}, unrelated_literals=base_units))
    template = contents[OFFICE_API_TEMPLATE]
    require(sha(template) == OFFICE_API_SHA256, 'changed ONLYOFFICE client template')
    marker = b'{{HASH_POSTFIX}}'
    require(template.count(marker) == 1, 'unexpected ONLYOFFICE client template marker')
    # The container's vendor entrypoint would expand this cache-busting tag
    # into api.js. Render it offline and leave the system image immutable.
    # The existing private nginx router accepts this fixed version prefix.
    return {'onlyoffice-api.js': template.replace(marker, config[:16].encode('ascii')).decode('utf8')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('product', choices=['mastodon', 'erpnext', 'valkey', 'wikijs', 'onlyoffice'])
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
        elif args.product == 'wikijs':
            require(not args.context, 'unexpected Wiki.js context')
            result = wiki390_overlay(*identity)
        elif args.product == 'onlyoffice':
            require(not args.context, 'unexpected ONLYOFFICE context')
            result = office100_api(*identity)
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
