#!/usr/bin/env python3
"""Host-only tests. P0_GUEST_OCI_TEST_DIR selects local Debian archives.
Set P0_GUEST_OCI_TEST_PROFILE=legacy for the previous smoke fixture instead.
"""
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
EXTRACTOR = ROOT / 'image/derive-guest-oci-inputs.py'
LOCAL_OCI_DIR = os.environ.get('P0_GUEST_OCI_TEST_DIR')
GENERATION = 'q-703067756573'


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


oci = load(EXTRACTOR, 'guest_oci')
renderer = load(ROOT / 'scripts/derive_r9_mastodon_rendered_lua.py', 'suj_renderer')


def tar(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as archive:
        for name, data in entries:
            item = name if isinstance(name, tarfile.TarInfo) else tarfile.TarInfo(name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return buffer.getvalue()


def fixture(path, layers, env=(), corrupt=None, architecture='amd64'):
    blobs = []

    def blob(data, media, part):
        digest = oci.sha(data)
        # Falsify a gzip mtime byte without altering the tar or its diff ID.
        offset = 4 if part == 'layer' else 0
        stored = data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:] if part == corrupt else data
        blobs.append(('blobs/sha256/' + digest, stored))
        return dict(digest='sha256:' + digest, mediaType=media, size=len(data))

    def document(data):
        return json.dumps(data).encode()

    records = [blob(gzip.compress(data, mtime=0), 'application/vnd.oci.image.layer.v1.tar+gzip', 'layer')
               for data in layers]
    diff_ids = ['sha256:' + (oci.sha(b'other layer') if corrupt == 'diff id' else oci.sha(x)) for x in layers]
    config = blob(document(dict(os='linux', architecture=architecture, config={'Env': env},
                                rootfs=dict(type='layers', diff_ids=diff_ids))),
                  oci.CONFIG_TYPES[oci.OCI_MANIFEST], 'config')
    manifest = blob(document(dict(schemaVersion=2, config=config, layers=records)), oci.OCI_MANIFEST, 'manifest')
    path.write_bytes(tar([('oci-layout', b'{"imageLayoutVersion":"1.0.0"}'),
                          ('index.json', document(dict(schemaVersion=2, manifests=[manifest]))), *blobs]))
    return path, manifest['digest'], config['digest'][7:]


def erp_pins():
    # The Kotlin producer obtains this same data through ErpNextRuntime.guestInputs.
    spec = (ROOT / 'compiler/src/main/kotlin/net/datamancy/platform/ErpNextRuntime.kt').read_text()
    block = spec.split('private val sourceHashes = mapOf(', 1)[1].split('private fun releaseSourceAttestationInput', 1)[0]
    hashes = dict(re.findall(r'"([a-z_./]+)" to "([a-f0-9]{64})"', block))
    assert len(hashes) == 18
    return dict(frappeVersion='15.125.0', rqVersion='1.15.1', redisVersion='4.5.5', hashes=hashes)


class RendererTest(unittest.TestCase):
    def sources(self):
        files = {f'{name}.lua': f'-- {name}\n'.encode() for name in 'abcdefgh'}
        files |= {f'shared/_{name}.lua': name.encode() for name in 'abcd'}
        files['shared/_a.lua'] = b"A<%= include_partial 'shared/_b.lua' %>"
        files['a.lua'] = b"<%= include_partial 'shared/_a.lua' %> + <%= include_partial \"shared/_b.lua\" %>\n"
        files['b.lua'] = b"<%= include_partial 'shared/_b.lua' %>\n"
        return files

    def test_literal_nested_partial_memoizes_per_script(self):
        rows = renderer.rendered_lua_hashes(self.sources())
        self.assertEqual(len(rows), 8)
        for value in (b'Ab + \n', b'b\n'):
            self.assertEqual(rows[hashlib.sha1(value).hexdigest()], oci.sha(value))

    def test_rejects_dynamic_and_broken_erb_even_in_unreferenced_partials(self):
        for bad in (b'<% bad %>', b'<%= include_partial path %>', b'<%= broken', b'<%%= include_partial "shared/_a.lua" %>',
                    b'<%= include_partial "shared/_a.lua\' %>', b"<%= include_partial 'shared/_missing.lua' %>",
                    b'<%=<%= include_partial "shared/_a.lua" %>%>', b'% dynamic\n'):
            with self.subTest(bad=bad):
                files = self.sources()
                files['shared/_d.lua'] = bad
                with self.assertRaises(ValueError):
                    renderer.rendered_lua_hashes(files)


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'image.oci'

    def test_an_unrelated_whiteout_is_not_a_source_change(self):
        identity = fixture(self.path, [tar([('app/source', b'source'), ('tmp/.wh.ignore', b'')])])
        _, files = oci.read_oci(*identity, oci.Sources(['app/source']))
        self.assertEqual(files, {'app/source': b'source'})

    def test_selected_identity_and_platform(self):
        path, manifest, config = fixture(self.path, [tar([('app/source', b'source')])])
        for identity in ((path, 'sha256:' + '1' * 64, config), (path, manifest, '2' * 64),
                         fixture(self.path.with_name('arm.oci'), [tar([])], architecture='arm64')):
            with self.subTest(identity=identity), self.assertRaises(oci.NoProof):
                oci.read_oci(*identity, oci.Sources())

    def test_cli_never_outputs_a_proof_after_corrupted_manifest_config_or_layer(self):
        for section in ('manifest', 'config', 'layer', 'diff id'):
            with self.subTest(section=section):
                identity = fixture(self.path, [tar([('app/data', b'data')])], ['VALKEY_VERSION=7.2.15'], corrupt=section)
                proc = subprocess.run([sys.executable, '-I', '-S', '-B', str(EXTRACTOR), 'valkey', *map(str, identity)],
                                      capture_output=True, timeout=5)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stdout, b'')
                self.assertIn(b'no OCI source proof', proc.stderr)
                self.assertIn(b'layer digest mismatch' if section in ('layer', 'diff id') else
                              b'manifest/config digest mismatch', proc.stderr)

    def test_overlay_ambiguity_and_unsafe_paths(self):
        link = tarfile.TarInfo('app/source')
        link.type, link.linkname = tarfile.SYMTYPE, 'different'
        hardlink = tarfile.TarInfo('app/source')
        hardlink.type, hardlink.linkname = tarfile.LNKTYPE, 'some/file'
        opaque = tarfile.TarInfo('app')
        opaque.type, opaque.pax_headers = tarfile.DIRTYPE, {'SCHILY.xattr.trusted.overlay.opaque': 'y'}
        ancestor_link = tarfile.TarInfo('app')
        ancestor_link.type, ancestor_link.linkname = tarfile.SYMTYPE, 'elsewhere'
        for name, data in [('app/source', b'Replacement'), ('./app/source', b'source'), ('app/.wh.source', b''),
                           ('.wh.app', b''), ('app/.wh..wh..opq', b''), ('.wh..wh..opq', b''),
                           ('app/source/child', b'data'), ('app/../outside', b'not extracted'),
                           ('/outside', b'not extracted'), (link, b''), (hardlink, b''), (opaque, b''), (ancestor_link, b'')]:
            with self.subTest(path=name):
                identity = fixture(self.path, [tar([('app/source', b'source')]), tar([(name, data)])])
                with self.assertRaises(oci.NoProof):
                    oci.read_oci(*identity, oci.Sources(['app/source']))

    def test_office_api_recipe_checks_exact_template_and_unrelated_literal_paths(self):
        payload = b"const version='/10.0.0-{{HASH_POSTFIX}}';\n"
        unit = r'usr/lib/systemd/system/system-systemd\x2dcryptsetup.slice'
        entries = [(oci.OFFICE_API_TEMPLATE, payload), (unit, b'unrelated systemd unit')]
        def render(changes):
            identity = fixture(self.path, [tar(changes)])
            with patch.object(oci, 'OFFICE_100', identity[1:]), patch.object(oci, 'OFFICE_API_SHA256', oci.sha(payload)):
                return oci.office100_api(*identity)
        self.assertIn('/10.0.0-', render(entries)['onlyoffice-api.js'])
        self.assertNotIn('{{HASH_POSTFIX}}', render(entries)['onlyoffice-api.js'])
        for changes in ([(oci.OFFICE_API_TEMPLATE, b'changed')], entries + [(unit + '.other', b'source')],
                        entries + [(oci.OFFICE_API_TEMPLATE, payload)]):
            with self.subTest(changes=changes), self.assertRaises(oci.NoProof):
                render(changes)

    def test_no_hidden_data_after_tar_end(self):
        identity = fixture(self.path, [tar([('app/source', b'source')]) + b'hidden'])
        with self.assertRaisesRegex(oci.NoProof, 'after tar end'):
            oci.read_oci(*identity, oci.Sources(['app/source']))

    def test_mastodon_rejects_changed_file_even_in_self_consistent_image(self):
        entries = [(name, b'unchanged') for name in sorted(oci.MASTODON_FILES)]
        entries += [(oci.LUA + name, value) for name, value in RendererTest().sources().items()]
        entries += [(oci.LUA + f'{name}.lua', name.encode()) for name in 'ijklm']
        ledger = ''.join(f'{oci.sha(value)}  {name}\n' for name, value in sorted(entries)).encode()
        env = ['MASTODON_VERSION_PRERELEASE=', 'MASTODON_VERSION_METADATA=']
        with patch.object(oci, 'MASTODON_SOURCE_SHA', oci.sha(ledger)):
            identity = fixture(self.path, [tar(entries)], env)
            self.assertEqual(len(oci.mastodon_scripts(*identity, GENERATION)['renderedSha256']), 13)
            changed = entries[1:] + [(entries[0][0], b'changed')]
            identity = fixture(self.path, [tar(changed)], env)
            with self.assertRaisesRegex(oci.NoProof, 'source closure changed'):
                oci.mastodon_scripts(*identity, GENERATION)

    def test_erp_requires_all_hashes_and_unambiguous_package_versions(self):
        expected = erp_pins()
        source = {name: name.encode() for name in expected['hashes']}
        expected['hashes'] = {name: oci.sha(data) for name, data in source.items()}
        entries = [((oci.SITE_PACKAGES if name.startswith('rq/') else oci.FRAPPE) + name, data)
                   for name, data in source.items()]
        for package, version in oci.ERP_VERSIONS.items():
            entries.append((oci.SITE_PACKAGES + f'{package}-{version}.dist-info/METADATA',
                            f'Name: {package}\nVersion: {version}\n\n'.encode()))
        self.assertEqual(oci.erp_attestation(*fixture(self.path, [tar(entries)]), expected), expected)
        for changed in (entries[1:], [(entries[0][0], b'wrong')] + entries[1:],
                        entries[:-1] + [(entries[-1][0], b'Name: redis\nVersion: 4.5.6\n\n')],
                        entries + [(oci.SITE_PACKAGES + 'rq-9.9.9.dist-info/METADATA', b'bad')]):
            with self.subTest(change=len(changed)), self.assertRaises(oci.NoProof):
                oci.erp_attestation(*fixture(self.path, [tar(changed)]), expected)

    def test_erp_v16_profile_and_unrelated_distributions(self):
        reviewed = ROOT / 'graph/resources/fragments/v3/erpnext/r1/erp16-source-profile.json'
        expected = json.loads(reviewed.read_bytes())
        encode = lambda x: json.dumps(x, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(oci.sha(encode(expected)), oci.ERP_16_PROFILE)
        packages = oci.BENCH + 'env/lib/python3.14/site-packages/'
        sources = {name: name.encode() for name in expected['hashes']}
        expected['hashes'] = {name: oci.sha(data) for name, data in sources.items()}
        entries = [((packages if name.startswith(('rq/', 'redis/')) else oci.FRAPPE) + name, data)
                   for name, data in sources.items()]
        for name in ('frappe', 'rq', 'redis'):
            version = expected[name + 'Version']
            entries.append((packages + f'{name}-{version}.dist-info/METADATA',
                            f'Name: {name}\nVersion: {version}\n\n'.encode()))
        for name in ('frappe_bench-5.31.1', 'frappe_flow-0.1.30'):
            entries.append((packages + name + '.dist-info/METADATA', b'unrelated distribution'))
        for extra in ([], [(packages + 'frappe-16.65.1.dist-info/METADATA', b'other version')]):
            identity = fixture(self.path, [tar(entries + extra)])
            with patch.object(oci, 'ERP_16', identity[1:]), patch.object(oci, 'ERP_16_PROFILE', oci.sha(encode(expected))):
                if extra:
                    with self.assertRaisesRegex(oci.NoProof, 'ambiguous ERP distribution version'):
                        oci.erp_attestation(*identity, expected)
                else:
                    self.assertEqual(oci.erp_attestation(*identity, expected), expected)


@unittest.skipUnless(LOCAL_OCI_DIR, 'set P0_GUEST_OCI_TEST_DIR to the local smoke OCI directory')
class SelectedArchiveTest(unittest.TestCase):
    def setUp(self):
        profile = os.environ.get('P0_GUEST_OCI_TEST_PROFILE', '2026-12-11')
        self.assertIn(profile, ('legacy', '2026-12-11'))
        self.legacy = profile == 'legacy'

    def identity(self, product, manifest, config):
        # Select one reviewed cohort for the whole run, never infer pins from the archive.
        if not self.legacy:
            lock = json.loads((ROOT / 'release/upstream-refresh-2026-12-11.json').read_bytes())
            row, = (image for image in lock['images'] if image['product'] == product)
            return Path(LOCAL_OCI_DIR) / (product + '.oci'), row['selectedManifestDigest'], row['imageId']
        return Path(LOCAL_OCI_DIR) / (product + '.oci'), 'sha256:' + manifest, config

    def test_actual_selected_mastodon_and_provider(self):
        identity = self.identity('mastodon', 'efd8d960dcc0816085f825e37f9550127dbe31bc9249b1481a8b5d2a82662acb',
                                 '2083b54cd282106b35ff834b69e90a3ec26472071ced83b0ac8e74f570717ea0')
        result = oci.mastodon_scripts(*identity, GENERATION)
        self.assertEqual(result['generation'], GENERATION)
        self.assertEqual(result['imageManifestSha256'], identity[1][7:])
        expected = ['mastodon-4.7.4', 'sidekiq-8.1.6'] if self.legacy else ['mastodon-5.0.1', 'sidekiq-8.1.8']
        self.assertEqual(result['versions'], expected + ['sidekiq-unique-jobs-8.1.0', 'sidekiq-scheduler-6.0.2'])
        self.assertEqual(len(result['renderedSha256']), 13)
        self.assertEqual(result['renderedSha256']['09ea119615e60102d6b02154a1aa40a3ad6b0818'],
                         'b36a0cbdda376a1ba522c14b6481338f0088cac0d24976bdc1717b91948dc6e3')
        provider = self.identity('valkey', 'a4d999bf67c51f2b4adef2667f2704ae8a7ada37e6e1eddd594044d8a2aac93f',
                                 'acfb305644a8fa9c07cf6d3a304e8ef90457bdc14e693f341adf7e2ee459bdf3')
        self.assertEqual(oci.valkey_version(*provider), '7.2.15' if self.legacy else '9.2.2')

    def test_actual_selected_erp(self):
        identity = self.identity('erpnext', '054c7c4ce1d27b6d8540b26e29884566dad9edaa1d181d1e6d2db2d7f472faa9',
                                 '4f81a4ebc448bd8a33890190146b5fe84b24ab5d9ad191793ec83f5e4ca0b78e')
        profile = ROOT / 'graph/resources/fragments/v3/erpnext/r1/erp16-source-profile.json'
        expected = erp_pins() if self.legacy else json.loads(profile.read_bytes())
        self.assertEqual(oci.erp_attestation(*identity, expected), expected)


if __name__ == '__main__':
    unittest.main()
