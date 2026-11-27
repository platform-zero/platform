"""Native Mastodon original-47 and one-shot social regression source; NOT executed."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / 'runners' / 'mastodon-native.py'
spec = importlib.util.spec_from_file_location('mastodon_original_native', MODULE)
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


WRITER = Path(__file__).resolve().parents[2] / 'platform' / 'scripts' / 'mastodon_original_adoption.py'
writer_spec = importlib.util.spec_from_file_location('mastodon_source_copy_export', WRITER)
writer = importlib.util.module_from_spec(writer_spec)
writer_spec.loader.exec_module(writer)


class MastodonOriginalSourceTest(TestCase):
    def test_canonical_browser_login_is_journaled_and_does_not_retry_real_code(self):
        java = (Path(__file__).resolve().parents[1] / 'scripts/MastodonBrowserProbe.java').read_text()
        wrapper = (Path(__file__).resolve().parents[1] / 'runners/mastodon-browser.py').read_text()
        self.assertIn("if(!canonical){", java)  # Legacy V1 alone probes a KNOWN consumed code.
        self.assertIn('if(canonical)body.addProperty("code","invalid-original-browser-code")', java)
        self.assertIn('body.addProperty("code",params.get("code"))', java)
        self.assertNotIn('for(int attempt=0;attempt<2;attempt++)', java)
        self.assertIn('require(loginResponse.status()!=429', java)
        self.assertIn("shared.save(login_intent,", wrapper)
        self.assertLess(wrapper.index('shared.save(login_intent,'), wrapper.index('shared.browser('))

    def test_official_android_adapter_pins_reviewed_installed_apk_and_signer(self):
        catalog = json.loads((Path(__file__).resolve().parents[1] / 'cases/android-apps.json').read_text())
        entry = next(item for item in catalog['apps'] if 'mastodon' in item['serviceIds'])
        source = (Path(__file__).resolve().parents[1] / 'runners/mastodon-android.py').read_text()
        self.assertIn(entry['sha256'], source)
        self.assertIn(entry['signerSha256'], source)
        self.assertIn('common.installed_official(', source)
        self.assertIn('common.client_gate(', source)
        self.assertNotIn('androidGuestCaReceiptFile', source)

    def test_original47_census_uses_native_ids_and_never_posts_or_reissues(self):
        rows = [{'account': 'rss_account_' + str(i), 'accountId': str(i + 100),
                 'feedId': 'feed-' + str(i), 'pack': 'pack', 'token': 'old-token-' + str(i)}
                for i in range(47)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'original-47.json'
            path.write_text(json.dumps({'schemaVersion': 1, 'publicationEnabled': False,
                                        'accounts': rows}))
            path.chmod(0o600)
            observed = []
            def http(_identity, _context, method, endpoint, token=None, **_):
                self.assertEqual(method, 'GET')
                self.assertEqual(endpoint, '/api/v1/accounts/verify_credentials')
                row = next(item for item in rows if item['token'] == token)
                observed.append(token)
                return 200, json.dumps({'id': row['accountId'], 'username': row['account'],
                                        'bot': True, 'acct': row['account']}).encode()
            with patch.object(native, 'api', side_effect=http):
                census = native.selection({'originalRssTokensFile': str(path)}, {})
            self.assertEqual(len(observed), 47)
            self.assertEqual(set(observed), {item['token'] for item in rows})
            self.assertRegex(census, r'^[a-f0-9]{64}$')
            rows[2]['accountId'] = '9999'
            path.write_text(json.dumps({'schemaVersion': 1, 'publicationEnabled': False,
                                        'accounts': rows})); path.chmod(0o600)
            def drift(_identity, _context, method, endpoint, token=None):
                item = next(row for row in rows if row['token'] == token)
                actual_id = '102' if item['account'] == 'rss_account_2' else item['accountId']
                return 200, json.dumps({'id': actual_id, 'username': item['account'],
                                        'bot': True, 'acct': item['account']}).encode()
            with patch.object(native, 'api', side_effect=drift):
                with self.assertRaises(ValueError):
                    native.selection({'originalRssTokensFile': str(path)}, {})

    def test_lost_status_ack_keeps_original_media_and_status_intents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            one = root / 'social-media-intent.json'; two = root / 'social-status-intent.json'
            media_hash = native.save(one, {'ownerId': '42', 'mediaSha256': 'a' * 64})
            status_hash = native.save(two, {'ownerId': '42', 'statusId': None})
            with patch.object(native, 'api', side_effect=AssertionError('replayed remote POST')) as client:
                with self.assertRaises(FileExistsError):
                    native.save(one, {'ownerId': '42', 'mediaSha256': 'b' * 64})
                with self.assertRaises(FileExistsError):
                    native.save(two, {'ownerId': '42', 'statusId': '999'})
                client.assert_not_called()
            self.assertEqual(native.digest(native.private(one)), media_hash)
            self.assertEqual(native.digest(native.private(two)), status_hash)

    def test_imported_copy_sql_readback_requires_all_original_ids_tokens_and_scopes(self):
        custody = {'accounts': [{'account': 'rss_' + str(i).zfill(3), 'accountId': str(100 + i),
            'token': format(i + 1, '064x')} for i in range(47)]}
        rows = [f"{item['account']}\t{item['accountId']}\t{200+i}\tt\tt\tt\t{item['token']}\tread:accounts write:statuses\tt"
                for i, item in enumerate(custody['accounts'])]
        rows += ['owner\t1\t2\tf\tt\tt\t\t\t', 'reader\t3\t4\tf\tt\tt\t\t\t']
        query = lambda data: __import__('subprocess').CompletedProcess([], 0, ('\n'.join(data) + '\n').encode(), b'')
        imported_id = 'a' * 64
        with patch.object(writer.subprocess, 'run', return_value=query(rows)) as native:
            observed = writer.sql_readback(imported_id, 'b' * 64, custody)
            self.assertEqual((observed['ownerId'], observed['readerId']), ('1', '3'))
            self.assertRegex(observed['original47SqlSha256'], r'^[a-f0-9]{64}$')
            self.assertIn(imported_id, native.call_args.args[0])
            self.assertIn('--root=/mnt/media/p0-v3/release-runtime/graph', native.call_args.args[0])
            self.assertNotIn('p0v3-live-original-source-postgres', native.call_args.args[0])
        rows[0] = rows[0].replace('read:accounts write:statuses', 'read:accounts')
        with patch.object(writer.subprocess, 'run', return_value=query(rows)):
            with self.assertRaises(ValueError):
                writer.sql_readback(imported_id, 'b' * 64, custody)
        with patch.object(writer.subprocess, 'run', return_value=query(rows[1:])):
            with self.assertRaises(ValueError):
                writer.sql_readback(imported_id, 'b' * 64, custody)

    def test_original_source_export_never_execs_original_and_refuses_forged_copy_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            request = {'schemaVersion': 1, 'sourceGenerationId': 'q-' + 'a' * 12,
                       'targetGenerationId': 'q-' + 'b' * 12,
                       'sourceMember': 'q-' + 'a' * 12 + '-mastodon',
                       'sourceBundleSha256': 'c' * 64,
                       'sourceManifestPath': str(root / 'missing-spec.json'),
                       'sourceManifestSha256': 'd' * 64,
                       'sourceInputDirectory': str(root / 'inputs'), 'sourceInputHashes': {},
                       'copyPostgresContainerId': 'e' * 64,
                       'copyReceiptFile': str(root / 'forged-copy-receipt.json'),
                       'originalTokenCustodyFile': str(root / 'imported-rss-tokens.json'),
                       'originalTokenCustodySha256': '0' * 64,
                       'sourceArchiveHashes': {key: 'f' * 64 for key in
                           ('postgres', 'valkey', 'uploads', 'bootstrap')},
                       'kopiaSnapshotId': 'kopia-immutable-source', 'kopiaReceiptSha256': '1' * 64,
                       'stagingDirectory': str(root), 'maximumDumpBytes': 1048576,
                       'maximumDumpSeconds': 120}
            with patch.object(writer.subprocess, 'Popen',
                              side_effect=AssertionError('original source executed')) as executed:
                with self.assertRaises((ValueError, FileNotFoundError)):
                    writer.export(request)
                executed.assert_not_called()
            self.assertFalse((root / 'mastodon-original-export.intent.json').exists())
            self.assertFalse((root / 'original-mastodon.dump').exists())

    def test_source_oracle_private_symlink_and_world_reader_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            target = root / 'source.json'; target.write_text('{}'); target.chmod(0o600)
            link = root / 'forged.json'; link.symlink_to(target)
            with self.assertRaises(ValueError):
                native.private(link)
            target.chmod(0o644)
            with self.assertRaises(ValueError):
                native.private(target)
