import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('rss_pack_adapter', Path(__file__).resolve().parents[1] / 'runners/rss-pack-analysis-native.py')
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)
REAL_COMMAND = adapter.command


class RssPackAdapterTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.generations = self.root / 'generations'; self.generations.mkdir(mode=0o700)
        self.generation = 'q-123456789abc'
        self.create_generation(self.generation)
        self.tokens = self.root / 'tokens'; self.tokens.mkdir(mode=0o700)
        self.private(self.tokens / 'rss_unit.token', b'synthetic-unit-bearer-not-real')
        self.ca = self.root / 'ca.pem'; self.private(self.ca, b'unit-ca-not-used-on-network')
        self.artifacts = self.root / 'artifacts'; self.artifacts.mkdir(mode=0o700)
        self.calls = []
        self.bad_identity = False
        self.request = {'schemaVersion': 1, 'invocation': {'invocationId': 'unit-install', 'serviceId': 'rss-pack-aus',
            'surface': 'HEADLESS', 'variant': 'NATIVE', 'binding': {'generationId': self.generation, 'phase': 'INSTALL'},
            'requiredAssertions': ['pack-membership', 'account-binding', 'attribution', 'checkpoint-preservation',
                                   'first-poll-silence', 'authorization-denial']},
            'context': {'controllerSha256': 'a' * 64, 'bundleSha256': 'b' * 64, 'mastodonMember': 'unit-mastodon',
                        'tokenDirectory': str(self.tokens), 'caFile': str(self.ca), 'caSha256': adapter.sha(self.ca.read_bytes())},
            'url': 'https://fixture.example', 'artifactDirectory': str(self.artifacts), 'sourceOracle': None}
        for name, value in [('GENERATIONS', self.generations), ('controller', lambda _: '/unit/controller'),
                            ('command', self.command), ('account', self.account)]:
            p = patch.object(adapter, name, value); p.start(); self.addCleanup(p.stop)

    def create_generation(self, generation):
        path = self.generations / generation; path.mkdir(mode=0o700)
        (path / 'rss-qualification').mkdir(mode=0o700)

    def private(self, path, data):
        path.write_bytes(data); path.chmod(0o600)

    def account(self, origin, token, ca):
        if token.startswith('invalid-'):
            return 401, None
        return 200, {'id': '17', 'acct': 'wrong' if self.bad_identity else 'rss_unit', 'bot': True, 'statuses_count': 0}

    def command(self, executable, args, success=True):
        self.calls.append(args)
        if args[:2] == ['rss', 'initialize']:
            state = Path(args[2]); state.mkdir(mode=0o700)
            self.private(state / 'rss-state.json', b'{"unit":"original-checkpoint"}')
            return b''
        if args[:2] == ['release', 'generation-audit']:
            return json.dumps({'id': args[2], 'bundleSha256': args[3], 'members': [{'name': 'unit-mastodon',
                'existingResources': 3, 'maintenanceId': 'restore-unit-fence', 'statuses': [{'state': 'running'}]}]}).encode()
        if args[:2] == ['rss', 'pack-observe']:
            state = Path(args[4]); original = Path(args[5])
            if args[2] == 'install':
                self.private(original, b'{"unit":"original-items"}')
            item = {'id': 'unit-item', 'title': 'Synthetic title', 'link': 'https://example.org/article'}
            feed = {'id': 'unit-feed', 'account': 'rss_unit', 'source': 'Synthetic source'}
            preview = {'feedId': feed['id'], 'account': feed['account'], 'pack': 'aus', 'itemId': item['id'],
                       'idempotencyKey': adapter.sha(b'rss_unit\0unit-item'),
                       'text': 'Synthetic title — Synthetic source\nhttps://example.org/article'}
            return json.dumps({'schemaVersion': 1, 'pack': 'aus', 'pending': 0,
                'fixtureSha256': adapter.sha(original.read_bytes()), 'checkpointSha256': adapter.sha((state / 'rss-state.json').read_bytes()),
                'feeds': [{'feed': feed, 'items': [item], 'previews': [preview]}]}).encode()
        if args[:3] == ['rss', 'poll', 'active']:
            self.assertFalse(success)
        else:
            self.assertEqual(['rss', 'poll', 'restoring'], args[:3])
        return b''

    def test_native_pack_install_and_original_restore_readback(self):
        first = adapter.execute(self.request)
        self.assertTrue(all(first['assertions'].values()))
        self.assertEqual('unit-install', first['oracle']['fixtureId'])
        new = 'q-abcdef123456'; self.create_generation(new)
        shutil.copytree(self.generations / self.generation / 'rss-qualification/unit-install',
                        self.generations / new / 'rss-qualification/unit-install')
        self.request['invocation']['binding'] = {'generationId': new, 'phase': 'RESTORE'}
        self.request['invocation']['invocationId'] = 'unit-restore'
        self.request['invocation']['requiredAssertions'] += ['source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed']
        self.request['sourceOracle'] = first['oracle']
        restore_artifacts = self.root / 'restore-artifacts'; restore_artifacts.mkdir(mode=0o700)
        self.request['artifactDirectory'] = str(restore_artifacts)
        self.calls.clear()
        second = adapter.execute(self.request)
        self.assertEqual(first['oracle'], second['oracle'])
        self.assertFalse(any(call[:2] == ['rss', 'initialize'] for call in self.calls))
        self.assertTrue(any(call[:3] == ['rss', 'pack-observe', 'restore'] for call in self.calls))

    def test_wrong_account_does_not_create_passing_artifact(self):
        self.bad_identity = True
        with self.assertRaises(AssertionError):
            adapter.execute(self.request)
        self.assertEqual([], list(self.artifacts.iterdir()))

    def test_existing_fixture_is_not_reinitialized_on_retry(self):
        adapter.execute(self.request)
        self.calls.clear()
        with self.assertRaises(FileExistsError):
            adapter.execute(self.request)
        self.assertEqual([], self.calls)

    def test_publisher_jobs_and_unknown_pack_are_not_mislabelled_as_supported(self):
        for target in ('mastodon-rss-publisher', 'rss-jobs', 'rss-pack-unapproved'):
            self.request['invocation']['serviceId'] = target
            with self.assertRaises(AssertionError):
                adapter.execute(self.request)
        self.assertEqual([], self.calls)

    def test_attribution_must_match_compiled_draft_and_original_item(self):
        fixture = self.root / 'preview-state'; fixture.mkdir(mode=0o700)
        self.private(fixture / 'rss-state.json', b'{}')
        raw = json.loads(self.command('', ['rss', 'pack-observe', 'install', 'aus', str(fixture), str(self.root / 'preview.json')]))
        raw['feeds'][0]['previews'][0]['text'] = 'unattributed'
        with self.assertRaises(AssertionError):
            adapter.validate_observation(raw, 'aus')

    def test_publication_denial_must_be_explicit_not_a_generic_command_failure(self):
        from types import SimpleNamespace
        denied = SimpleNamespace(returncode=1, stdout=b'',
            stderr=b'Rejected: Active RSS requires an enrolled release-bound schedule; use rss schedule-tick')
        with patch.object(adapter.subprocess, 'run', return_value=denied) as run:
            self.assertEqual(b'', REAL_COMMAND('/unit/controller', ['rss', 'poll', 'active'], success=False))
            self.assertNotIn('JAVA_TOOL_OPTIONS', run.call_args.kwargs['env'])
        denied.stderr = b'Usage: command unavailable'
        with patch.object(adapter.subprocess, 'run', return_value=denied):
            with self.assertRaises(AssertionError):
                REAL_COMMAND('/unit/controller', ['rss', 'poll', 'active'], success=False)

    def test_private_file_guard_rejects_public_and_linked_inputs(self):
        self.ca.chmod(0o644)
        with self.assertRaises(AssertionError):
            adapter.private(self.ca)
        self.ca.chmod(0o600)
        link = self.root / 'ca-link'; link.symlink_to(self.ca)
        with self.assertRaises(AssertionError):
            adapter.private(link)


if __name__ == '__main__':
    unittest.main()
