import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('rss_pack_adapter', Path(__file__).resolve().parents[1] / 'runners/rss-pack-analysis-native.py')
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)
REAL_COMMAND = adapter.command
REAL_ACCOUNT = adapter.account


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
        self.request = {'schemaVersion': 1, 'invocation': {'invocationId': 'unit-install', 'serviceId': 'rss-pack-aus',
            'surface': 'HEADLESS', 'variant': 'NATIVE', 'binding': {'generationId': self.generation, 'phase': 'INSTALL'},
            'requiredAssertions': ['pack-membership', 'account-binding', 'attribution', 'checkpoint-preservation',
                                   'first-poll-silence', 'authorization-denial']},
            'context': {'controllerSha256': 'a' * 64, 'bundleSha256': 'b' * 64, 'mastodonMember': 'unit-mastodon',
                        'tokenDirectory': str(self.tokens), 'caFile': str(self.ca), 'caSha256': adapter.sha(self.ca.read_bytes())},
            'url': 'https://fixture.example', 'artifactDirectory': str(self.artifacts), 'sourceOracle': None}
        for name, value in [('GENERATIONS', self.generations), ('controller', lambda _: '/unit/controller'),
                            ('command', self.command)]:
            p = patch.object(adapter, name, value); p.start(); self.addCleanup(p.stop)

    def create_generation(self, generation):
        path = self.generations / generation; path.mkdir(mode=0o700)
        (path / 'rss-qualification').mkdir(mode=0o700)

    def private(self, path, data):
        path.write_bytes(data); path.chmod(0o600)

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

    def test_original_restore_never_starts_or_recreates_feed_server(self):
        self.request['invocation'].update(serviceId='rss-pack-analysis')
        self.request['invocation']['binding']['phase'] = 'RESTORE'
        self.request['sourceOracle'] = {'fixtureId': 'case-' + 'a' * 36}
        with (patch.object(adapter, '_execute', return_value={'observed': 'delegated'}) as restore,
              patch.object(adapter, 'feed_server', side_effect=AssertionError('RESTORE opened source'))):
            self.assertEqual(adapter.execute(self.request), {'observed': 'delegated'})
        restore.assert_called_once_with(self.request, 'rss-pack-analysis', server_started=False)
        self.assertEqual([], self.calls)

    def test_foreign_account_is_refused_before_public_socket(self):
        with patch.object(adapter.socket, 'create_connection', side_effect=AssertionError('Public socket')):
            for address in ('8.8.8.8', '127.0.0.1', '169.254.1.1'):
                with self.assertRaises(AssertionError):
                    REAL_ACCOUNT('https://social.datamancy.net', 'synthetic-unit-bearer-not-real',
                                    self.ca, address, 'a' * 64)
        self.assertEqual([], list(self.artifacts.iterdir()))

    def test_existing_fixture_is_not_reinitialized_on_retry(self):
        fixture = self.generations / self.generation / 'rss-qualification' / 'case-original'
        fixture.mkdir(mode=0o700)
        first = b'original private fixture state'
        adapter.save_bytes(fixture / 'state.json', first)
        with self.assertRaises(FileExistsError):
            adapter.save_bytes(fixture / 'state.json', b'changed fixture state')
        self.assertEqual(first, adapter.private(fixture / 'state.json'))
        self.assertEqual([], self.calls)

    def test_publisher_jobs_and_unknown_pack_are_not_mislabelled_as_supported(self):
        self.assertEqual(adapter.PACKS, {'analysis', 'aus-state', 'aus', 'china-state', 'china',
                                         'tas', 'us-state', 'us', 'world'})
        for target in ('mastodon-rss-publisher', 'rss-jobs', 'rss-pack-unapproved'):
            self.request['invocation']['serviceId'] = target
            # The production wrappers choose their own expected_target. The analysis
            # adapter must not relabel any foreign case as the default analysis case.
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
        scoped = {'P0V3_RSS_QUALIFICATION_SHA256': 'a' * 64,
                  'P0V3_RSS_PHASE_CLAIM_SHA256': 'b' * 64,
                  'P0V3_CASE_INVOCATION_ID': 'case-' + 'c' * 36}
        with patch.dict(os.environ, scoped):
            with patch.object(adapter.subprocess, 'run', return_value=denied) as run:
                self.assertEqual(b'', REAL_COMMAND('/unit/controller', ['rss', 'poll', 'active'], success=False))
                self.assertNotIn('JAVA_TOOL_OPTIONS', run.call_args.kwargs['env'])
                self.assertEqual({key: run.call_args.kwargs['env'][key] for key in scoped}, scoped)
            denied.stderr = b'Usage: command unavailable'
            with patch.object(adapter.subprocess, 'run', return_value=denied):
                with self.assertRaises(AssertionError):
                    REAL_COMMAND('/unit/controller', ['rss', 'poll', 'active'], success=False)
        with patch.dict(os.environ, {'P0V3_RSS_PHASE_CLAIM_SHA256': ''}):
            with patch.object(adapter.subprocess, 'run', side_effect=AssertionError('native command attempted')):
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
