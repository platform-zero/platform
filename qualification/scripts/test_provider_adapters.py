"""Provider regression SOURCE ONLY. No product, emulator, network, compilation or build on import.

The later user-authorized test phase may run these injected fixtures. Never point them at a
runtime store: every application, browser and device operation is replaced by an in-memory fake.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

RUNNERS = Path(__file__).resolve().parents[1] / 'runners'


def load(name):
    source = RUNNERS / name
    spec = importlib.util.spec_from_file_location('source_' + name.replace('-', '_').replace('.', '_'), source)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


native = load('provider_native.py')
sys.modules['provider_native'] = native
browser = load('ntfy-browser.py')
android = load('ntfy-android.py')


class Fixture:
    def __init__(self, root):
        self.root = root
        self.events = {}
        self.calls = []
        self.uncertain = False

    def backend(self, context, invocation):
        fixture = self
        class Backend:
            def __init__(self):
                self.context = context
                self.invocation = invocation
            def observe(self):
                fixture.calls.append(('observe', invocation['binding']['phase']))
            def notification(self, topic, payload=None, expiry=False, anonymous=False, subscriber=False):
                if anonymous or subscriber:
                    return 403, ''
                if payload is not None:
                    fixture.calls.append(('POST', topic))
                    if fixture.uncertain:
                        raise TimeoutError('lost publication acknowledgement; never replay')
                    event = {'event': 'message', 'topic': topic, 'message': payload,
                             'id': 'original-ntfy-event', 'expires': int(time.time()) + 86400}
                    if topic in fixture.events:
                        raise AssertionError('fixture was replayed')
                    fixture.events[topic] = event
                    return 200, json.dumps(event)
                fixture.calls.append(('GET', topic))
                return 200, json.dumps(fixture.events[topic]) + '\n'
        return Backend()

    def input(self, name, value):
        path = self.root / name
        path.write_bytes(value)
        path.chmod(0o600)
        return str(path)


def intent(surface, variant, phase, assertions, invocation_id):
    return {'serviceId': 'ntfy', 'surface': surface, 'variant': variant,
            'invocationId': invocation_id, 'binding': {'phase': phase},
            'requiredAssertions': sorted(assertions | (native.RESTORE_ASSERTIONS if phase == 'RESTORE' else set()))}


class ProviderAdapterSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='provider-source-unit-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fixture = Fixture(self.root)
        self.ca = self.fixture.input('ca.pem', b'approved-ca-placeholder')
        self.publisher = self.fixture.input('publisher', b'a' * 64)
        self.expiry = self.fixture.input('expiry', b'b' * 64)
        self.subscriber = self.fixture.input('subscriber', b'c' * 64)
        self.base = {'origin': 'https://notify.datamancy.net/', 'caFile': self.ca,
                     'username': 'publisher', 'credentialFile': self.publisher,
                     'expiryUsername': 'expiry', 'expiryCredentialFile': self.expiry,
                     'subscriberUsername': 'subscriber', 'subscriberCredentialFile': self.subscriber}

    def directory(self, name):
        target = self.root / name
        target.mkdir(mode=0o700)
        return str(target)

    def request(self, context, surface, variant, phase, assertions, invoke, original=None):
        return {'schemaVersion': 1, 'context': context,
                'invocation': intent(surface, variant, phase, assertions, invoke),
                'url': self.base['origin'], 'artifactDirectory': self.directory(invoke),
                'sourceOracle': original}

    def test_native_sql_restore_reads_original_rows_without_creating_new_rows(self):
        source = 'native-original'
        oracle = {'provider': 'postgres', 'fixture': 'q_' + native.digest(source.encode())[:24],
                  'value': native.digest(('synthetic:' + source).encode())}
        calls = []
        class SQL:
            context = {'database': 'qualification', 'deniedDatabase': 'postgres'}
            def sql(self, statement, database=None, allow_failure=False):
                calls.append(statement)
                if statement.startswith('SELECT value'):
                    return subprocess.CompletedProcess([], 0, oracle['value'] + '\n1\n', '')
                if database == 'postgres' or statement.startswith('CREATE ROLE'):
                    return subprocess.CompletedProcess([], 1, '', 'ERROR: 42501')
                raise AssertionError('unexpected write in cold readback')
        self.assertEqual(oracle, native.journey('postgres', 'different-restore-id', 'RESTORE', oracle, SQL()))
        self.assertEqual(3, len(calls))
        self.assertFalse(any('CREATE TABLE' in call or 'INSERT' in call for call in calls))
        with self.assertRaises(ValueError):
            native.journey('postgres', 'different-restore-id', 'RESTORE', dict(oracle, fixture='q_forged'), SQL())

    def test_mariadb_valkey_and_memcached_original_data_and_authorization_fail_closed(self):
        original = 'maria-source'
        source = {'provider': 'mariadb', 'fixture': 'q_' + native.digest(original.encode())[:24],
                  'value': native.digest(('synthetic:' + original).encode())}
        class Maria:
            context = {'database': 'qualification', 'deniedDatabase': 'mysql'}
            def sql(self, statement, database=None, allow_failure=False):
                if statement.startswith('SELECT value'):
                    return subprocess.CompletedProcess([], 0, source['value'] + '\n1\n', '')
                if database == 'mysql':
                    return subprocess.CompletedProcess([], 1, '', 'ERROR 1044 (42000): access denied')
                if statement.startswith('CREATE USER'):
                    return subprocess.CompletedProcess([], 1, '', 'ERROR 1227 (42000): privilege denied')
                raise AssertionError('restored MariaDB attempted to write')
        self.assertEqual(source, native.journey('mariadb', 'maria-target', 'RESTORE', source, Maria()))
        valkey = {'provider': 'valkey', 'fixture': 'q_' + '1' * 24, 'value': 'a' * 64}
        class Cache:
            def cache(self, *arguments, **kwargs):
                command = arguments[0]
                if command == 'GET':
                    return subprocess.CompletedProcess([], 0, 'NOPERM' if arguments[1].startswith('foreign:') else valkey['value'], '')
                if command == 'TTL':
                    return subprocess.CompletedProcess([], 0, '-1', '')
                if command == 'LLEN':
                    return subprocess.CompletedProcess([], 0, '0', '')
                if command == 'ACL':
                    return subprocess.CompletedProcess([], 1, '', 'NOPERM')
                raise AssertionError('restored Valkey attempted to mutate queue')
        self.assertEqual(valkey, native.journey('valkey', 'valkey-target', 'RESTORE', valkey, Cache()))
        class UnsafeCache:
            process = {'networks': ['memcache-data']}
            spec = {'processes': [{'id': 'memcached', 'networks': ['memcache-data']},
                                  {'id': 'foreign', 'networks': ['memcache-data']}]}
            def memcache(self, data):
                return 'END\n'
        memcached = {'provider': 'memcached', 'fixture': 'q_' + '2' * 24, 'value': 'b' * 64}
        with self.assertRaisesRegex(ValueError, 'isolated'):
            native.journey('memcached', 'memcache-target', 'RESTORE', memcached, UnsafeCache())

    def test_no_native_retry_on_lost_ack_and_phase_authority(self):
        class Uncertain:
            def sql(self, statement, *args, **kwargs):
                self.calls.append(statement)
                raise TimeoutError('committed but acknowledgement lost')
            def __init__(self):
                self.calls = []
        backend = Uncertain()
        with self.assertRaises(TimeoutError):
            native.journey('mariadb', 'original-native', 'INSTALL', None, backend)
        self.assertEqual(1, len(backend.calls))
        for target in native.ASSERTIONS:
            with self.assertRaises(ValueError):
                native.journey(target, 'other', 'RESTORE', None, None)
            with self.assertRaises(ValueError):
                native.journey(target, 'other', 'INSTALL', {'provider': target}, None)

    def test_private_input_permissions_and_assertion_based_optimized_refusal(self):
        file = Path(self.fixture.input('private-input', b'original evidence'))
        self.assertEqual(b'original evidence', native.private(file))
        file.chmod(0o644)
        with self.assertRaises(ValueError):
            native.private(file)
        file.chmod(0o600)
        alias = self.root / 'alias'
        alias.symlink_to(file)
        with self.assertRaises(ValueError):
            native.private(alias)
        for name in ('provider_native.py', 'ntfy-browser.py', 'ntfy-android.py'):
            with self.subTest(name=name):
                result = subprocess.run([sys.executable, '-O', str(RUNNERS / name)],
                                        capture_output=True, text=True, timeout=10)
                self.assertNotEqual(0, result.returncode)
                self.assertIn('Optimized Python refused before imports or effects', result.stderr)

    def test_browser_original_message_id_expiry_and_anonymous_denial(self):
        binary = self.fixture.input('chromium', b'owned browser; never launched')
        context = dict(self.base, browserExecutable=binary,
                       browserSha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest())
        fixture = self.fixture
        class Locator:
            def __init__(self, page):
                self.page = page
                self.first = self.last = self
            def click(self, **kwargs):
                pass
            def fill(self, value):
                self.page.topic = value
            def wait_for(self, **kwargs):
                self.page.value = fixture.events[self.page.topic]['message']
            def inner_text(self):
                return (self.page.topic + ' ' + getattr(self.page, 'value', '')) if self.page.authorized else ''
        class Page:
            url = 'https://notify.datamancy.net/'
            def __init__(self, authorized):
                self.authorized = authorized
                self.topic = ''
            def route(self, *args, **kwargs):
                pass
            def goto(self, *args, **kwargs):
                pass
            def get_by_role(self, *args, **kwargs):
                return Locator(self)
            def get_by_text(self, *args, **kwargs):
                return Locator(self)
            def locator(self, *args, **kwargs):
                return Locator(self)
            def screenshot(self, **kwargs):
                return b'\x89PNG\r\n\x1a\nowned UI screenshot'
        class FakeBrowser:
            def new_context(self, http_credentials=None, **kwargs):
                class Context:
                    def new_page(self):
                        return Page(http_credentials is not None)
                return Context()
            def close(self):
                pass
        original_request = self.request(context, 'WEB', 'BROWSER', 'INSTALL', browser.ASSERTIONS, 'browser-source')
        installed = browser.execute(original_request, backend_factory=self.fixture.backend,
                                    browser_factory=FakeBrowser)
        oracle = installed['oracle']
        self.assertEqual('original-ntfy-event', oracle['messageId'])
        self.assertEqual(1, len([call for call in self.fixture.calls if call[0] == 'POST']))
        context['bridge'] = {'originalHost': 'notify.datamancy.net', 'address': '10.203.8.12',
                             'port': 443, 'caFile': self.ca}
        restored = self.request(context, 'WEB', 'BROWSER', 'RESTORE', browser.ASSERTIONS,
                                'browser-target', oracle)
        self.assertEqual(oracle, browser.execute(restored, backend_factory=self.fixture.backend,
                                                  browser_factory=FakeBrowser)['oracle'])
        self.assertEqual(1, len([call for call in self.fixture.calls if call[0] == 'POST']))
        bad = self.request(context, 'WEB', 'BROWSER', 'RESTORE', browser.ASSERTIONS,
                           'browser-forged', dict(oracle, messageId='forged'))
        with self.assertRaises(ValueError):
            browser.execute(bad, backend_factory=self.fixture.backend, browser_factory=FakeBrowser)
        self.assertFalse((Path(bad['artifactDirectory']) / 'ntfy-browser-proof.json').exists())

    def test_android_official_account_form_and_original_topic_actions_are_ui_not_api_substitutes(self):
        state = {'account': False, 'dialog': False, 'topic': None, 'denied': False}
        actions = []
        context = {'origin': self.base['origin'], 'subscriberCredentialFile': self.subscriber,
                   'android': {'adb': '/owned/adb', 'serial': 'emulator-5554'}}
        def visible(_context, value):
            if value == 'subscriber':
                return state['account']
            if value == 'Open navigation drawer':
                return True
            if value in ('Username', 'Password', 'Add subscription'):
                return True
            if value == 'Subscribe to topic':
                return state['dialog']
            return state['topic'] == value
        def tap(_context, labels):
            actions.append(('tap', tuple(labels)))
            if any('add account' in label for label in labels) and not state['dialog']:
                state['account'] = True
            if any('add subscription' in label for label in labels):
                state['dialog'] = True
            if any(label == r'^subscribe$' for label in labels):
                state['dialog'] = False
        def device(_context, *argv):
            actions.append(('device', argv))
            if argv[:3] == ('shell', 'input', 'text') and re.fullmatch(r'events-[a-f0-9]{24}', argv[3]):
                state['topic'] = argv[3]
            return ''
        with patch.object(android, 'visible', side_effect=visible), \
                patch.object(android, 'tap', side_effect=tap), \
                patch.object(android, 'device', side_effect=device), \
                patch.object(android, 'type_subscriber_secret') as secret:
            android.onboard(context, context['origin'])
            android.subscribe(context, 'events-' + 'd' * 24, context['origin'])
            secret.assert_called_once_with(context)
        self.assertTrue(any('settings' in ' '.join(item[1]) for item in actions if item[0] == 'tap'))
        self.assertTrue(any('accounts' in ' '.join(item[1]) for item in actions if item[0] == 'tap'))
        self.assertEqual('events-' + 'd' * 24, state['topic'])
        self.assertFalse(any('GET' in str(item) or 'POST' in str(item) for item in actions))

    def test_android_api34_and_api36_original_readback_identity_denial_and_secret_transport(self):
        fixture = self.fixture
        for api in ('API34', 'API36'):
            with self.subTest(api=api):
                context = dict(self.base, android={'packageName': 'io.heckel.ntfy', 'serial': 'emulator-5554',
                                                   'adb': '/owned/adb'}, deviceSubscriber='subscriber',
                               deviceAccountRevisionProofSha256='1' * 64)
                def device_check(_context, *argv):
                    if 'ro.build.version.sdk' in argv:
                        return api[3:] + '\n'
                    if 'ro.kernel.qemu' in argv:
                        return '1\n'
                    return ''
                def shown(_context, value):
                    if value in ('Subscribed topics', 'Add subscription', 'subscriber'):
                        return True
                    return any(event['message'] == value for event in fixture.events.values())
                ui = ET.fromstring('<hierarchy><node text="401 permission denied" content-desc="" /></hierarchy>')
                with patch.object(android, 'visible', side_effect=shown), \
                        patch.object(android, 'onboard') as onboarding, \
                        patch.object(android, 'subscribe') as subscribe, \
                        patch.object(android, 'nodes', side_effect=lambda _: iter(ui.findall('node'))):
                    initial = self.request(context, 'ANDROID', api, 'INSTALL', android.ASSERTIONS,
                                           'android-source-' + api)
                    observed = android.execute(initial, backend_factory=fixture.backend,
                                               device_check=device_check)
                    oracle = observed['oracle']
                    self.assertEqual('original-ntfy-event', oracle['messageId'])
                    onboarding.assert_called_once()
                    self.assertEqual(1, len([call for call in fixture.calls if call[0] == 'POST']))
                    context['bridge'] = {'originalHost': 'notify.datamancy.net', 'address': '10.203.8.12',
                                         'port': 443, 'caFile': self.ca}
                    context['sourceAccountRevisionProofSha256'] = '1' * 64
                    context['deviceAccountRevisionProofSha256'] = '2' * 64
                    context['android']['scopedBridge'] = {'originalHost': 'notify.datamancy.net',
                        'address': '10.203.8.12', 'port': 443, 'dnsIsolationProofSha256': '3' * 64,
                        'caAdoptionProofSha256': '4' * 64}
                    target = self.request(context, 'ANDROID', api, 'RESTORE', android.ASSERTIONS,
                                          'android-target-' + api, oracle)
                    self.assertEqual(oracle, android.execute(target, backend_factory=fixture.backend,
                                                              device_check=device_check)['oracle'])
                    self.assertEqual(1, len([call for call in fixture.calls if call[0] == 'POST']))
                    self.assertEqual(2, len([call for call in subscribe.call_args_list if call.kwargs.get('denial')]))
                    forged = self.request(context, 'ANDROID', api, 'RESTORE', android.ASSERTIONS,
                                          'android-forged-' + api, dict(oracle, messageId='forged'))
                    with self.assertRaises(ValueError):
                        android.execute(forged, backend_factory=fixture.backend, device_check=device_check)
                    self.assertFalse((Path(forged['artifactDirectory']) / 'ntfy-android-proof.json').exists())
                fixture.events.clear()
                fixture.calls.clear()
                with patch.object(android, 'private', return_value=b'a' * 64), \
                        patch.object(android.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')) as command:
                    android.type_subscriber_secret(context)
                self.assertNotIn('a' * 64, ' '.join(command.call_args.args[0]))
                self.assertEqual('a' * 64 + '\n', command.call_args.kwargs['input'])


if __name__ == '__main__':
    unittest.main()
