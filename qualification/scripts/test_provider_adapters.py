"""Provider regression SOURCE ONLY. No product, emulator, network, compilation or build on import.

The later user-authorized test phase may run these injected fixtures. Never point them at a
runtime store: every application, browser and device operation is replaced by an in-memory fake.
"""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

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


class SelectedNtfyFixture:
    """Synthetic sealed inputs and transport only; no TLS, issuer, browser or device."""

    def __init__(self, root, module):
        self.root = root
        self.module = module
        self.ntfy = module.ntfy
        self.web = module is browser
        self.host = self.ntfy.WEB if self.web else self.ntfy.NATIVE
        self.grants = {'schemaVersion': 1}
        for principal, letter in zip(('sso', 'owner', 'publisher'), 'abc'):
            self.grants.update({principal + 'Token': 'tk_' + letter * 32,
                                principal + 'Hash': 'synthetic-unused', principal + 'Password': letter * 64})
        self.events = {}
        self.calls = []
        self.allowed_outsider = None
        self.anonymous_status = 403
        self.deny_with_event = False

    def input(self, path, data):
        path.write_bytes(data)
        path.chmod(0o600)
        return str(path)

    def request(self, phase, name, source=None, api=None):
        root = self.root / name
        root.mkdir(mode=0o700); root.chmod(0o700)
        generation = 'q-' + ('a' if phase == 'INSTALL' else 'b') * 12
        graph = {'indexSha256': 'a' * 64, 'manifestSha256': 'b' * 64}
        manifest = {'name': generation + '-v2', 'store': 'CANONICAL_V2', 'processes': [{'id': 'ntfy'}],
                    'fragmentBinding': {'recipe': 'canonical-shared-core-v3', 'phase': phase, 'resources': {
                        'fragments/v3/canonical/r10/index.yaml': graph['indexSha256'],
                        'fragments/v3/canonical/r10/manifest.yaml': graph['manifestSha256']}}}
        raw = json.dumps(manifest).encode()
        context = dict(canonicalRecipe='canonical-shared-core-v3', selectedR10Graph=graph,
                       manifest={'path': self.input(root / 'manifest', raw), 'sha256': self.ntfy.digest(raw)},
                       originalGenerationId='q-' + 'a' * 12, ntfySelectedHost=self.host,
                       ntfyScopedAddress='10.1.0.2', ntfyLeafSha256='c' * 64)
        config = ('auth-default-access: deny-all\nntfy-owner:p0-owner-*:read-write\n'
                  'ntfy-publisher:webservices-alerts:write-only\nntfy-sso:p0-owner-*:deny\n' +
                  '\n'.join(self.grants[p + 'Token'] for p in ('sso', 'owner', 'publisher'))).encode()
        for key, data in [('ntfyOriginalGrant', json.dumps(self.grants).encode()),
                          ('ntfySealedConfig', config), ('ntfyCa', b'synthetic CA')]:
            context[key + 'File'] = self.input(root / key, data)
            context[key + 'Sha256'] = self.ntfy.digest(data)
        context.update(originalNtfyGrantSha256=context['ntfyOriginalGrantSha256'],
                       originalNtfyConfigSha256=context['ntfySealedConfigSha256'])
        if self.web:
            binary = b'synthetic Chromium bytes'
            context.update(browserExecutable=self.input(root / 'chromium', binary),
                           browserSha256=self.ntfy.digest(binary), ntfyPublisherAddress=context['ntfyScopedAddress'],
                           ntfyPublisherCaSha256=context['ntfyCaSha256'], ntfyPublisherLeafSha256='d' * 64)
        else:
            context['android'] = dict(packageName=android.PACKAGE, serial='emulator-5554')
        return dict(context=context, artifactDirectory=str(root), sourceOracle=source,
                    url='https://' + self.host + '/', invocation=dict(
                        serviceId='ntfy', surface='WEB' if self.web else 'ANDROID',
                        variant='BROWSER' if self.web else api, journey='workflow', invocationId=name,
                        binding=dict(phase=phase, generationId=generation),
                        requiredAssertions=sorted(self.module.ASSERTIONS | (self.module.RESTORE if source else set()))))

    def transport(self, context, host, ca, phase):
        assert ca == 'synthetic CA' and context['ntfySelectedHost'] == host
        def call(method, path, token=None, body=None):
            self.calls.append((phase, host, method, path, token))
            if method == 'POST':
                assert phase == 'INSTALL' and host == self.ntfy.NATIVE and not self.events
                assert token == self.grants['publisherToken' if self.web else 'ownerToken']
                topic = path.removeprefix('/')
                item = dict(id='Original123', topic=topic, message=body.decode(), expires=int(time.time()) + 86400)
                self.events[topic] = item
                return 200, json.dumps(item).encode()
            denial = b'{"code":40301,"http":403,"error":"forbidden"}\n'
            if not self.web and path.endswith('/auth'):
                assert token is None and method == 'GET' and re.fullmatch(r'/p0-owner-[a-f0-9]{24}/auth', path)
                return 403, denial
            topic = path.removeprefix('/').removesuffix('/json?poll=1&since=all')
            assert method == 'GET' and path == f'/{topic}/json?poll=1&since=all' and host == self.host
            if token is None:
                return self.anonymous_status, b''
            reader = self.grants['ssoToken' if self.web else 'ownerToken']
            status = 200 if (token == reader and topic in self.events) or token == self.allowed_outsider else 403
            payload = json.dumps(self.events.get(topic, {})).encode() + b'\n'
            return status, payload if status == 200 or self.deny_with_event else denial
        return SimpleNamespace(call=call)


class ProviderAdapterSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='provider-source-unit-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.root.chmod(0o700)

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
        file = self.root / 'private-input'
        file.write_bytes(b'original evidence')
        file.chmod(0o600)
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
                for optimize in (1, 2):
                    source = RUNNERS / name
                    compiled = compile(source.read_bytes(), str(source), 'exec', optimize=optimize)
                    forbidden_import = Mock(side_effect=AssertionError('optimized import attempted'))
                    reason = ('Optimized Python refused before imports or effects' if name == 'provider_native.py'
                              else 'Optimized Python refused before effects')
                    with self.assertRaises(SystemExit) as refusal:
                        exec(compiled, {'__name__': '__main__', '__file__': str(source),
                                        '__builtins__': {'SystemExit': SystemExit, '__import__': forbidden_import}})
                    self.assertEqual(refusal.exception.code, reason)
                    forbidden_import.assert_not_called()

    def check_ntfy_journey(self, fixture, api=None):
        module = fixture.module
        proof = 'ntfy-web-readback.json' if fixture.web else 'ntfy-android-readback.json'
        label = api or 'browser'
        initial = fixture.request('INSTALL', label + '-initial', api=api)
        installed = module.execute(initial)
        oracle = installed['oracle']
        self.assertEqual(oracle['eventId'], 'Original123')
        self.assertEqual(oracle['expires'], fixture.events[oracle['topic']]['expires'])
        self.assertEqual(set(installed['assertions']), module.ASSERTIONS)
        target = fixture.request('RESTORE', label + '-restore', oracle, api)
        restored = module.execute(target)
        self.assertEqual(restored['oracle'], oracle)
        self.assertEqual(restored['assertions'], dict.fromkeys(module.ASSERTIONS | module.RESTORE, True))
        for name, checksum in restored['artifacts'].items():
            self.assertEqual(fixture.ntfy.digest((Path(target['artifactDirectory']) / name).read_bytes()), checksum)
        event = fixture.events[oracle['topic']]
        outsider = fixture.grants['ownerToken' if fixture.web else 'ssoToken']
        expected_tokens = ([fixture.grants[p + 'Token'] for p in ('sso', 'owner', 'publisher')] + [None]
                           if fixture.web else [None, fixture.grants['ownerToken'], outsider, fixture.grants['ownerToken']])
        self.assertEqual([token for phase, _, method, _, token in fixture.calls if phase == 'RESTORE' and method == 'GET'],
                         expected_tokens)
        cases = [
                ('id', dict(oracle, eventId='Other123'), 'Original event ID/topic/content not retained'),
                ('expiry', dict(oracle, expires=oracle['expires'] + 1), 'Original event ID/topic/content not retained'),
                ('expired', dict(oracle, expires=1), 'same-owner retained event/grant'),
                ('outsider', oracle, 'Authenticated outsider read original notification'),
                ('denied-with-event', oracle, 'Unexpected ntfy denial body')]
        if fixture.web:
            cases.append(('anonymous', oracle, 'Anonymous web read allowed'))
        for drift, source, error in cases:
            with self.subTest(drift=drift):
                fixture.allowed_outsider = outsider if drift == 'outsider' else None
                fixture.deny_with_event = drift == 'denied-with-event'
                fixture.anonymous_status = 200 if drift == 'anonymous' else 403
                rejected = fixture.request('RESTORE', label + '-' + drift, source, api)
                with self.assertRaisesRegex(ValueError, error):
                    module.execute(rejected)
                self.assertFalse((Path(rejected['artifactDirectory']) / proof).exists())
        self.assertEqual(sum(method == 'POST' for _, _, method, _, _ in fixture.calls), 1)
        self.assertEqual(event['id'], oracle['eventId'])
        return initial, target, oracle

    def test_browser_original_message_id_expiry_and_anonymous_denial(self):
        fixture = SelectedNtfyFixture(self.root, browser)
        page, app = Mock(), Mock()
        add, entry, confirm = Mock(), Mock(), Mock()
        def control(role, *, name=None):
            if role == 'textbox':
                return entry
            self.assertEqual(role, 'button')
            if name.fullmatch('add subscription'):
                return add
            self.assertIsNotNone(name.fullmatch('add'))
            return confirm
        page.get_by_role.side_effect = control
        app.new_context.return_value.new_page.return_value = page
        playwright = ModuleType('playwright')
        playwright_api = ModuleType('playwright.sync_api')
        manager = Mock()
        manager.__enter__ = Mock(return_value=SimpleNamespace(chromium=SimpleNamespace(launch=Mock(return_value=app))))
        manager.__exit__ = Mock(return_value=False)
        playwright_api.sync_playwright = Mock(return_value=manager)
        def login(*args):
            # Mock OIDC/GROUP admission, not the subsequent subject-scoped native reads or UI operations.
            return {'ntfy-gateway-observation.json': browser.save(args[3] / 'ntfy-gateway-observation.json', b'synthetic')}
        with patch.dict(sys.modules, {'playwright': playwright, 'playwright.sync_api': playwright_api}), \
             patch.object(browser.ntfy, 'Client', side_effect=fixture.transport), \
             patch.object(browser.proofs, 'startup') as startup, \
             patch.object(browser, 'inherited_owner', return_value=({'subject': 'synthetic'}, 'password', {})), \
             patch.object(browser, 'selected_endpoints', return_value={browser.ntfy.WEB: '10.1.0.2'}), \
             patch.object(browser, 'load_totp'), patch.object(browser, 'begin_login'), \
             patch.object(browser, 'browser_login', side_effect=login):
            _, target, oracle = self.check_ntfy_journey(fixture)
        startup.assert_any_call(target, oracle, set())
        self.assertEqual(add.first.click.call_count, 2)
        self.assertEqual(confirm.last.click.call_count, 2)
        self.assertEqual([call.args for call in entry.last.fill.call_args_list], [(oracle['topic'],)] * 2)
        self.assertEqual(page.get_by_text.call_count, 2)
        page.get_by_text.assert_called_with(oracle['message'], exact=True)
        self.assertEqual(page.get_by_text.return_value.wait_for.call_count, 2)
        page.screenshot.assert_not_called()

    def test_android_pinned_settings_path_stops_before_replacing_an_existing_account(self):
        def node(text='', **attrs):
            return dict(package=android.PACKAGE, enabled='true', text=text, **attrs)
        home = [node('Subscribed topics'), node(**{'resource-id': android.PACKAGE + ':id/fab',
                                                  'content-desc': 'Add subscription'})]
        for occupied in (False, True):
            manage = node('Manage users')
            add = node('Add new user')
            users = [node('Add users'), add] + ([node('ntfy-owner')] if occupied else [])
            with self.subTest(occupied=occupied), patch.object(android, 'nodes', side_effect=[home, [manage], users]), \
                 patch.object(android, 'tap') as menu, patch.object(android, 'tap_node') as control:
                if occupied:
                    with self.assertRaisesRegex(ValueError, 'not a fresh client'):
                        android.manage_users({})
                else:
                    android.manage_users({})
                self.assertEqual([c.args[1] for c in menu.call_args_list], ['^More options$', '^Settings$'])
                self.assertEqual([c.args[1] for c in control.call_args_list], [manage] if occupied else [manage, add])

    def test_android_api34_and_api36_original_readback_identity_denial_and_secret_transport(self):
        for api in ('API34', 'API36'):
            with self.subTest(api=api):
                fixture = SelectedNtfyFixture(self.root, android)
                observed_sdk = api[3:]
                def device(target, *args):
                    self.assertEqual(target['packageName'], android.PACKAGE)
                    if args == ('shell', 'getprop', 'ro.build.version.sdk'):
                        return observed_sdk.encode()
                    if args == ('shell', 'getprop', 'ro.kernel.qemu'):
                        return b'1'
                    if args == ('shell', 'monkey', '-p', android.PACKAGE, '-c', 'android.intent.category.LAUNCHER', '1'):
                        return b''
                    if args == ('shell', 'dumpsys', 'activity', 'activities'):
                        return b'topResumedActivity io.heckel.ntfy'
                    self.fail(f'unexpected guest command: {args}')
                def screen(_target):
                    return [dict(package=android.PACKAGE, text=value, **{'class': 'android.widget.TextView'})
                            for value in ['Subscribed topics'] + [e['message'] for e in fixture.events.values()]]
                with patch.object(android.ntfy, 'Client', side_effect=fixture.transport), \
                     patch.object(android, 'guest_gate', return_value='0' * 64), \
                     patch.object(android.proofs, 'startup') as startup, \
                     patch.object(android.common, 'device', side_effect=device) as command, \
                     patch.object(android.common, 'installed_official') as official, \
                     patch.object(android, 'nodes', side_effect=screen), \
                     patch.object(android, 'onboard') as onboard, patch.object(android, 'subscribe') as subscribe:
                    initial, target, oracle = self.check_ntfy_journey(fixture, api)
                    startup.assert_any_call(target, oracle, set())
                    for request in (initial, target):
                        phase = request['invocation']['binding']['phase']
                        actor = request['context']['android']
                        root = Path(request['artifactDirectory'])
                        official.assert_any_call(actor, root, android.PACKAGE, android.APK, android.SIGNER)
                        onboard.assert_any_call(actor, fixture.grants['ownerPassword'], root, phase, oracle['topic'])
                        subscribe.assert_any_call(actor, oracle['topic'], root, phase)
                    bad = fixture.request('RESTORE', api + '-wrong-sdk', oracle, api)
                    observed_sdk = '36' if api == 'API34' else '34'
                    official.reset_mock(); command.reset_mock()
                    with self.assertRaises(ValueError):
                        android.execute(bad)
                    official.assert_not_called()
                    command.assert_called_once_with(bad['context']['android'], 'shell', 'getprop', 'ro.build.version.sdk')
                # Exercise the common transport, not only its adapter call site.
                actor = dict(initial['context']['android'], adb='/fake/adb', adbSha256='f' * 64)
                password = fixture.grants['ownerPassword']
                with patch.object(android.common, 'tool', return_value=actor['adb']), \
                     patch.object(android.common.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'', b'')) as child:
                    android.secret(actor, password)
                child.assert_called_once()
                self.assertNotIn(password, ' '.join(child.call_args.args[0]))
                self.assertEqual(child.call_args.kwargs['input'], (password + '\n').encode())


if __name__ == '__main__':
    unittest.main()
