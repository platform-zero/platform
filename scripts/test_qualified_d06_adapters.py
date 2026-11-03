"""Offline unit tests only: no native lane, daemon, client or model is invoked."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), ROOT / 'runners' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lane_adapter = load('worklane-native')
tuios_adapter = load('tuios-native')
pi_adapter = load('pi-native')
IDS = ['10000000-0000-0000-0000-00000000000' + str(i) for i in range(1, 5)]


def request(target='worklane', phase='INSTALL', required=None):
    return {'schemaVersion': 1, 'invocation': {'invocationId': 'synthetic-invocation',
        'serviceId': target, 'surface': 'HEADLESS', 'requiredAssertions': required or ['authorization-denial'],
        'binding': {'phase': phase}}, 'sourceOracle': None}


class FakeNative:
    def __init__(self, root):
        self.c = {'laneId': IDS[0], 'foreignLaneId': IDS[1], 'retirementLaneId': IDS[2], 'staleLaneId': IDS[3]}
        self.files = {}; self.effects = []; self.bad_digest = False
        self.worklane = '/fixture/worklane'; self.podman = '/fixture/podman'; self.env = {}
        self.root = root; self.client = False; self.detached = False
        self.lanes = []
        for index, identity in enumerate(IDS):
            project = root / str(index); project.mkdir()
            self.lanes.append({'id': identity, 'host': 'local', 'project_path': str(project),
                'container_name': 'c' + str(index), 'session_name': 's' + str(index),
                'profile': {'agent': 'pi', 'terminal_backend': 'tuios-v3',
                            'mount_codex_credentials': False, 'mount_gh_credentials': False}})

    def rootless(self):
        self.effects.append('rootless-read')

    def lane(self, identity):
        lane = next(x for x in self.lanes if x['id'] == identity)
        return lane, {'State': {'Running': True}, 'Mounts': [{'Destination': '/home/dev', 'Source': lane['project_path']}]}

    def exec(self, lane, script, *args, user='dev', input=None, ok=True):
        key = (lane['id'], args[0])
        if script == lane_adapter.WRITE:
            if key in self.files:
                raise ValueError('exclusive fixture exists')
            self.files[key] = input; self.effects.append('write')
            return SimpleNamespace(stdout='', returncode=0)
        if script == lane_adapter.READ:
            value = hashlib.sha256(self.files[key].encode()).hexdigest()
            return SimpleNamespace(stdout='bad' if self.bad_digest else value, returncode=0)
        if script == lane_adapter.DENIED:
            if user != '65534':
                raise AssertionError('wrong denial user')
            return SimpleNamespace(stdout='permission-denied', returncode=0)
        if 'lexists' in script:
            return SimpleNamespace(stdout='present' if key in self.files else 'absent', returncode=0)
        return SimpleNamespace(stdout=self.files[key], returncode=0)

    def wl(self, *args, ok=True):
        if args[0] == 'pi-inspect':
            if args[1] == IDS[3]:
                return SimpleNamespace(stdout='', returncode=1)
            return SimpleNamespace(stdout=json.dumps({'lane_id': IDS[0], 'session': 's0',
                'observation_only': True, 'proof': {'window_id': 'window-1'}}), returncode=0)
        self.effects.append(args[0])
        if args[0] == 'delete':
            self.lanes = [x for x in self.lanes if x['id'] != args[1]]
        return SimpleNamespace(stdout=json.dumps(self.lanes) if args[0] == 'list' else '{}', returncode=0)

    def pm(self, *args, input=None, ok=True):
        if args[:2] == ('container', 'exists'):
            return SimpleNamespace(stdout='', returncode=1)
        if args[0] == 'inspect':
            return SimpleNamespace(stdout='[{"State":{"Running":false}}]', returncode=0)
        raise AssertionError(args)

    def call(self, argv, input=None, ok=True):
        data = json.loads(input)
        return SimpleNamespace(stdout=json.dumps({'request_id': data['request_id'], 'ok': False,
            'error': {'message': 'requires params.session matching the lane'}}), returncode=0)

    def tuios(self, lane, *args, ok=True):
        if args[0] == 'list-agents':
            stale = lane['id'] == IDS[3]
            return SimpleNamespace(stdout=json.dumps({'success': True, 'session': lane['session_name'], 'agents': [{
                'name': 'worklane-pi', 'window_id': 'window-1', 'harness_id': '' if stale else 'pi',
                'identity': '' if stale else 'report', 'state': 'none' if stale else 'idle'}]}), returncode=0)
        if args[0] == 'list-clients':
            return SimpleNamespace(stdout=json.dumps([{'client_id': 'own-client', 'session': 's0'}] if self.client else []), returncode=0)
        if args[0] == 'detach-client':
            if args != ('detach-client', '--client', 'own-client', '--json'):
                raise AssertionError('must detach exact client, never all sessions')
            self.client = False; self.detached = True
            return SimpleNamespace(stdout='{"detached":["own-client"]}', returncode=0)
        raise AssertionError(args)


class ManagedAdapterTests(unittest.TestCase):
    def test_worklane_lifecycle_retirement_and_independent_restore_readback(self):
        with tempfile.TemporaryDirectory() as temp:
            native = FakeNative(Path(temp))
            req = request(required=['rootless-store-binding', 'isolated-workspace', 'authorization-denial', 'lane-lifecycle', 'retirement'])
            actual, oracle = lane_adapter.exercise(native, req)
            self.assertTrue(all(actual.values()))
            self.assertIn('stop', native.effects); self.assertIn('start', native.effects); self.assertIn('delete', native.effects)
            self.assertTrue((Path(temp) / '2').is_dir())
            before = list(native.effects)
            restored = request(phase='RESTORE'); restored['sourceOracle'] = oracle
            checked, same = lane_adapter.exercise(native, restored)
            self.assertEqual(oracle, same); self.assertTrue(checked['source-oracle-readback'])
            self.assertEqual(native.effects[len(before):], ['rootless-read'])
            self.assertNotIn('restore-isolation', checked)
            self.assertNotIn('bootstrap-not-replayed', checked)
            native.bad_digest = True
            with self.assertRaisesRegex(ValueError, 'bytes differ'):
                lane_adapter.exercise(native, restored)

    def test_foreign_or_overlapping_scope_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            native = FakeNative(Path(temp)); native.c['foreignLaneId'] = IDS[0]
            with self.assertRaisesRegex(ValueError, 'distinct lanes'):
                lane_adapter.exercise(native, request())
            self.assertNotIn('write', native.effects)

    def test_unimplemented_assertions_are_false_and_artifacts_private(self):
        with tempfile.TemporaryDirectory() as temp:
            req = request(required=['authorization-denial', 'bootstrap-not-replayed'])
            req['artifactDirectory'] = temp
            result = Path(temp) / 'result.json'
            self.assertEqual(lane_adapter.finish(req, result, {'authorization-denial': True}, {'fixture': 'synthetic'}), 1)
            data = json.loads(result.read_text())
            self.assertFalse(data['assertions']['bootstrap-not-replayed'])
            self.assertEqual(result.stat().st_mode & 0o777, 0o600)
            for name, digest in data['artifacts'].items():
                self.assertEqual(hashlib.sha256((Path(temp) / name).read_bytes()).hexdigest(), digest)
            with self.assertRaises(FileExistsError):
                lane_adapter.finish(req, result, {}, {})

    def test_private_input_and_pins_reject_links_permissions_and_changed_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / 'input'; file.write_text('{}'); file.chmod(0o600)
            self.assertEqual(lane_adapter.private_json(file), {})
            digest = hashlib.sha256(file.read_bytes()).hexdigest()
            self.assertEqual(lane_adapter.pinned(file, digest), str(file))
            with self.assertRaisesRegex(ValueError, 'pin mismatch'):
                lane_adapter.pinned(file, 'a' * 64)
            link = Path(temp) / 'link'; link.symlink_to(file)
            with self.assertRaises(ValueError): lane_adapter.private_json(link)
            with self.assertRaises(ValueError): lane_adapter.pinned(link, digest)
            file.chmod(0o644)
            with self.assertRaises(ValueError): lane_adapter.private_json(file)

    def test_subprocess_environment_scrub_timeout_and_no_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); context = {}
            for key in ('home', 'configHome', 'dataHome', 'runtimeDir'):
                path = root / key; path.mkdir(mode=0o700); context[key] = str(path)
            for key in ('worklane', 'podman', 'storageConfig'):
                path = root / key; path.write_text('synthetic-' + key)
                context[key] = str(path); context[key + 'Sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
            calls = []
            def execute(args, **kwargs):
                calls.append((args, kwargs))
                self.assertNotIn('OPENAI_API_KEY', kwargs['env'])
                self.assertNotIn('CONTAINER_HOST', kwargs['env'])
                raise subprocess.TimeoutExpired(args, 90)
            native = lane_adapter.Native(context, execute)
            with self.assertRaises(subprocess.TimeoutExpired): native.wl('start', IDS[0])
            self.assertEqual(len(calls), 1)

    def test_native_registry_resolution_binds_image_config_workspace_and_rootless_store(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); context = {'graphRoot': str(root / 'graph'), 'runRoot': str(root / 'run')}
            for key in ('home', 'configHome', 'dataHome', 'runtimeDir'):
                path = root / key; path.mkdir(mode=0o700); context[key] = str(path)
            for key in ('worklane', 'podman', 'storageConfig'):
                path = root / key; path.write_text('synthetic-' + key)
                context[key] = str(path); context[key + 'Sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
            lane = {'id': IDS[0], 'host': 'local', 'container_name': 'owned', 'session_name': 'session',
                    'project_path': str(root / 'project'), 'profile': {'terminal_backend': 'tuios-v3', 'agent': 'pi',
                    'mount_codex_credentials': False, 'mount_gh_credentials': False, 'image': 'fixture@sha256:' + 'a' * 64}}
            binding = {'imageId': 'sha256:' + 'b' * 64, 'configSha256': 'c' * 64, 'projectPath': lane['project_path']}
            context['laneBindings'] = {IDS[0]: binding}
            container = {'Image': binding['imageId'], 'Config': {'Labels': {'io.worklane.id': IDS[0],
                         'io.worklane.name': 'session', 'io.worklane.config-sha256': binding['configSha256']}}}
            info = {'host': {'security': {'rootless': True}}, 'store': {'graphRoot': context['graphRoot'], 'runRoot': context['runRoot']}}
            def execute(args, **kwargs):
                if args[1:] == ['--json', 'lane', 'list']:
                    value = [{'spec': lane}]
                elif args[1] == 'inspect':
                    value = [container]
                elif args[1] == 'info':
                    value = info
                else:
                    raise AssertionError(args)
                return SimpleNamespace(returncode=0, stdout=json.dumps(value), stderr='')
            native = lane_adapter.Native(context, execute)
            self.assertEqual(native.lane(IDS[0])[0], lane)
            native.rootless()
            info['host']['security']['rootless'] = False
            with self.assertRaisesRegex(ValueError, 'rootful'):
                native.rootless()
            container['Image'] = 'sha256:' + 'd' * 64
            with self.assertRaisesRegex(ValueError, 'image differs'):
                native.lane(IDS[0])
            container['Image'] = binding['imageId']; lane['profile']['mount_gh_credentials'] = True
            with self.assertRaisesRegex(ValueError, 'ambient'):
                native.lane(IDS[0])

    def test_tuios_explicit_target_proof_and_observation_only_stale_reconciliation(self):
        with tempfile.TemporaryDirectory() as temp:
            native = FakeNative(Path(temp))
            req = request('tuios', required=['explicit-session-target', 'managed-agent-uniqueness', 'stale-pane-reconciliation'])
            actual, oracle = tuios_adapter.exercise(native, req)
            self.assertTrue(actual['stale-pane-reconciliation'])
            self.assertEqual(oracle['processState'], 'ephemeral-not-restored-as-authority')
            self.assertNotIn('start', native.effects)
            req['invocation']['binding']['phase'] = 'RESTORE'; req['sourceOracle'] = oracle
            self.assertTrue(tuios_adapter.exercise(native, req)[0]['source-oracle-readback'])
            req['sourceOracle'] = {**oracle, 'windowId': 'foreign'}
            with self.assertRaisesRegex(ValueError, 'identity differs'):
                tuios_adapter.exercise(native, req)

    def test_detach_targets_only_new_client_and_requires_graceful_exit(self):
        with tempfile.TemporaryDirectory() as temp:
            native = FakeNative(Path(temp)); lane = native.lanes[0]
            class Child:
                def poll(self): return 0 if native.detached else None
                def wait(self, timeout): return 0
            def spawn(argv, **kwargs):
                self.assertEqual(argv[-3:], ['tuios', 'attach', 's0'])
                native.client = True
                return Child()
            with patch.object(tuios_adapter.select, 'select', return_value=([], [], [])):
                tuios_adapter.detach_roundtrip(native, lane, spawn)
            self.assertTrue(native.detached)
            native.client = True
            with self.assertRaisesRegex(ValueError, 'already has a client'):
                tuios_adapter.detach_roundtrip(native, lane, spawn)

    def message(self, challenge, kind='message_end', **overrides):
        message = {'role': 'assistant', 'provider': 'openai', 'model': 'gpt-6-sol', 'stopReason': 'stop',
            'content': [{'type': 'text', 'text': challenge}], 'usage': {'input': 12, 'output': 3}}
        message.update(overrides)
        return json.dumps({'type': kind, 'message': message})

    def test_pi_requires_actual_completed_model_binding_and_usage_not_exit_zero(self):
        good = self.message('synthetic')
        self.assertEqual(pi_adapter.response(good, 'synthetic'), hashlib.sha256(b'synthetic').hexdigest())
        for document in [self.message('wrong'), self.message('synthetic', provider='openrouter'),
                         self.message('synthetic', model='other'), self.message('synthetic', stopReason='error'),
                         self.message('synthetic', usage={}), good + '\n' + good, '{}']:
            with self.assertRaises(ValueError): pi_adapter.response(document, 'synthetic')
        self.assertEqual(pi_adapter.response(self.message('synthetic', kind='message'), 'synthetic', True), hashlib.sha256(b'synthetic').hexdigest())

    def test_pi_request_scrubs_container_environment_and_does_not_resume_tools(self):
        calls = []
        native = SimpleNamespace(pm=lambda *args, **kwargs: calls.append((args, kwargs)))
        pi_adapter.request_model(native, {'container_name': 'owned'}, 'synthetic', denied=True)
        argv, kwargs = calls[0]
        self.assertIn('env', argv); self.assertIn('-i', argv); self.assertIn('--no-tools', argv)
        self.assertIn('--no-session', argv); self.assertIn('--no-extensions', argv)
        self.assertFalse(kwargs['ok'])
        self.assertTrue(any(x.startswith('PI_CODING_AGENT_DIR=/home/dev/.pi/qualified-denied-') for x in argv))
        self.assertNotIn('--continue', argv); self.assertNotIn('--resume', argv)

    def test_pi_install_and_restore_preserve_original_session_oracle(self):
        with tempfile.TemporaryDirectory() as temp:
            native = FakeNative(Path(temp))
            def model(native_arg, lane, challenge, session=None, denied=False):
                if denied:
                    return SimpleNamespace(returncode=1, stdout='', stderr='No API key found for openai')
                if session:
                    native.files[(lane['id'], session)] = self.message(challenge, kind='message')
                return SimpleNamespace(returncode=0, stdout=self.message(challenge), stderr='')
            with patch.object(pi_adapter, 'request_model', side_effect=model):
                actual, oracle = pi_adapter.exercise(native, request('pi'))
                self.assertTrue(actual['authenticated-model-request'])
                self.assertNotIn('uncertain-tool-no-replay', actual)
                restored = request('pi', 'RESTORE'); restored['sourceOracle'] = oracle
                result, original = pi_adapter.exercise(native, restored)
                self.assertTrue(result['source-oracle-readback']); self.assertEqual(original, oracle)


if __name__ == '__main__':
    unittest.main()
