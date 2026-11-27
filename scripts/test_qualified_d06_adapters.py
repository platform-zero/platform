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
IDS = ['10000000-0000-0000-0000-00000000000' + str(i) for i in range(1, 6)]


def request(target='worklane', phase='INSTALL', required=None):
    return {'schemaVersion': 1, 'invocation': {'invocationId': 'synthetic-invocation',
        'serviceId': target, 'surface': 'HEADLESS', 'requiredAssertions': required or ['authorization-denial'],
        'binding': {'phase': phase}}, 'sourceOracle': None}


class FakeNative:
    def __init__(self, root):
        self.c = {'laneId': IDS[0], 'foreignLaneId': IDS[1], 'retirementLaneId': IDS[2],
                  'staleLaneId': IDS[3], 'lifecycleLaneId': IDS[4]}
        self.files = {}; self.effects = []; self.bad_digest = False
        self.worklane = '/fixture/worklane'; self.podman = '/fixture/podman'; self.env = {}
        self.root = root; self.client = False; self.detached = False
        self.stopped = set(); self.saved = {IDS[3]}; self.replace_on_start = False
        self.failed_start = False; self.start_noop = False; self.change_window_on_start = False
        self.restarted = set(); self.wl_commands = []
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
        image_identity = ('f' if self.replace_on_start and identity in self.restarted else identity[-1]) * 64
        return lane, {'Id': image_identity, 'State': {'Running': identity not in self.stopped},
                      'Mounts': [{'Destination': '/home/dev', 'Source': lane['project_path']}]}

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
        self.wl_commands.append(args)
        if args[0] in ('pi-inspect', 'tuios-inspect-saved'):
            identity = args[1]
            session = self.lane(identity)[0]['session_name']
            if args[0] == 'tuios-inspect-saved':
                if identity not in self.saved:
                    raise ValueError('not an inert shell')
                return SimpleNamespace(stdout=json.dumps({'lane_id': identity, 'session': session,
                    'window_id': 'window-1', 'agent_session_id': 'original-pi-session',
                    'process_state': 'saved-shell-not-live-agent', 'observation_only': True}), returncode=0)
            if identity in self.saved:
                raise AssertionError('saved pane must not be used as live Pi authority')
            return SimpleNamespace(stdout=json.dumps({'lane_id': identity, 'session': session,
                'observation_only': True, 'proof': {'window_id': 'window-1', 'lane_id': identity,
                  'session': session, 'pid': 52, 'start_ticks': 100, 'tty': '/dev/pts/1', 'boot_id': 'original-boot'}}), returncode=0)
        self.effects.append(args[0])
        if args[0] == 'stop':
            self.stopped.add(args[1])
        if args[0] == 'start':
            if self.failed_start:
                raise subprocess.TimeoutExpired(args, 90)
            if not self.start_noop:
                self.stopped.remove(args[1])
                self.restarted.add(args[1]); self.saved.add(args[1])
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
            stale = lane['id'] in self.saved
            window = 'replacement-window' if self.change_window_on_start and lane['id'] in self.restarted else 'window-1'
            return SimpleNamespace(stdout=json.dumps({'success': True, 'session': lane['session_name'], 'agents': [{
                'session': lane['session_name'], 'name': 'worklane-pi', 'window_id': window,
                'agent_session_id': 'original-pi-session', 'harness_id': '' if stale else 'pi',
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
            self.assertIn(('start', IDS[4], '--saved-session'), native.wl_commands)
            self.assertIn(IDS[4], native.saved)
            self.assertNotIn(IDS[0], native.saved)
            self.assertNotIn(('stop', IDS[0]), native.wl_commands)
            self.assertFalse(any(c[0] == 'pi-inspect' for c in native.wl_commands))
            self.assertTrue((Path(temp) / '2').is_dir())
            # A copied fixture without controller import/start receipt is never a
            # qualified RESTORE, even when its bytes and denial checks would pass.
            before = list(native.effects)
            restored = request(phase='RESTORE'); restored['sourceOracle'] = oracle
            with self.assertRaises(KeyError):
                lane_adapter.exercise(native, restored)
            self.assertEqual(native.effects[len(before):], ['rootless-read'])
            self.assertNotIn('start', native.effects[len(before):])

    def test_worklane_restart_rejects_noop_replacement_lost_session_and_uncertain_start(self):
        for failure, error in [('start_noop', 'restart did not preserve'),
                               ('replace_on_start', 'restart did not preserve'),
                               ('change_window_on_start', 'saved windows changed'),
                               ('failed_start', None)]:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                native = FakeNative(Path(temp)); setattr(native, failure, True)
                req = request(required=['lane-lifecycle', 'retirement'])
                expected = self.assertRaisesRegex(ValueError, error) if error else self.assertRaises(subprocess.TimeoutExpired)
                with expected:
                    lane_adapter.exercise(native, req)
                self.assertEqual(native.effects.count('start'), 1)
                self.assertNotIn('delete', native.effects)

    def test_worklane_rejects_install_restart_target_alias_before_effects(self):
        with tempfile.TemporaryDirectory() as temp:
            native = FakeNative(Path(temp))
            native.c['lifecycleLaneId'] = IDS[0]
            with self.assertRaisesRegex(ValueError, 'separate owned running fixture'):
                lane_adapter.exercise(native, request(required=['lane-lifecycle']))
            self.assertEqual(native.effects, ['rootless-read'])

    def test_managed_restore_receipt_binds_original_and_target_manifest_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); native = FakeNative(root)
            _, original_tuios = tuios_adapter.exercise(native, request('tuios'))
            target = native.lanes[1]; manifest = Path(target['project_path']) / '.worklane' / 'lane.toml'
            manifest.parent.mkdir(); manifest.write_text('synthetic-target-identity')
            target_hash = hashlib.sha256(manifest.read_bytes()).hexdigest()
            source = root / 'source-observation.json'
            source.write_text(json.dumps({'generationId': 'q-' + 'a' * 12})); source.chmod(0o600)
            receipt_path = root / 'managed-restore-startup.json'
            receipt = {'sourceGeneration': 'q-' + 'a' * 12, 'targetGeneration': 'q-' + 'b' * 12,
                'sourceLaneId': IDS[0], 'targetLaneId': IDS[1],
                'sourceManifestSha256': 'c' * 64, 'targetManifestSha256': target_hash}
            for key in ('sourceCaptureSha256', 'oracleSha256', 'importIntentSha256',
                        'importResultSha256', 'startIntentSha256', 'startResultSha256'):
                receipt[key] = 'd' * 64
            receipt_path.write_text(json.dumps(receipt)); receipt_path.chmod(0o600)
            native.c['laneId'] = IDS[1]  # selected imported target, distinct from source IDS[0]
            context = {'sourceObservation': str(source),
                'managedRestoreStartupReceiptPath': str(receipt_path),
                'managedRestoreStartupReceiptSha256': hashlib.sha256(receipt_path.read_bytes()).hexdigest(),
                'targetManagedHome': target['project_path'],
                'sourceManagedHome': native.lanes[0]['project_path']}
            proofs = root / 'owner-proofs'; proofs.mkdir(mode=0o700)
            stopped = proofs / 'target-isolation.json'
            stopped.write_text(json.dumps({'sourceStoppedProofSha256': 'f' * 64, 'targetIngressAbsent': True,
                'sourceGeneration': receipt['sourceGeneration'], 'targetGeneration': receipt['targetGeneration']}))
            stopped.chmod(0o600)
            context['targetIsolationProofSha256'] = hashlib.sha256(stopped.read_bytes()).hexdigest()
            projection = {'schemaVersion': 2,
                **{key: receipt[key] for key in ('sourceGeneration', 'targetGeneration',
                    'sourceLaneId', 'targetLaneId', 'sourceManifestSha256', 'targetManifestSha256')},
                'sourceSession': original_tuios['session'], 'targetSession': target['session_name'],
                'sourceContainerName': f"worklane-{original_tuios['session']}-{IDS[0]}",
                'sourceManagedHome': native.lanes[0]['project_path'],
                'sourceCaptureOracleSha256': receipt['oracleSha256'], 'sourceWorkspaceArchiveSha256': 'e' * 64,
                'sourceStoppedProofSha256': 'f' * 64, 'targetManagedHome': target['project_path'],
                'managedRestoreStartupReceiptSha256': context['managedRestoreStartupReceiptSha256']}
            owned = proofs / 'managed-source-lane.json'
            owned.write_text(json.dumps(projection)); owned.chmod(0o600)
            context['managedSourceLaneProofFile'] = str(owned)
            context['managedSourceLaneProofSha256'] = hashlib.sha256(owned.read_bytes()).hexdigest()
            req = request(phase='RESTORE'); req['context'] = context
            req['artifactDirectory'] = str(root)
            req['invocation']['binding']['generationId'] = receipt['targetGeneration']
            self.assertEqual(lane_adapter.restore_receipt(native, req, {'laneId': IDS[0]}), receipt)
            self.assertNotEqual(target['session_name'], original_tuios['session'])
            native.saved.add(IDS[1])
            req['invocation']['serviceId'] = 'tuios'
            req['sourceOracle'] = original_tuios
            # Keep testing the legacy proof reader independently; the saved-only adapter no longer accepts it.
            self.assertEqual(lane_adapter.protected_source_lane(req, receipt), projection)
            lane_adapter.require_original_session(original_tuios, target, projection)
            target_session = target['session_name']
            target['session_name'] = original_tuios['session']
            with self.assertRaisesRegex(ValueError, 'selected target session/project differs'):
                lane_adapter.require_original_session(original_tuios, target, projection)
            target['session_name'] = target_session
            with self.assertRaisesRegex(ValueError, 'original captured session'):
                lane_adapter.require_original_session({**original_tuios, 'session': target_session}, target, projection)
            with owned.open('a') as original_proof:
                original_proof.write(' ')
            with self.assertRaisesRegex(ValueError, 'artifact pin mismatch'):
                lane_adapter.protected_source_lane(req, receipt)
            # Correctly pinned bytes still must name the capture acknowledged by
            # the independently pinned startup receipt.
            original_pin = context['managedSourceLaneProofSha256']
            owned.write_text(json.dumps({**projection, 'sourceCaptureOracleSha256': 'a' * 64}))
            context['managedSourceLaneProofSha256'] = hashlib.sha256(owned.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, 'not bound to owner-selected original'):
                lane_adapter.protected_source_lane(req, receipt)
            owned.write_text(json.dumps(projection))
            context['managedSourceLaneProofSha256'] = original_pin
            req['invocation']['serviceId'] = 'worklane'
            # A still-hash-valid controller receipt is insufficient if the target
            # identity manifest no longer matches its imported bytes.
            manifest.write_text('different-target-identity')
            with self.assertRaisesRegex(ValueError, 'manifest differs'):
                lane_adapter.restore_receipt(native, req, {'laneId': IDS[0]})

    def test_legacy_fresh_pi_startup_cannot_authorize_worklane_restore_retirement(self):
        with tempfile.TemporaryDirectory() as temp:
            native = FakeNative(Path(temp))
            original, oracle = lane_adapter.exercise(native, request(required=['authorization-denial']))
            self.assertTrue(original['authorization-denial'])
            native.c.update(laneId=IDS[1], foreignLaneId=IDS[3], retirementLaneId=IDS[0])
            restored = request(phase='RESTORE', required=['authorization-denial', 'retirement'])
            restored.update(sourceOracle=oracle, artifactDirectory=temp,
                            context={'managedRestoreStartupReceiptSha256': 'e' * 64})
            with self.assertRaisesRegex(KeyError, 'managedSavedRestoreIntentSha256'):
                lane_adapter.exercise(native, restored)
            self.assertNotIn('delete', native.effects)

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
                    'mount_codex_credentials': False, 'mount_gh_credentials': False, 'image': 'sha256:' + 'b' * 64}}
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
            lane['profile']['mount_gh_credentials'] = False
            lane['profile']['image'] = 'fixture@sha256:' + 'a' * 64
            with self.assertRaisesRegex(ValueError, 'unpinned image'):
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
            with self.assertRaises(KeyError):
                tuios_adapter.exercise(native, req)
            self.assertNotIn('start', native.effects)

    def test_legacy_fresh_pi_startup_cannot_authorize_tuios_restore_detach(self):
        with tempfile.TemporaryDirectory() as temp:
            native = FakeNative(Path(temp))
            _, original = tuios_adapter.exercise(native, request('tuios'))
            native.c.update(laneId=IDS[1], staleLaneId=IDS[0])
            native.saved.add(IDS[1]); native.wl_commands.clear()
            restored = request('tuios', 'RESTORE', ['managed-agent-uniqueness', 'graceful-detach'])
            restored.update(sourceOracle=original, artifactDirectory=temp,
                            context={'managedRestoreStartupReceiptSha256': 'e' * 64})
            with patch.object(tuios_adapter, 'detach_roundtrip') as detach:
                with self.assertRaisesRegex(KeyError, 'managedSavedRestoreIntentSha256'):
                    tuios_adapter.exercise(native, restored)
                detach.assert_not_called()
            self.assertFalse(native.wl_commands)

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

    def test_pi_restore_refuses_without_completed_original_controller_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            native = FakeNative(Path(temp))
            restored = request('pi', 'RESTORE')
            restored['sourceOracle'] = {'laneId': IDS[1], 'hookWindowId': 'original-window'}
            with patch.object(pi_adapter, 'request_model', side_effect=AssertionError('must not run model')):
                with self.assertRaises(KeyError):
                    pi_adapter.exercise(native, restored)
            self.assertEqual(native.effects, ['rootless-read'])


if __name__ == '__main__':
    unittest.main()
