"""Unit-only: no browser, native runtime, TLS connection or application is invoked."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location('matrix_qualified', Path(__file__).resolve().parents[1] / 'runners/matrix_qualified.py')
m = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(m)


class MatrixQualifiedTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.root.chmod(0o700)

    def private(self, name, value):
        path = self.root / name; m.save(path, value); return path

    def item(self, process, name='q-test-matrix'):
        return {'Id': name + '-' + process, 'Name': '/p0v3-live-' + name + '-' + process,
                'Config': {'Labels': {'io.p0v3.private-deployment': name}, 'Cmd': [], 'Env': []},
                'HostConfig': {'PortBindings': {}}, 'State': {'Running': True, 'Pid': 42},
                'NetworkSettings': {'Networks': {'p0v3-live-' + name + '-net': {'IPAddress': '10.0.0.2'}}}}

    def manifest(self, name='q-test-matrix'):
        return {'name': name, 'processes': [{'id': p, 'command': []} for p in ('identity', 'auth', 'element', 'synapse', 'postgres')]}

    def request(self, restore=False):
        manifest = self.private('manifest.json', self.manifest())
        state = self.private('credentials.json', {'users': {who: {'recoveryKey': 'synthetic'} for who in ('owner', 'reader')}})
        artifact = self.root / 'artifacts'; artifact.mkdir(mode=0o700)
        tools = {name: {'path': str(self.root / name), 'sha256': 'a' * 64} for name in ('java', 'chromium', 'probe')}
        tools['probe']['sha256'] = m.PROBE_SHA256
        tools['jars'] = [{'path': str(self.root / ('jar' + str(n))), 'sha256': 'b' * 64} for n in range(4)]
        source = {'feature': {'room': '!original', 'event': '$original'}, 'sourceDeployment': 'q-source-matrix', 'sourceContainers': {'element': 'original-container'}} if restore else None
        return {'schemaVersion': 1, 'invocation': {'invocationId': 'case-' + 'a' * 36, 'serviceId': 'element', 'surface': 'WEB',
                'variant': 'BROWSER', 'journey': 'workflow', 'binding': {'phase': 'RESTORE' if restore else 'INSTALL', 'generationId': 'q-test'},
                'requiredAssertions': sorted(m.ASSERTIONS[('element', 'WEB', 'BROWSER')] | (m.RESTORE if restore else set()))},
                'url': 'https://element:8443', 'sourceOracle': source, 'artifactDirectory': str(artifact),
                'context': {'manifest': {'path': str(manifest), 'sha256': m.digest(manifest)}, 'stateFile': str(state),
                            'inputsDirectory': str(self.root), 'tools': tools}}

    def execute_mocked(self, request, *, false_assertion=False, changed_oracle=False, exit_code=0):
        feature = request['sourceOracle']['feature'] if request['sourceOracle'] else {'room': '!created', 'event': '$created'}
        if changed_oracle: feature = {'room': '!replacement'}
        observation = {'invocationId': request['invocation']['invocationId'], 'oracle': feature,
                       'browser-workflow': not false_assertion, 'browser-authorization-denial': True}
        items = {p['id']: self.item(p['id']) for p in self.manifest()['processes']}
        def browser(command, **kwargs):
            self.assertNotIn('shell', kwargs)
            self.assertEqual({'PATH', 'HOME', 'TMPDIR', 'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD'}, set(kwargs['env']))
            (Path(request['artifactDirectory']) / 'qualified-recovered.png').write_bytes(b'synthetic image')
            return SimpleNamespace(returncode=exit_code, stdout=json.dumps(observation))
        with patch.object(m, 'topology', return_value=(items, {'element': '10.0.0.2'})), patch.object(m, 'tls_pins', return_value='pin'), \
             patch.object(m, 'tool', side_effect=lambda value: value['path']), patch.object(m.subprocess, 'run', side_effect=browser):
            m.execute(request, self.root / 'result.json')

    def test_install_native_observation_and_original_oracle_are_bound(self):
        request = self.request(); self.execute_mocked(request)
        result = json.loads((self.root / 'result.json').read_text())
        self.assertEqual(request['invocation']['invocationId'], result['invocationId'])
        self.assertEqual(set(request['invocation']['requiredAssertions']), set(result['assertions']))
        self.assertEqual('!created', result['oracle']['feature']['room'])
        self.assertEqual('q-test-matrix', result['oracle']['sourceDeployment'])
        for artifact, checksum in result['artifacts'].items():
            path = Path(request['artifactDirectory']) / artifact
            self.assertEqual(checksum, m.digest(m.private_file(path)))

    def test_restore_keeps_exact_install_oracle(self):
        request = self.request(True); self.execute_mocked(request)
        self.assertEqual(request['sourceOracle'], json.loads((self.root / 'result.json').read_text())['oracle'])

    def test_changed_restore_oracle_fails_without_result(self):
        request = self.request(True)
        with self.assertRaises(ValueError): self.execute_mocked(request, changed_oracle=True)
        self.assertFalse((self.root / 'result.json').exists())

    def test_zero_exit_without_semantics_is_not_success(self):
        request = self.request()
        with self.assertRaises(ValueError): self.execute_mocked(request, false_assertion=True)
        self.assertFalse((self.root / 'result.json').exists())

    def test_nonzero_exit_never_becomes_success(self):
        request = self.request()
        with self.assertRaises(ValueError): self.execute_mocked(request, exit_code=1)

    def test_wrong_surface_or_source_phase_rejected_before_effects(self):
        request = self.request()
        for field, value in [('surface', 'ANDROID'), ('journey', 'other'), ('requiredAssertions', ['health'])]:
            changed = copy.deepcopy(request); changed['invocation'][field] = value
            with patch.object(m.subprocess, 'run') as run, self.assertRaises(ValueError): m.execute(changed, self.root / 'result.json')
            run.assert_not_called()
        request['sourceOracle'] = {'untrusted': True}
        with self.assertRaises(ValueError): m.execute(request, self.root / 'result.json')

    def test_private_files_links_permissions_and_tool_pins(self):
        path = self.private('input.json', {'synthetic': True})
        self.assertEqual(path, m.private_file(path))
        self.assertEqual(str(path), m.tool({'path': str(path), 'sha256': m.digest(path)}))
        with self.assertRaises(ValueError): m.tool({'path': str(path), 'sha256': '0' * 64})
        link = self.root / 'link'; link.symlink_to(path)
        with self.assertRaises(ValueError): m.private_file(link)
        hard = self.root / 'hard'; os.link(path, hard)
        with self.assertRaises(ValueError): m.private_file(path)
        hard.unlink(); path.chmod(0o644)
        with self.assertRaises(ValueError): m.private_file(path)
        with self.assertRaises(FileExistsError): m.save(path, {})

    def test_topology_requires_source_stopped_and_bootstraps_retired(self):
        manifest = self.manifest(); source = {'sourceDeployment': 'q-source-matrix', 'sourceContainers': {'element': 'old'}}
        def inspect(name, process):
            item = self.item(process, name)
            if name == 'q-source-matrix': item.update(Id='old', State={'Running': False, 'Pid': 0})
            return item
        listed = SimpleNamespace(stdout='\n'.join('q-test-matrix-' + p['id'] for p in manifest['processes']))
        with patch.object(m, 'inspect', side_effect=inspect), patch.object(m, 'run_json', return_value=[{'internal': True}]), \
             patch.object(m.subprocess, 'run', return_value=listed):
            m.topology(manifest, 'q-test', source)
            bad = copy.deepcopy(manifest); bad['processes'].append({'id': 'init', 'oneShot': True})
            with self.assertRaises(ValueError): m.topology(bad, 'q-test', source)
            source['sourceContainers']['element'] = 'wrong'
            with self.assertRaises(ValueError): m.topology(manifest, 'q-test', source)
        with patch.object(m, 'inspect', side_effect=lambda name, p: self.item(p, name)), patch.object(m, 'run_json', return_value=[{'internal': True}]), \
             patch.object(m.subprocess, 'run', return_value=listed):
            source['sourceContainers']['element'] = 'q-source-matrix-element'
            with self.assertRaises(ValueError): m.topology(manifest, 'q-test', source)

    def test_inspect_rejects_foreign_deployment_and_host_ports(self):
        item = self.item('element')
        with patch.object(m, 'run_json', return_value=[item]): self.assertEqual(item, m.inspect('q-test-matrix', 'element'))
        item['HostConfig']['PortBindings'] = {'8443/tcp': [{}]}
        with patch.object(m, 'run_json', return_value=[item]), self.assertRaises(ValueError): m.inspect('q-test-matrix', 'element')

    def test_mas_subject_binding_uses_actual_database_rows_not_token_claim_alone(self):
        subject = '01J00000000000000000000000'
        def ulid(value):
            number = 0
            for char in value: number = number * 32 + '0123456789ABCDEFGHJKMNPQRSTVWXYZ'.index(char)
            return str(m.uuid.UUID(int=number))
        subjects = {who: {'masSubject': subject, 'upstreamSubject': 'upstream-' + who} for who in ('owner', 'reader')}
        rows = '\n'.join('\t'.join((who, 'upstream-' + who, ulid('01HFVBY12TMNTYTBV8W921M5FA'), ulid(subject), 'f')) for who in subjects)
        with patch.object(m.subprocess, 'run', return_value=SimpleNamespace(stdout=rows)) as run:
            self.assertTrue(m.mas_subjects('q-test-matrix', subjects)); self.assertIn('psql', run.call_args.args[0])
        for bad in (rows.replace('upstream-reader', 'foreign'), rows.replace('\tf', '\tt'), rows + '\n' + rows.splitlines()[0]):
            with patch.object(m.subprocess, 'run', return_value=SimpleNamespace(stdout=bad)), self.assertRaises(ValueError):
                m.mas_subjects('q-test-matrix', subjects)
        with self.assertRaises(ValueError): m.mas_subjects('q-test-matrix', {})

    def test_empty_native_initializer_ledger_only(self):
        item = self.item('element'); item['Config']['Labels']['io.p0v3.runtime-fingerprint'] = 'a' * 64
        m.restore_ledger(self.root, {'element': item})
        unsigned = json.dumps({'fingerprint': 'a' * 64}, separators=(',', ':'))
        ledger = {'fingerprint': 'a' * 64, 'checksum': m.hashlib.sha256(unsigned.encode()).hexdigest()}
        path = self.root / 'runtime.jobs'; path.write_text(json.dumps(ledger, separators=(',', ':'))); path.chmod(0o600)
        m.restore_ledger(self.root, {'element': item})
        ledger['started'] = ['bootstrap']; path.write_text(json.dumps(ledger))
        with self.assertRaises(ValueError): m.restore_ledger(self.root, {'element': item})
        path.unlink(); (self.root / 'runtime.jobs.tmp').write_text('uncertain')
        with self.assertRaises(ValueError): m.restore_ledger(self.root, {'element': item})

    def test_entrypoints_pin_helper_and_feature_driver(self):
        root = Path(__file__).resolve().parents[1]
        helper = self.root / 'matrix_qualified.py'
        original = (root / 'runners' / helper.name).read_bytes()
        for name in ('element-browser.py', 'element-native.py', 'synapse-native.py', 'matrix-authentication-service-native.py', 'matrix-authentication-service-browser.py'):
            with self.subTest(entrypoint=name):
                entry = self.root / name
                entry.write_bytes((root / 'runners' / name).read_bytes())
                main = Mock()
                with patch.dict(sys.modules, matrix_qualified=SimpleNamespace(main=main)):
                    helper.write_bytes(original)
                    runpy.run_path(str(entry), run_name='__main__')
                    main.assert_called_once_with()
                    main.reset_mock()
                    helper.write_bytes(original + b'\n# digest drift\n')
                    with self.assertRaisesRegex(SystemExit, 'Matrix adapter dependency changed'):
                        runpy.run_path(str(entry), run_name='__main__')
                    main.assert_not_called()
        probe = root / 'scripts/MatrixIdentityBrowserProbe.java'
        self.assertEqual(m.R9_PROBE_SHA256, m.digest(probe))
        self.assertNotEqual(m.PROBE_SHA256, m.R9_PROBE_SHA256)
        self.assertEqual(str(probe), m.tool({'path': str(probe), 'sha256': m.R9_PROBE_SHA256}))
        with self.assertRaisesRegex(ValueError, 'Unrecognized Matrix feature driver'):
            request = self.request()
            request['context']['tools']['probe']['sha256'] = m.R9_PROBE_SHA256
            self.execute_mocked(request)

    def test_selected_r9_rejects_legacy_probe_policy_and_changed_probe_bytes(self):
        request = self.request()
        context = request['context']
        request['url'] = 'https://chat.datamancy.net/'
        request['invocation']['binding']['generationId'] = 'q-abcdef123456'
        context['canonicalRecipe'] = 'canonical-shared-core-v3'
        context['originalIdentityStateFile'] = str(self.private('enrolled.json', {
            'users': {role: {'enrolled': True} for role in ('owner', 'reader')}}))
        custody = self.root / 'custody'; custody.mkdir(mode=0o700)
        context['credentialCustodyDirectory'] = str(custody)
        context['hostTls'] = {}
        probe = self.root / 'MatrixIdentityBrowserProbe.java'
        original = (Path(__file__).resolve().parents[1] / 'scripts' / probe.name).read_bytes()
        for name, record in context['tools'].items():
            for entry in (record if name == 'jars' else [record]):
                path = probe if name == 'probe' else Path(entry['path'])
                path.write_bytes(original if name == 'probe' else b'never launched')
                entry.update(path=str(path), sha256=m.digest(path))
        state_copy = custody / (request['invocation']['invocationId'] + '-state.json')
        result = self.root / 'result.json'
        with patch.object(m, 'qclient_topology', return_value=({}, {'State': {'Pid': 42}}, '10.1.0.2')), \
             patch.object(m, 'canonical_pins', return_value=('pin', ['chat.datamancy.net'])), \
             patch.object(m.subprocess, 'run', side_effect=RuntimeError('reached selected probe boundary')) as run:
            context['selectedR9MatrixProbeSha256'] = m.R9_PROBE_SHA256
            with self.assertRaisesRegex(RuntimeError, 'reached selected probe boundary'):
                m.execute(request, result)
            self.assertEqual(run.call_args.args[0][-1], str(probe))
            run.reset_mock(); state_copy.unlink()
            context['selectedR9MatrixProbeSha256'] = m.PROBE_SHA256
            with self.assertRaisesRegex(ValueError, 'Matrix r9 probe must implement'):
                m.execute(request, result)
            run.assert_not_called(); state_copy.unlink()
            context['selectedR9MatrixProbeSha256'] = m.R9_PROBE_SHA256
            probe.write_bytes(original + b'\n// digest drift\n')
            with self.assertRaisesRegex(ValueError, 'Tool pin mismatch'):
                m.execute(request, result)
            run.assert_not_called()
            self.assertFalse(result.exists())


if __name__ == '__main__': unittest.main()
