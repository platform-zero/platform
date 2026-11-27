"""Offline qualified adapter wire contract; fixtures never open a socket or real custody."""
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import openbao_infra as infra

_SPEC = importlib.util.spec_from_file_location('openbao_native', Path(__file__).with_name('openbao-native.py'))
runner = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(runner)


def encode(value):
    return json.dumps(value, separators=(',', ':')).encode()


class Wire(unittest.TestCase):
    def setUp(self):
        self.root = Path('/test/openbao--workflow--headless--native')
        self.original_id = 'q-111111111111'
        self.restore_id = 'q-222222222222'
        self.cluster = '12345678-1234-1234-1234-123456789abc'
        self.files = {}
        self.ca = b'fixture-ca'
        self.token = b'fixture-nonreal-reader\n'
        self.value = 'fixture-original-value'
        self.accessor = 'fixture-accessor'
        self.calls = []
        self.dispatch_source = Path('/fixture/original')
        self.live = {'initialized': True, 'sealed': False, 'type': 'shamir', 'storage_type': 'raft',
                     'cluster_id': self.cluster, 't': 2, 'n': 3, 'progress': 0}
        self.token_info = {'policies': [infra.POLICY], 'ttl': 10, 'orphan': True, 'accessor': self.accessor,
                           'id': self.token[:-1].decode(), 'type': 'service', 'renewable': False}
        self.original = {'schemaVersion': 1, 'target': self.target(self.original_id), 'phase': 'INSTALL',
                         'bootInitialized': False, 'bootSealed': True, 'threshold': 2, 'shares': 3, 'sealedProgress': [1],
                         'clusterId': self.cluster, 'originalInitSha256': 'e' * 64,
                         'scopedTokenSha256': infra.digest(self.token),
                         'scopedAccessorSha256': infra.digest(self.accessor.encode()), 'rootAccessorSha256': 'a' * 64,
                         'rootRevokeStatus': 204, 'rootLookupDeniedStatus': 403,
                         'valueSha256': infra.digest(self.value.encode()), 'version': 1, 'recovery': None}

    def target(self, generation):
        rest = generation == self.restore_id
        return {'generation': generation, 'member': generation + '-v2',
                'bundleSha256': ('1' if rest else '2') * 64, 'runtimeFingerprint': '3' * 64,
                'cid': ('4' if rest else '5') * 64, 'startSha256': '6' * 64,
                'webIPv4': '10.76.0.2' if rest else '10.75.0.2',
                'caSha256': infra.digest(self.ca), 'leafSha256': '7' * 64}

    def pin(self, filename, data):
        path = str(self.root / filename)
        raw = data if isinstance(data, bytes) else encode(data)
        self.files[path] = raw
        return {'path': path, 'sha256': infra.digest(raw)}

    def read(self, path, maximum):
        raw = self.files[str(path)]
        self.assertLessEqual(len(raw), maximum)
        return raw

    def request(self, phase, mutate_proof=lambda _: None, mutate_context=lambda _: None, mutate_oracle=lambda _: None):
        restore = phase == 'RESTORE'
        id = self.restore_id if restore else self.original_id
        proof = copy.deepcopy(self.original)
        ctx = {'recipe': infra.RECIPE, 'target': self.target(id),
               'ca': self.pin('openbao-inputs/ca.pem', self.ca),
               'scopedToken': self.pin('/mnt/media/p0-v3/release-generations/' + self.original_id +
                                       '/bao-custody/' + self.original_id + '/' + self.original_id +
                                       '-bao-infrastructure-token', self.token)}
        gate = {'mode': 'HOST_NATIVE', 'schemaVersion': 2, 'client': None, 'ingress': None,
                'sourceStopped': None, 'privateReadiness': None}
        oracle = None
        if restore:
            ctx['originalProof'] = self.pin('openbao-inputs/original-proof.json', self.original)
            ctx.update(sourceObservation=str(self.dispatch_source / 'native-result.json'),
                       sourceInvocation=str(self.dispatch_source / 'intent.json'))
            for field, name, key in (('sourceStopped', 'source-stopped', 'quiescenceSha256'),
                                     ('privateReadiness', 'private-readiness', 'readinessSha256')):
                relative = 'owner-proofs/' + name + '.json'
                pin = self.pin(relative, {'fixture': name})
                ctx[key] = pin['sha256']
                gate[field] = dict(pin, path=relative)
            proof.update(target=ctx['target'], phase=phase, bootInitialized=True, rootRevokeStatus=None,
                         recovery={k: 'b' * 64 for k in infra.RECOVERY})
            proof['recovery']['originalProofSha256'] = ctx['originalProof']['sha256']
            oracle = infra.oracle_from(self.original, encode(self.original))
            mutate_oracle(oracle)
        mutate_proof(proof)
        ctx['proof'] = self.pin('openbao-inputs/proof.json', proof)
        mutate_context(ctx)
        invocation = {'serviceId': 'openbao', 'surface': 'HEADLESS', 'variant': 'NATIVE', 'journey': 'workflow',
                      'requiredAssertions': sorted(infra.RESTORE if restore else infra.INSTALL),
                      'invocationId': 'case-22222222-2222-2222-2222-222222222222' if restore else
                                      'case-11111111-1111-1111-1111-111111111111',
                      'binding': {'phase': phase, 'generationId': id, 'trialId': 'offline', 'candidate': {'fixture': True}},
                      'contextSha256': self.pin('context.json', ctx)['sha256']}
        gate.update(invocationId=invocation['invocationId'], contextSha256=invocation['contextSha256'],
                    caseIntentSha256=self.pin('intent.json', invocation)['sha256'])
        self.pin('qualification-case-gate.json', gate)
        return {'schemaVersion': 1, 'invocation': invocation, 'context': ctx,
                'url': infra.ORIGIN, 'artifactDirectory': str(self.root), 'sourceOracle': oracle}

    def fake_api(self, target, ca):
        self.assertEqual(self.ca, ca)
        self.assertIn(target, [self.target(self.original_id), self.target(self.restore_id)])
        fixture = self

        class Bao:
            calls = fixture.calls

            def get(self, path, token=None, status=200):
                self.calls.append({'method': 'GET', 'path': path, 'status': status})
                if path == '/v1/sys/seal-status':
                    fixture.assertIsNone(token)
                    return fixture.live
                fixture.assertEqual(fixture.token[:-1].decode(), token)
                if path == '/v1/auth/token/lookup-self':
                    return {'data': fixture.token_info}
                if path == '/v1/sys/mounts':
                    fixture.assertEqual(403, status)
                    return None
                if path == infra.ENTRY:
                    return {'data': {'metadata': {'version': 1}, 'data': {'value': fixture.value}}}
                raise AssertionError('Unexpected path')

        return Bao()

    def execute(self, request):
        return infra.execute(request, self.fake_api, self.read)

    def test_both_phases_read_original_with_authenticated_denial_and_no_writes(self):
        for phase in ('INSTALL', 'RESTORE'):
            with self.subTest(phase=phase):
                self.calls.clear()
                checks, oracle, artifact = self.execute(self.request(phase))
                self.assertEqual(infra.oracle_from(self.original, encode(self.original)), oracle)
                self.assertEqual(infra.RESTORE if phase == 'RESTORE' else infra.INSTALL, checks.keys())
                self.assertTrue(all(checks.values()))
                self.assertIn({'method': 'GET', 'path': '/v1/sys/mounts', 'status': 403}, artifact['calls'])
                self.assertEqual({'GET'}, {c['method'] for c in artifact['calls']})
                self.assertNotIn(self.token[:-1].decode(), json.dumps(artifact))

    def test_requires_measured_threshold_root_retirement_and_owner_gate(self):
        for change in ({'rootRevokeStatus': None}, {'bootSealed': False}, {'sealedProgress': [True]}):
            with self.assertRaises(RuntimeError):
                self.execute(self.request('INSTALL', mutate_proof=lambda proof: proof.update(change)))
        req = self.request('RESTORE')
        self.pin('owner-proofs/source-stopped.json', {'unowned': True})
        with self.assertRaises(RuntimeError):
            self.execute(req)
        self.assertEqual([], self.calls)

    def test_wrong_target_wrong_provenance_or_wrong_credential_refused_before_connect(self):
        for field in ('webIPv4', 'cid'):
            with self.assertRaises(RuntimeError):
                self.execute(self.request('RESTORE', mutate_proof=lambda p: p['target'].update({field: self.original['target'][field]})))
        with self.assertRaises(RuntimeError):
            self.execute(self.request('RESTORE', mutate_oracle=lambda o: o.update(generationId=self.restore_id)))
        req = self.request('RESTORE')
        self.files[req['context']['scopedToken']['path']] = b'wrong-custody-reader\n'
        with self.assertRaises(RuntimeError):
            self.execute(req)
        self.assertEqual([], self.calls)

    def test_substituted_cluster_value_or_root_policy_never_pass(self):
        req = self.request('RESTORE')
        self.live['cluster_id'] = '98765432-1234-1234-1234-123456789abc'
        with self.assertRaises(RuntimeError):
            self.execute(req)
        self.live['cluster_id'] = self.cluster
        self.token_info['policies'] = ['root']
        with self.assertRaises(RuntimeError):
            self.execute(req)
        self.token_info['policies'] = [infra.POLICY]
        self.value = 'other-fixture-value'
        with self.assertRaises(RuntimeError):
            self.execute(req)

    def test_rejects_a_different_or_renewable_infrastructure_session(self):
        request = self.request('INSTALL')
        for field, forbidden in (('id', 'foreign-fixture-token'), ('type', 'batch'), ('renewable', True), ('ttl', 0)):
            with self.subTest(field=field), patch.dict(self.token_info, {field: forbidden}):
                self.calls.clear()
                with self.assertRaises(RuntimeError):
                    self.execute(request)
                self.assertNotIn(infra.ENTRY, [call['path'] for call in self.calls])

    def test_transport_refuses_wrong_peer_or_leaf_before_sending_scope(self):
        class MockConn:
            def __init__(self, host, port, **_kw):
                self.host = host
                self.port = port
                self.sock = self
                self.destination = None

            def getpeername(self):
                return peer, 8200

            def getpeercert(self, *, binary_form):
                self.assert_binary = binary_form
                return b'served-cert'

            def connect(self):
                self._create_connection((self.host, self.port), 12, None)

            def request(self, *_args, **_kw):
                raise AssertionError('No HTTP is allowed before matching both peer and certificate')

            def close(self):
                pass

        target = self.target(self.restore_id)
        for peer in (target['webIPv4'], self.original['target']['webIPv4']):
            with patch.object(infra.ssl, 'SSLContext'), patch.object(infra.http.client, 'HTTPSConnection', MockConn), \
                 patch.object(infra.socket, 'create_connection') as connect:
                selected = dict(target, leafSha256=infra.digest(b'served-cert')) if peer != target['webIPv4'] else target
                reader = infra.BaoReadback(selected, self.ca)
                with self.assertRaises(RuntimeError):
                    reader.get(infra.ENTRY, 'fixture-only-reader')
                connect.assert_called_once_with((target['webIPv4'], 8200), 12, None)

    def test_actual_qualified_runner_dispatches_and_seals_adapter_artifacts(self):
        source = Path(__file__).resolve().parent.parent / 'scripts/qualified-runner.py'
        spec = importlib.util.spec_from_file_location('qualified_runner', source)
        qualified = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(qualified)
        with tempfile.TemporaryDirectory() as tmp:
            for phase, generation in (('INSTALL', self.original_id), ('RESTORE', self.restore_id)):
                self.root = Path(tmp) / phase / self.root.name
                self.root.mkdir(mode=0o700, parents=True)
                request = self.request(phase)
                projected = ['intent.json', 'context.json', 'qualification-case-gate.json']
                if phase == 'RESTORE':
                    (self.root / 'owner-proofs').mkdir(mode=0o700)
                    projected.extend(('owner-proofs/source-stopped.json', 'owner-proofs/private-readiness.json'))
                for name in projected:
                    with os.fdopen(os.open(self.root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as handle:
                        handle.write(self.files[str(self.root / name)])
                adapter = Path(_SPEC.origin).resolve()
                env = {'P0V3_CASE_ARTIFACT_DIR': str(self.root), 'P0V3_CASE_CONTEXT': str(self.root / 'context.json'),
                       'P0V3_CASE_NATIVE_RESULT': str(self.root / 'native-result.json'), 'P0V3_CASE_GATE_REQUIRED': '1',
                       'P0V3_CASE_PHASE': phase, 'P0V3_CASE_GENERATION': generation,
                       'P0V3_CASE_URL': infra.ORIGIN, 'P0V3_CASE_ADAPTER': str(adapter),
                       'P0V3_CASE_ADAPTER_SHA256': infra.digest(adapter.read_bytes())}
                for label, key in (('INVOCATION_ID', 'invocationId'), ('ID', 'serviceId'), ('SURFACE', 'surface'),
                                   ('JOURNEY', 'journey'), ('VARIANT', 'variant')):
                    env['P0V3_CASE_' + label] = request['invocation'][key]

                def offline_subprocess(argv, **kwargs):
                    self.assertEqual(str(adapter), argv[0])
                    self.assertTrue(kwargs['check'])
                    with patch('sys.argv', argv):
                        runner.main()

                actual_execute = infra.execute
                with patch.object(qualified.subprocess, 'run', side_effect=offline_subprocess), \
                     patch.object(infra, 'execute', side_effect=lambda witness: actual_execute(witness, self.fake_api, self.read)):
                    qualified.run(env)
                result = qualified.load(self.root / 'native-result.json')
                self.assertTrue(all(result['assertions'].values()))
                self.assertEqual({'oracle.json', 'bao-native-attempt.json', 'bao-native-readback.json'}, result['artifacts'].keys())
                self.assertEqual(infra.oracle_from(self.original, encode(self.original)), qualified.load(self.root / 'oracle.json'))
                if phase == 'INSTALL':
                    self.dispatch_source = self.root

    def test_portable_launchers_read_exact_original_site_on_two_detached_layouts(self):
        source = Path(__file__).resolve().parent.parent / 'scripts/qualified-runner.py'
        spec = importlib.util.spec_from_file_location('qualified_runner', source)
        qualified = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(qualified)
        adapter = Path(_SPEC.origin).resolve()
        for label in ('cedar', 'birch'):
            with self.subTest(site=label), tempfile.TemporaryDirectory(prefix='p-') as temp:
                self.files.clear()
                self.calls.clear()
                base = Path(temp).resolve()
                domain = label + '.example.test'
                candidate = {'sitePolicySha256': 'a' * 64}
                witness = {'siteId': label, 'candidateSha256': 'b' * 64, 'suiteSha256': 'c' * 64,
                           'controllerSha256': 'd' * 64}

                for phase, generation in (('INSTALL', self.original_id), ('RESTORE', self.restore_id)):
                    evidence = base / 'releases' / generation / 'qualification-evidence'
                    evidence.mkdir(parents=True, mode=0o700)
                    runtime = base / 'r' / (generation + '-v2')
                    runtime.mkdir(parents=True, mode=0o700)
                    site_pin = base / 'sources' / generation / 'portable-site.json'
                    site_pin.parent.mkdir(parents=True, mode=0o700)
                    pin_bytes = encode(dict(witness, schemaVersion=1, generation=generation, privateDomain=domain,
                                            issuer='https://auth.' + domain + '/realms/p0v3',
                                            hosts={'apex': domain, 'auth': 'auth.' + domain},
                                            sitePolicySha256=candidate['sitePolicySha256'],
                                            controlSocket=str(runtime / 'owner.sock'), evidenceRoot=str(evidence)))
                    self.files[str(site_pin)] = pin_bytes
                    self.root = evidence / 'detached-case' / 'openbao--workflow--headless--native'
                    self.root.mkdir(mode=0o700, parents=True)
                    request = self.request(phase)
                    ctx, invocation = request['context'], request['invocation']
                    token_slot = base / 'releases' / self.original_id / 'bao-custody' / self.original_id / (
                        self.original_id + '-bao-infrastructure-token')
                    ctx.update(recipe=infra.PORTABLE_RECIPE, portableCaseUrl=infra.ORIGIN,
                               scopedToken=self.pin(token_slot, self.token))
                    invocation['binding'].update(candidate=candidate, portableSite=dict(
                        witness, pin={'path': str(site_pin), 'sha256': infra.digest(pin_bytes)}))
                    invocation.update(inventorySha256='1' * 64, manifestSha256='2' * 64, runnerSha256='3' * 64,
                                      contextSha256=self.pin('context.json', ctx)['sha256'])
                    gate = infra.load(self.files[str(self.root / 'qualification-case-gate.json')])
                    gate.update(contextSha256=invocation['contextSha256'],
                                caseIntentSha256=self.pin('intent.json', invocation)['sha256'])
                    self.pin('qualification-case-gate.json', gate)
                    for path, contents in self.files.items():
                        path = Path(path)
                        if path.is_relative_to(base) and not path.exists():
                            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as handle:
                                handle.write(contents)
                    env = {'P0V3_CASE_ARTIFACT_DIR': str(self.root), 'P0V3_CASE_CONTEXT': str(self.root / 'context.json'),
                           'P0V3_CASE_NATIVE_RESULT': str(self.root / 'native-result.json'), 'P0V3_CASE_GATE_REQUIRED': '1',
                           'P0V3_CASE_PHASE': phase, 'P0V3_CASE_GENERATION': generation, 'P0V3_CASE_ADAPTER': str(adapter),
                           'P0V3_CASE_ADAPTER_SHA256': infra.digest(adapter.read_bytes())}
                    for field, suffix in (('invocationId', 'INVOCATION_ID'), ('serviceId', 'ID'), ('surface', 'SURFACE'),
                                          ('journey', 'JOURNEY'), ('variant', 'VARIANT')):
                        env['P0V3_CASE_' + suffix] = invocation[field]

                    def adapter_cli(argv, **_kwargs):
                        with patch('sys.argv', argv):
                            runner.main()

                    execute = infra.execute
                    with patch.object(qualified.subprocess, 'run', side_effect=adapter_cli), \
                         patch.object(infra, 'execute', side_effect=lambda witness: execute(witness, self.fake_api)):
                        qualified.run(env)
                    self.assertEqual(infra.oracle_from(self.original, encode(self.original)),
                                     qualified.load(self.root / 'oracle.json'))
                    if phase == 'INSTALL':
                        self.dispatch_source = self.root
                        runtime.rmdir()  # Detached stopped source has no live runtime directory.
                        original_pin = site_pin
                    else:
                        self.calls.clear()
                        raw = original_pin.read_bytes()
                        original_pin.write_bytes(b'{"foreign":"unbound"}')
                        with self.assertRaises(ValueError):
                            infra.execute(request, self.fake_api)
                        substituted = infra.load(raw)
                        substituted.update(privateDomain='foreign.example.test',
                                           issuer='https://auth.foreign.example.test/realms/p0v3',
                                           hosts={'apex': 'foreign.example.test', 'auth': 'auth.foreign.example.test'})
                        replacement = encode(substituted)
                        original_pin.write_bytes(replacement)
                        original_intent = self.dispatch_source / 'intent.json'
                        record = qualified.load(original_intent)
                        record['binding']['portableSite']['pin']['sha256'] = infra.digest(replacement)
                        original_intent.write_bytes(encode(record))
                        with self.assertRaises(RuntimeError):
                            infra.execute(request, self.fake_api)
                        self.assertEqual([], self.calls)

    def test_cli_refuses_replay_even_when_first_attempt_lacked_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / 'adapter-request.json'
            result = root / 'adapter-result.json'
            with os.fdopen(os.open(req, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as handle:
                handle.write(encode({'invocation': {'invocationId': 'fixture-only'}, 'artifactDirectory': str(root)}))
            with patch('sys.argv', ['openbao-native.py', '--request', str(req), '--result', str(result)]), \
                 patch('sys.stderr', new_callable=io.StringIO), patch.object(infra, 'execute', side_effect=RuntimeError) as execute:
                for _ in range(2):
                    with self.assertRaises(SystemExit):
                        runner.main()
                self.assertEqual(1, execute.call_count)
                self.assertFalse(result.exists())
                self.assertTrue((root / 'bao-native-attempt.json').is_file())


if __name__ == '__main__':
    unittest.main()
