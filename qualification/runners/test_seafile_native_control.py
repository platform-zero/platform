"""Source-only C1 -> native Seafile context admission regressions; no guest or network.

The signed original case supplies endpoint/sync pins, C1 adds its selected graph,
credentials and singleton files-native API authority, and RESTORE adds held-source
proofs. Reaching the mocked native QClient gate is NOT a successful journey.
"""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SOURCE = Path(__file__).with_name('seafile-native.py')
spec = importlib.util.spec_from_file_location('seafile_native_context_control', SOURCE)
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


class SelectedNativeApiContextTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='seafile-native-context-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)

    def case(self, phase='INSTALL'):
        generation = 'q-012345abcdef'
        bundle = 'a' * 64
        context = {
            # Selected original map + C1 native credentials and issuer readback.
            'endpoint': 'https://files.datamancy.net',
            'caFile': '/run/secrets/source-ca.pem',
            'caSha256': 'b' * 64,
            'bundleSha256': bundle,
            'credentialsFile': '/case/owner-proofs/seafile-credentials.json',
            'syncCliFile': '/opt/qualified-tools/seafile-v9.0.15/app/seaf-cli',
            'syncDaemonFile': '/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon',
            'syncDaemonSha256': 'c' * 64,
            'syncSearpcModuleSha256': 'd' * 64,
            'syncOwnerUsername': 'owner@localhost.invalid',
            'qualifiedClientCaddyIp': '10.203.0.5',
            'sourceLeafSha256': 'e' * 64,
            # C1's selected canonical r9 graph, not an alternative recipe.
            'canonicalRecipe': 'canonical-shared-core-v3',
            'selectedR9Graph': {'indexSha256': 'f' * 64, 'manifestSha256': '0' * 64},
            'manifest': {'path': '/case/selected-manifest.json', 'sha256': '1' * 64,
                         'runtimeFingerprint': '2' * 64},
            # C1 QualificationOfficeCaseInputs.nativeApi + case projection.
            'nativeApi': {'originalHost': 'files-native.datamancy.net', 'port': 443,
                          'address': '10.203.0.5',
                          'caFile': '/case/owner-proofs/files-native-api-ca.pem',
                          'caSha256': '3' * 64, 'leafSha256': '4' * 64,
                          'generationId': generation, 'bundleSha256': bundle},
        }
        if phase == 'RESTORE':
            isolation = '5' * 64
            context.update({
                'bridge': {'originalHost': 'files.datamancy.net', 'port': 443,
                           'address': '10.203.0.5', 'isolationProofSha256': isolation},
                'targetIsolationProofSha256': isolation,
                'restoreStartupReceiptFile': '/case/restore-startup-receipt.json',
                'restoreStartupReceiptSha256': '6' * 64,
                'sourceOracleFile': '/case/source-oracle.json',
                'sourceOracleFileSha256': '7' * 64,
                'effectiveCredentialRevisionHeadSha256': '8' * 64,
                'originalSourceManifestFile': '/case/original-source-manifest.json',
                'sourceBundleSha256': '9' * 64,
                'sourceObservation': '/case/source-observation.json',
                'sourceInvocation': '/case/source-intent.json',
            })
            context['nativeApi']['isolationProofSha256'] = isolation
        return {'schemaVersion': 1, 'artifactDirectory': str(self.root),
                'url': context['endpoint'], 'context': context, 'sourceOracle': None,
                'invocation': {'invocationId': 'case-01234567-89ab-cdef-0123-456789abcdef',
                               'serviceId': 'seafile', 'surface': 'HEADLESS',
                               'variant': 'NATIVE', 'journey': 'workflow',
                               'binding': {'phase': phase, 'generationId': generation},
                               'requiredAssertions': ['file-bytes']}}

    def reaches_admission_without_effect(self, request):
        # The gate is immediately after source-only context checks; a sentinel
        # aborts before credentials, intent, client construction or network I/O.
        with mock.patch.object(native, 'admitted_native_client',
                               side_effect=RuntimeError('gate reached')) as gate:
            with self.assertRaisesRegex(RuntimeError, 'gate reached'):
                native.run(request, self.root / 'native-result.json')
            gate.assert_called_once_with(request)
        self.assertFalse((self.root / 'files-intent.json').exists())
        self.assertFalse((self.root / 'native-result.json').exists())

    def rejected_before_admission(self, request):
        with mock.patch.object(native, 'admitted_native_client') as gate:
            with self.assertRaises(native.Refusal):
                native.run(request, self.root / 'native-result.json')
            gate.assert_not_called()
        self.assertFalse((self.root / 'files-intent.json').exists())

    def test_selected_install_and_restore_api_reach_only_native_gate(self):
        for phase in ('INSTALL', 'RESTORE'):
            with self.subTest(phase=phase):
                self.reaches_admission_without_effect(self.case(phase))

    def test_unknown_top_level_or_native_api_keys_and_missing_api_fail_closed(self):
        for change in ('missing', 'excess-top-level', 'excess-api'):
            with self.subTest(change=change):
                request = self.case()
                if change == 'missing':
                    del request['context']['nativeApi']
                elif change == 'excess-top-level':
                    request['context']['unsealedEndpoint'] = 'https://foreign.invalid/'
                else:
                    request['context']['nativeApi']['unsealedEndpoint'] = 'https://foreign.invalid/'
                self.rejected_before_admission(request)

    def test_foreign_host_ca_address_generation_and_bundle_fail_closed(self):
        for key, value in (
            ('originalHost', 'foreign.invalid'), ('port', 8443),
            # Python may classify TEST-NET as is_private, but C1 admits only
            # site-local graph ingress-control (RFC1918), never documentation IPs.
            ('address', '203.0.113.10'), ('address', '8.8.8.8'),
            ('address', '127.0.0.1'), ('address', '169.254.1.2'),
            ('address', 'not-an-ip'),
            ('caFile', '/case/owner-proofs/foreign.pem'),
            ('caSha256', 'not-a-digest'), ('leafSha256', 'not-a-digest'),
            ('generationId', 'q-fedcba987654'), ('bundleSha256', 'f' * 64),
        ):
            with self.subTest(key=key, value=value):
                request = self.case()
                request['context']['nativeApi'][key] = value
                self.rejected_before_admission(request)

    def test_restore_api_requires_current_isolation_and_exact_shape(self):
        for change in ('missing', 'foreign'):
            with self.subTest(change=change):
                request = self.case('RESTORE')
                api = request['context']['nativeApi']
                if change == 'missing':
                    del api['isolationProofSha256']
                else:
                    api['isolationProofSha256'] = 'f' * 64
                self.rejected_before_admission(request)


if __name__ == '__main__':
    unittest.main()
