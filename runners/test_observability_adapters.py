"""Synthetic failure/uncertainty unit tests; not live observability qualification."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # Fixed local source-only adapter closure; no product discovery.


def load(script):
    spec = importlib.util.spec_from_file_location('a11_' + script.replace('-', '_'), HERE / script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ObservabilityAdapterSourceTest(unittest.TestCase):
    def test_alert_legacy_transient_or_missing_original_install_proof_cannot_qualify_restore(self):
        alert = load('alertmanager-native.py')
        config = 'route:\n  receiver: private-inert\nreceivers:\n  - name: private-inert\n'
        import hashlib
        from datetime import datetime, timedelta, timezone
        labels = {'alertname': 'P0SyntheticAcceptance', 'scope': 'synthetic-only', 'case': 'f' * 16}
        now = datetime.now(timezone.utc)
        oracle = {'kind': 'alertmanager-original-synthetic', 'sourceGenerationId': 'q-' + 'a' * 12,
                  'labels': labels, 'fingerprint': 'a' * 16,
                  'configSha256': hashlib.sha256(config.encode()).hexdigest(),
                  'startedAt': now.isoformat(), 'resolvedAt': now.isoformat(),
                  'receiver': 'private-inert'}
        class Native:
            def __init__(self): self.methods = []
            def request(self, service, op, method, path, body=None, unauthorized=False):
                self.methods.append(method)
                if method != 'GET': raise AssertionError('RESTORE must not replay an original alert POST')
                if op == 'private-config': return 200, {'config': {'original': config}}
                raise AssertionError('Unproved original alert reached a target-native readback')
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder); directory.chmod(0o700)
            request = {'schemaVersion': 1, 'artifactDirectory': str(directory), 'sourceOracle': oracle,
                       'context': {'bootstrapReplayed': False, 'targetIsolationProofSha256': 'a' * 64},
                       'invocation': {'serviceId': 'alertmanager', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                           'invocationId': 'alertmanager-original', 'binding': {'phase': 'RESTORE',
                               'generationId': 'q-' + 'b' * 12},
                           'requiredAssertions': ['alert-delivery', 'alert-resolution',
                               'original-alert-delivery-proof', 'original-alert-resolution-proof',
                               'durable-silence-readback', 'authorization-denial',
                               'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed']}}
            native = Native()
            with self.assertRaises(ValueError): alert.workflow(request, native)
            self.assertEqual(native.methods, ['GET'])
            request['sourceOracle'] = dict(oracle, kind='alertmanager-original-durable-silence',
                silenceId='12345678-1234-1234-1234-123456789abc',
                silenceStartedAt=now.isoformat(),
                silenceEndsAt=(now + timedelta(days=30)).isoformat(),
                silenceCreatedBy='p0v3-qualification',
                silenceComment='Original private synthetic-only qualification ' + 'f' * 16,
                silenceMatchers=[{'name':'case','value':'f' * 16,'isRegex':False,'isEqual':True}])
            with self.assertRaises((KeyError, ValueError)):
                alert.workflow(request, Native())

    def test_alloy_lost_post_ack_is_not_replayed_and_keeps_attempted_intent(self):
        alloy = load('alloy-native.py')
        class LostAck:
            calls = 0
            def request(self, service, op, method, path, body=None, unauthorized=False):
                self.calls += 1
                if method == 'POST':
                    raise TimeoutError('intent exists, observed response uncertain')
                raise AssertionError('No GET must follow lost POST ACK')
        with tempfile.TemporaryDirectory() as folder:
            request = {'schemaVersion': 1, 'artifactDirectory': folder, 'sourceOracle': None,
                       'context': {}, 'invocation': {'serviceId': 'alloy', 'surface': 'HEADLESS',
                           'variant': 'NATIVE', 'invocationId': 'alloy-original',
                           'binding': {'phase': 'INSTALL', 'generationId': 'q-' + 'a' * 12},
                           'requiredAssertions': ['authorization-denial', 'foreign-source-denial', 'owned-log-forwarding']}}
            client = LostAck()
            with self.assertRaises(TimeoutError): alloy.workflow(request, client)
            self.assertEqual(client.calls, 1)
            self.assertTrue((Path(folder) / 'alloy-source-log.intent.json').exists())
            with self.assertRaises(FileExistsError): alloy.workflow(request, LostAck())

    def test_node_rejects_missing_original_pki_without_native_scrape(self):
        node = load('node-exporter-native.py')
        class NoSocket:
            def request(self, *args, **kwargs):
                raise AssertionError('Foreign original TLS inputs must fail before native request')
        oracle = {'kind': 'node-exporter-original', 'sourceGenerationId': 'q-' + 'a' * 12,
                  'metric': 'p0v3_synthetic_probe', 'fixtureValue': 42,
                  'sampleSha256': 'a' * 64, 'caSha256': 'b' * 64,
                  'serverLeafSha256': 'c' * 64, 'clientCertSha256': 'd' * 64,
                  'clientKeySha256': 'e' * 64, 'targetProcessId': 'node'}
        request = {'schemaVersion': 1, 'sourceOracle': oracle, 'artifactDirectory': '/abs/foreign',
                   'context': {'nodeTls': {'caFile': '/abs/ca', 'caSha256': 'b' * 64}},
                   'invocation': {'serviceId': 'node-exporter', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                       'binding': {'phase': 'RESTORE', 'generationId': 'q-' + 'f' * 12},
                       'requiredAssertions': ['authenticated-scrape', 'authorization-denial', 'host-collector-denial',
                           'synthetic-metrics', 'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed']}}
        with self.assertRaises((KeyError, ValueError)): node.workflow(request, NoSocket())

    def test_public_browser_cannot_smuggle_post_intent_gate_sha_into_immutable_context(self):
        browser = load('prometheus-browser.py')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); root.chmod(0o700)
            binary = root / 'chromium-unit-only'; binary.write_bytes(b'unit-only-not-an-official-browser')
            import hashlib
            request = {'schemaVersion': 1, 'url': 'https://metrics.datamancy.net/',
                       'artifactDirectory': str(root), 'sourceOracle': None,
                       'invocation': {'serviceId': 'prometheus', 'surface': 'WEB',
                           'variant': 'BROWSER', 'journey': 'workflow', 'invocationId': 'browser-case',
                           'binding': {'phase': 'INSTALL', 'generationId': 'q-' + 'a' * 12},
                           'requiredAssertions': ['browser-workflow', 'browser-authorization-denial']},
                       'context': {'originalOrigin': 'https://metrics.datamancy.net/',
                           'browserExecutable': str(binary), 'browserSha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                           'qualifiedClientGateSha256': 'a' * 64}}
            with self.assertRaises(ValueError):
                browser.prepare(request, 'prometheus', 'metrics.datamancy.net')

    def test_grafana_browser_foreign_host_and_native_client_fake_claim_fail_closed(self):
        browser = load('grafana-browser.py')
        native = load('observability_native.py')
        with self.assertRaises((ValueError, KeyError)):
            browser.execute({'schemaVersion': 1, 'invocation': {'serviceId': 'grafana',
                'surface': 'WEB', 'variant': 'BROWSER', 'binding': {'phase': 'INSTALL'}},
                'context': {'origin': 'https://foreign.invalid/'}, 'url': 'https://foreign.invalid/'},
                browser_factory=lambda: (_ for _ in ()).throw(AssertionError('No browser for foreign origin')))
        # A missing foreign case directory is refused before reading context or any socket.
        with self.assertRaises(FileNotFoundError):
            native.NativeQualificationTransport({'schemaVersion': 1, 'artifactDirectory': '/abs/foreign',
                'context': {}, 'invocation': {'serviceId': 'grafana', 'surface': 'HEADLESS',
                    'variant': 'NATIVE', 'binding': {'phase': 'RESTORE', 'generationId': 'q-' + 'a' * 12},
                    'invocationId': 'grafana-original'}})


if __name__ == '__main__':
    unittest.main()
