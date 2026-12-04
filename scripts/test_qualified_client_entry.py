"""Source-only bounded client-policy tests. Never execute in implementation run."""
import importlib.util
import json
import ssl
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('qualified_client_entry',
    Path(__file__).resolve().parents[1] / 'src/main/resources/runtime/qualified-client-entry.py')
client = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(client)


class QualifiedClientEntrypointSourceTests(unittest.TestCase):
    def test_private_native_never_starts_a_second_runner_and_denial_is_probe_only(self):
        for service in ('opensearch', 'crowdsec', 'alloy', 'loki', 'onlyoffice', 'node-exporter'):
            self.assertFalse(client.allowed_qualified_client(
                {'serviceId': service, 'surface': 'HEADLESS', 'variant': 'NATIVE'}, 'NORMAL'))
        self.assertTrue(client.allowed_qualified_client(
            {'serviceId': 'alloy', 'surface': 'HEADLESS', 'variant': 'NATIVE'}, 'NATIVE_NETWORK_DENIAL'))
        self.assertFalse(client.allowed_qualified_client(
            {'serviceId': 'opensearch', 'surface': 'HEADLESS', 'variant': 'NATIVE'}, 'NATIVE_NETWORK_DENIAL'))
        for service in ('mastodon', 'sogo', 'seafile', 'homeassistant', 'jellyfin',
                        'qbittorrent', 'searxng', 'grafana', 'prometheus', 'alertmanager'):
            with self.subTest(public_native=service):
                self.assertTrue(client.allowed_qualified_client(
                    {'serviceId': service, 'surface': 'HEADLESS', 'variant': 'NATIVE'}, 'NORMAL'))
                self.assertFalse(client.allowed_qualified_client(
                    {'serviceId': service, 'surface': 'HEADLESS', 'variant': 'NATIVE'}, 'NATIVE_NETWORK_DENIAL'))
        self.assertFalse(client.allowed_qualified_client(
            {'serviceId': 'loki', 'surface': 'HEADLESS', 'variant': 'NATIVE'}, 'NORMAL'))
        self.assertTrue(client.allowed_qualified_client(
            {'serviceId': 'loki', 'surface': 'HEADLESS', 'variant': 'NATIVE'}, 'NATIVE_NETWORK_DENIAL'))

    def test_unknown_surfaces_and_variants_refused_in_both_modes(self):
        for mode in ('NORMAL', 'NATIVE_NETWORK_DENIAL'):
            for service in ('alloy', 'seafile'):
                for surface, variant in [('OTHER', 'NATIVE'), ('HEADLESS', 'OTHER')]:
                    self.assertFalse(client.allowed_qualified_client(
                        dict(serviceId=service, surface=surface, variant=variant), mode))

    def test_scoped_ca_adoption_reads_back_the_selected_roots_only(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(client, 'CASE', Path(temporary)):
            certs = []
            for name in ('one', 'two'):
                certs.append(subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec',
                    '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', '/dev/null',
                    '-days', '1', '-subj', '/CN=' + name, '-addext', 'basicConstraints=critical,CA:TRUE'],
                    check=True, capture_output=True).stdout)
            bundle = b''.join(certs)
            expected = sorted(client.digest(ssl.PEM_cert_to_DER_cert(cert.decode())) for cert in certs)
            env = {'P0V3_CLIENT_CERTIFICATE_SHA256': client.digest(bundle),
                   'P0V3_CLIENT_LEAF_SHA256': 'a' * 64}
            intent = {'invocationId': 'unit-native'}
            with patch.object(client, 'private', return_value=certs[0]), self.assertRaises(ValueError):
                client.ca_adoption(intent, env)
            self.assertFalse((client.CASE / 'client-ca-adoption.json').exists())
            with patch.object(client, 'private', return_value=bundle):
                self.assertEqual(client.ca_adoption(intent, env)['SSL_CERT_FILE'], '/run/secrets/source-ca.pem')
            self.assertEqual(client.load(client.CASE / 'client-ca-adoption.json')['trustedDerSha256'], expected)

    def test_selected_native_gate_requires_exact_owner_proof_before_runner(self):
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(client, 'CASE', Path(temporary)), \
                patch.object(client, 'client_netns_inode', return_value=734):
            def sealed(name, value):
                data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
                path = client.CASE / name
                path.write_bytes(data)
                path.chmod(0o600)
                return client.digest(data)

            env = {'P0V3_CLIENT_REQUEST_SHA256': 'f' * 64,
                   'P0V3_CLIENT_CADDY_IP': '10.42.0.2'}
            sealed('context.json', {'bundleSha256': 'b' * 64,
                                    'manifest': {'sha256': 'c' * 64},
                                    'sourceStoppedProofSha256': 'd' * 64})
            sealed('qualification-client-native.json', {
                'containerId': 'a' * 64, 'netnsInode': 734})
            policy = {'invocationId': 'qc-0123456789ab',
                      'generationId': 'q-0123456789ab', 'containerId': 'a' * 64,
                      'containerNetnsInode': 734, 'caddyClientIp': '10.42.0.2'}
            policy_sha = sealed('qualification-client-policy.json', policy)
            base_gate = {'invocationId': policy['invocationId'],
                         'requestSha256': env['P0V3_CLIENT_REQUEST_SHA256'],
                         'nativeContainerId': policy['containerId'],
                         'policySha256': policy_sha}
            for service, surface, variant, phase in (
                    ('sogo', 'HEADLESS', 'NATIVE', 'INSTALL'),
                    ('sogo', 'HEADLESS', 'NATIVE', 'RESTORE')):
                with self.subTest(service=service, surface=surface, phase=phase):
                    intent = {'serviceId': service, 'surface': surface, 'variant': variant,
                              'invocationId': policy['invocationId'],
                              'binding': {'generationId': policy['generationId'], 'phase': phase}}
                    proof = {'generationId': policy['generationId'], 'bundleSha256': 'b' * 64,
                             'manifestSha256': 'c' * 64, 'processes': {},
                             'client': {'Id': 'a' * 64,
                                        'Name': '/p0v3-qc-q-0123456789ab-qc-0123456789ab',
                                        'State': {'Running': True}, 'netnsInode': 734},
                             'caddyClientIp': '10.42.0.2'}
                    proof['clientNetworkInternal'] = True
                    if phase == 'RESTORE':
                        proof['sourceStoppedProofSha256'] = 'd' * 64

                    def offer(observation=proof, gate=None):
                        selected = dict(base_gate)
                        selected['selectedNativeObservationSha256'] = sealed(
                            'selected-native-observation.json', observation)
                        if gate is not None:
                            selected.update(gate)
                        sealed('qualification-client-gate.json', selected)
                        return client.wait_gate(intent, env)

                    self.assertEqual(offer()['selectedNativeObservationSha256'],
                                     client.digest((client.CASE / 'selected-native-observation.json').read_bytes()))
                    for altered_gate in ({'selectedNativeObservationSha256': 'e' * 64},
                                         {'nativeContainerId': 'e' * 64},
                                         {'foreignField': 'e' * 64}):
                        with self.assertRaises(ValueError):
                            offer(gate=altered_gate)
                    missing = dict(base_gate)
                    sealed('qualification-client-gate.json', missing)
                    with self.assertRaises(ValueError):
                        client.wait_gate(intent, env)
                    for changed in ({'generationId': 'q-foreign'},
                                    {'manifestSha256': 'e' * 64},
                                    {'caddyClientIp': '10.42.0.3'},
                                    {'client': dict(proof['client'], netnsInode=735)},
                                    {'client': dict(proof['client'], Id='e' * 64)},
                                    {'client': dict(proof['client'], Name='/foreign')},
                                    {'clientNetworkInternal': False}, {'unexpectedField': True}):
                        with self.assertRaises(ValueError):
                            offer(dict(proof, **changed))
                    sealed('qualification-client-gate.json', dict(base_gate,
                        selectedNativeObservationSha256='e' * 64))
                    with self.assertRaises(ValueError):
                        client.wait_gate(intent, env)

            intent = {'serviceId': 'mailserver', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                      'invocationId': policy['invocationId'],
                      'binding': {'generationId': policy['generationId'], 'phase': 'INSTALL'}}
            sealed('qualification-client-gate.json', dict(base_gate, selectedNativeObservationSha256='e' * 64))
            with self.assertRaises(ValueError):
                client.wait_gate(intent, env)

    def test_seafile_tool_requires_reviewed_root_owned_immutable_bounded_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'seaf-cli'
            source.write_bytes(b'original owned Seafile tool bytes')
            digest = client.digest(source.read_bytes())
            # A writable acceptance file is NOT an immutable original image tool.
            source.chmod(0o666)
            with self.assertRaises(ValueError):
                client._producer_file(source, digest, 1024)
            with self.assertRaises(ValueError):
                client._producer_file(source, digest, source.stat().st_size - 1)
            with self.assertRaises(ValueError):
                client._producer_file(source, '0' * 64, 1024)
            shadow = Path(temporary) / 'symlink'
            shadow.symlink_to(source)
            with self.assertRaises(ValueError):
                client._producer_file(shadow, digest, 1024)

    def test_seafile_unreviewed_gate_cannot_mint_fake_native_receipt(self):
        invocation = {'serviceId': 'seafile', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                      'binding': {'generationId': 'q-0123456789ab'}}
        gate = {'generationId': 'q-0123456789ab', 'originalHost': 'foreign.datamancy.net',
                'caseIntentSha256': 'f' * 64}
        with self.assertRaises((ValueError, KeyError, FileNotFoundError)):
            client.seafile_official_tools(invocation, gate, {
                'P0V3_CLIENT_CERTIFICATE_SHA256': 'a' * 64,
                'P0V3_CLIENT_LEAF_SHA256': 'b' * 64}, '10.42.0.2')


if __name__ == '__main__':
    unittest.main()
