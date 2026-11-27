"""Source-only bounded client-policy tests. Never execute in implementation run."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('qualified_client_entry',
    Path(__file__).resolve().parents[1] / 'src/main/resources/runtime/qualified-client-entry.py')
client = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(client)


def generated_config(api):
    # Same role-neutral fields as the reviewed avdmanager output; role is in the index.
    return (f'avd.id=<build>\navd.name=<build>\ndisk.dataPartition.path=<temp>\n'
            f'abi.type=x86_64\ntag.id=google_apis\nimage.sysdir.1='
            f'system-images/android-{api}/google_apis/x86_64/\n').encode()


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
        self.assertTrue(client.allowed_qualified_client(
            {'serviceId': 'element', 'surface': 'ANDROID', 'variant': 'API34'}, 'NORMAL'))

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
                    ('sogo', 'WEB', 'BROWSER', 'RESTORE'),
                    ('element', 'WEB', 'BROWSER', 'INSTALL'),
                    ('synapse', 'WEB', 'BROWSER', 'RESTORE'),
                    ('matrix-authentication-service', 'WEB', 'BROWSER', 'INSTALL'),
                    ('livekit', 'WEB', 'BROWSER', 'INSTALL')):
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
                    if service == 'sogo':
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
                                    {'clientNetworkInternal': False} if service == 'sogo' else
                                    {'unexpectedField': True}):
                        with self.assertRaises(ValueError):
                            offer(dict(proof, **changed))
                    sealed('qualification-client-gate.json', dict(base_gate,
                        selectedNativeObservationSha256='e' * 64))
                    with self.assertRaises(ValueError):
                        client.wait_gate(intent, env)

            # Do not widen the base-only gate of ordinary, Android or Seafile WEB cases.
            for service, surface, variant in (('mailserver', 'HEADLESS', 'NATIVE'),
                                              ('sogo', 'ANDROID', 'API34'),
                                              ('element', 'ANDROID', 'API34'),
                                              ('seafile', 'WEB', 'BROWSER')):
                intent = {'serviceId': service, 'surface': surface, 'variant': variant,
                          'invocationId': policy['invocationId'],
                          'binding': {'generationId': policy['generationId'], 'phase': 'INSTALL'}}
                sealed('qualification-client-gate.json', dict(base_gate,
                    selectedNativeObservationSha256='e' * 64))
                with self.subTest(base_only=service, surface=surface), self.assertRaises(ValueError):
                    client.wait_gate(intent, env)

    def test_android_avds_copy_only_pinned_clean_roles_to_new_private_case(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case = root / 'case'; case.mkdir(mode=0o700)
            image = root / 'image'; image.mkdir(mode=0o700)
            record = root / 'record'; record.mkdir(mode=0o700)
            manifest = record / 'base-source-manifest.json'
            rows = []
            for api in ('34', '36'):
                for role in ('', '-reader'):
                    avd = f'p0v3-api{api}{role}'
                    files = {
                        f'{avd}.ini': ('avd.ini.encoding=UTF-8\n'
                            f'path=/opt/android-avd/{avd}.avd\n'
                            f'path.rel=avd/{avd}.avd\ntarget=android-{api}\n').encode(),
                        f'{avd}.avd/config.ini': generated_config(api),
                    }
                    for name, contents in files.items():
                        source = image / name
                        source.parent.mkdir(mode=0o700, exist_ok=True)
                        source.write_bytes(contents)
                        source.chmod(0o644)
                        rows.append({'imagePath': '/opt/android-avd/' + name,
                            'sourcePath': 'assets/android-avd/' + name,
                            'sha256': client.digest(contents), 'size': len(contents),
                            'sourceUri': 'https://dl.google.com/android/repository/source.zip',
                            'sourceSha256': 'a' * 64, 'origin': 'first-party-derived'})
            manifest.write_text(json.dumps({'schemaVersion': 1, 'assets': rows}))
            manifest.chmod(0o644)
            owner = os.getuid()
            with patch.object(client, 'CASE', case):
                selected = ('p0v3-api34', 'p0v3-api34-reader')
                staged = client.stage_official_avds('34', selected, image, manifest, owner)
                self.assertEqual(staged, case / 'android-avd')
                self.assertEqual(staged.stat().st_mode & 0o777, 0o700)
                self.assertFalse((staged / 'p0v3-api36.ini').exists())
                for avd in selected:
                    self.assertEqual((staged / (avd + '.ini')).stat().st_mode & 0o777, 0o600)
                    self.assertIn('path=' + str(staged / (avd + '.avd')),
                                  (staged / (avd + '.ini')).read_text())
                    self.assertNotIn('path.rel=', (staged / (avd + '.ini')).read_text())
                    self.assertEqual((staged / (avd + '.avd/config.ini')).read_bytes(),
                                     generated_config('34'))
                self.assertIn('path=/opt/android-avd/', (image / 'p0v3-api34.ini').read_text())
                with self.assertRaises((ValueError, FileExistsError)):
                    client.stage_official_avds('34', selected, image, manifest, owner)

    def test_android_avd_refuses_wrong_index_or_symlink_before_creating_case_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case = root / 'case'; case.mkdir(mode=0o700)
            image = root / 'image'; image.mkdir(mode=0o700)
            record = root / 'record'; record.mkdir(mode=0o700)
            manifest = record / 'base-source-manifest.json'
            rows = []
            for api in ('34', '36'):
                for role in ('', '-reader'):
                    avd = f'p0v3-api{api}{role}'
                    for name, contents in (
                            (f'{avd}.ini', (f'avd.ini.encoding=UTF-8\n'
                                f'path=/opt/android-avd/{avd}.avd\ntarget=android-{api}\n').encode()),
                            (f'{avd}.avd/config.ini', generated_config(api))):
                        source = image / name
                        source.parent.mkdir(mode=0o700, exist_ok=True)
                        source.write_bytes(contents)
                        source.chmod(0o644)
                        rows.append({'imagePath': '/opt/android-avd/' + name,
                            'sourcePath': 'assets/android-avd/' + name,
                            'sha256': client.digest(contents), 'size': len(contents),
                            'sourceUri': 'https://example.invalid/source',
                            'sourceSha256': 'a' * 64, 'origin': 'first-party-derived'})
            manifest.write_text(json.dumps({'schemaVersion': 1, 'assets': rows}))
            manifest.chmod(0o644)
            with patch.object(client, 'CASE', case):
                selected = ('p0v3-api34',)
                def replace_pinned(relative, data):
                    source = image / relative
                    source.write_bytes(data)
                    source.chmod(0o644)
                    image_path = '/opt/android-avd/' + relative
                    row = next((row for row in rows if row['imagePath'] == image_path), None)
                    if row is None:
                        row = dict(rows[0], imagePath=image_path,
                                   sourcePath='assets/android-avd/' + relative)
                        rows.append(row)
                    row.update(sha256=client.digest(data), size=len(data))
                    manifest.write_text(json.dumps({'schemaVersion': 1, 'assets': rows}))

                config = 'p0v3-api34.avd/config.ini'
                for changed in (generated_config('34').replace(b'avd.id=<build>', b'avd.id=p0v3-api36'),
                                generated_config('34') + b'AvdId=p0v3-api34\n',
                                generated_config('36')):
                    replace_pinned(config, changed)
                    with self.assertRaisesRegex(ValueError, 'foreign AVD system image selection'):
                        client.stage_official_avds('34', selected, image, manifest, os.getuid())
                    self.assertFalse((case / 'android-avd').exists())
                replace_pinned(config, generated_config('34'))
                extra = 'p0v3-api34.avd/hardware-qemu.ini'
                replace_pinned(extra, b'hw.ramSize=1024\n')
                with self.assertRaisesRegex(ValueError, 'AVD template contains runtime data'):
                    client.stage_official_avds('34', selected, image, manifest, os.getuid())
                self.assertFalse((case / 'android-avd').exists())
                (image / extra).unlink()
                rows.pop()
                manifest.write_text(json.dumps({'schemaVersion': 1, 'assets': rows}))

                index = image / 'p0v3-api34.ini'
                index.write_text(index.read_text().replace('p0v3-api34.avd', 'p0v3-api36.avd'))
                with self.assertRaises(ValueError):
                    client.stage_official_avds('34', selected, image, manifest, os.getuid())
                self.assertFalse((case / 'android-avd').exists())
                index.unlink()
                index.symlink_to(image / 'p0v3-api36.ini')
                with self.assertRaises(ValueError):
                    client.stage_official_avds('34', selected, image, manifest, os.getuid())
                self.assertFalse((case / 'android-avd').exists())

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

    def test_seafile_browser_and_android_do_not_require_seaf_cli_tool_closure(self):
        for surface, variant in (('WEB', 'BROWSER'), ('ANDROID', 'API34'), ('ANDROID', 'API36')):
            with self.subTest(surface=surface, variant=variant):
                client.seafile_official_tools({'serviceId': 'seafile', 'surface': surface,
                    'variant': variant}, {}, {}, '10.42.0.2')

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
