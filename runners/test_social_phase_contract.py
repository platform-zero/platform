"""Source-only fault checks; no native product, container, API, browser or ADB effects."""
import importlib.util
import ast
import base64
import json
from pathlib import Path
import unittest
from unittest.mock import patch, Mock


RUNNERS = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location('social_' + name.replace('-', '_'), RUNNERS / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MastodonR9SourceContract(unittest.TestCase):
    def test_old_v2_manifest_refused_inside_selected_qclient_before_http(self):
        social = load('social_phase_client.py')
        manifest = {'name': 'q-123456789abc-canonical-release-v2', 'store': 'CANONICAL_V2',
                    'fragmentBinding': {'recipe': 'canonical-release-v2', 'phase': 'INSTALL',
                                        'resources': {}}, 'processes': []}
        gate = {'invocationId': 'case-original', 'nativeContainerId': 'a' * 64,
                'requestSha256': 'b' * 64, 'policySha256': 'c' * 64}
        gate_raw = json.dumps(gate).encode()
        ca = b'private selected CA'
        invocation = {'invocationId': 'case-original', 'journey': 'workflow',
                      'surface': 'HEADLESS', 'variant': 'NATIVE',
                      'binding': {'generationId': 'q-123456789abc', 'phase': 'INSTALL'}}
        context = {'canonicalRecipe': 'canonical-shared-core-v3',
                   'caFile': '/run/secrets/source-ca.pem', 'caSha256': social.sha(ca),
                   'sourceLeafSha256': 'd' * 64,
                   'selectedR9Graph': {'indexSha256': '1' * 64, 'manifestSha256': '2' * 64}}
        env = {'P0V3_QCLIENT_INVOCATION_ID': 'case-original', 'P0V3_CASE_ID': 'mastodon',
               'P0V3_CASE_PHASE': 'INSTALL', 'P0V3_CASE_JOURNEY': 'workflow',
               'P0V3_CASE_SURFACE': 'HEADLESS', 'P0V3_CASE_VARIANT': 'NATIVE',
               'P0V3_QCLIENT_CONTAINER_ID': 'a' * 64, 'P0V3_QCLIENT_GATE_SHA256': social.sha(gate_raw)}
        with (patch.dict('os.environ', env),
              patch.object(social, 'private', side_effect=lambda path, maximum=1048576:
                  gate_raw if str(path) == '/case/qualification-client-gate.json' else ca),
              patch.object(social.socket, 'getaddrinfo', return_value=[
                  (social.socket.AF_INET, social.socket.SOCK_STREAM, 6, '', ('10.1.1.5', 443))])):
            with self.assertRaisesRegex(ValueError, 'Selected social r9 manifest changed'):
                social.admitted({'invocation': invocation, 'context': context,
                                 'artifactDirectory': '/case'}, manifest)

    def test_social_http_child_stays_in_admitted_qclient_namespace(self):
        native = load('mastodon-native.py')
        identity = {'caddyIp': '10.4.3.2'}
        context = {'caFile': '/run/secrets/source-ca.pem', 'sourceLeafSha256': 'a' * 64}
        answer = {'status': 200, 'body': base64.b64encode(b'{"id":"31"}').decode()}
        with (patch.object(native, 'private', return_value=b'private selected CA'),
              patch.object(native.subprocess, 'run', return_value=Mock(
                  returncode=0, stdout=json.dumps(answer).encode(), stderr=b'')) as invocation):
            status, body = native.api(identity, context, 'GET', '/api/v1/accounts/verify_credentials')
        self.assertEqual((status, body), (200, b'{"id":"31"}'))
        command = invocation.call_args.args[0]
        self.assertEqual(command[:1], ['/usr/bin/python3'])
        self.assertNotIn('sudo', ' '.join(command))
        self.assertNotIn('nsenter', ' '.join(command))
        wire = json.loads(invocation.call_args.kwargs['input'])
        self.assertEqual((wire['host'], wire['address'], wire['leafSha256']),
                         ('social.datamancy.net', '10.4.3.2', 'a' * 64))

    def test_native_rss_account_rejects_public_dns_before_socket(self):
        rss = load('rss-pack-analysis-native.py')
        with patch.object(rss.http.client, 'HTTPSConnection',
                          side_effect=AssertionError('Public socket attempted')):
            with self.assertRaises(AssertionError):
                rss.account('https://social.datamancy.net', 'a' * 32,
                            '/unused/selected-ca.pem', '8.8.8.8', 'a' * 64)

    def test_current_qclient_owner_copy_is_not_foreign_predecessor(self):
        social = load('social_phase_client.py')
        env = {'P0V3_CASE_ID': 'mastodon', 'P0V3_CASE_JOURNEY': 'workflow',
               'P0V3_CASE_SURFACE': 'HEADLESS', 'P0V3_CASE_VARIANT': 'NATIVE'}
        with patch.dict('os.environ', env):
            current = '/private/cases/mastodon--workflow--headless--native/owner-proofs/selected-manifest.json'
            foreign = '/private/cases/other--workflow--headless--native/owner-proofs/selected-manifest.json'
            self.assertEqual(str(social.local(current)), '/case/owner-proofs/selected-manifest.json')
            self.assertEqual(str(social.local(foreign)), foreign)

    def test_private_fixture_binding_includes_current_issuer_fields(self):
        source = ast.parse((RUNNERS / 'rss-pack-analysis-native.py').read_text())
        bindings = [node.value for node in ast.walk(source) if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'bound'
                            for target in node.targets) and isinstance(node.value, ast.Dict)]
        self.assertEqual(len(bindings), 1)
        fields = {key.value for key in bindings[0].keys if isinstance(key, ast.Constant)}
        self.assertTrue({'mastodonScopedAddress', 'mastodonLeafSha256',
                         'mastodonCaSha256', 'syntheticAccount', 'mastodonOrigin'} <= fields)

    def test_pack_observation_uses_one_preopened_owned_fixture_server(self):
        source = ast.parse((RUNNERS / 'rss-pack-analysis-native.py').read_text())
        functions = {node.name: node for node in source.body if isinstance(node, ast.FunctionDef)}
        entry, continuation = functions['execute'], functions['_execute']
        servers = [node for node in ast.walk(entry) if isinstance(node, ast.With) and
                   any(isinstance(item.context_expr, ast.Call) and
                       isinstance(item.context_expr.func, ast.Name) and
                       item.context_expr.func.id == 'feed_server' for item in node.items)]
        self.assertEqual(len(servers), 1)
        self.assertTrue(any(isinstance(node, ast.Return) and
                            isinstance(node.value, ast.Call) and
                            isinstance(node.value.func, ast.Name) and node.value.func.id == '_execute'
                            for node in ast.walk(servers[0])))
        self.assertFalse(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and
                             node.func.id == 'feed_server' for node in ast.walk(continuation)))
        # RESTORE exits the entry before listener creation, never opening a feed source.
        self.assertTrue(any(isinstance(node, ast.If) and
                            any(isinstance(child, ast.Return) and isinstance(child.value, ast.Call) and
                                isinstance(child.value.func, ast.Name) and child.value.func.id == '_execute'
                                for child in node.body) for node in entry.body))

    def test_rss_restore_requires_typed_startup_before_controller_effect(self):
        rss = load('rss-pack-analysis-native.py')
        request = {'schemaVersion': 1, 'sourceOracle': {'originalGeneration': 'q-123456789abc'},
                   'invocation': {'serviceId': 'rss-pack-analysis', 'surface': 'HEADLESS',
                                  'variant': 'NATIVE', 'binding': {'generationId': 'q-fedcba987654',
                                                                  'phase': 'RESTORE'}},
                   'context': {}, 'artifactDirectory': '/unused'}
        with (patch.object(rss, 'directory'),
              patch.object(rss, 'command', side_effect=AssertionError('controller called before original startup')),
              patch('a08_collaboration.startup', side_effect=ValueError('missing imported original'))):
            with self.assertRaisesRegex(ValueError, 'missing imported original'):
                rss.execute(request)


if __name__ == '__main__':
    unittest.main()
