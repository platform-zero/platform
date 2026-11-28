"""Source-only r10 ntfy contract checks; core alone executes these tests."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
_source = importlib.util.spec_from_file_location('ntfy_original_native', Path(__file__).with_name('ntfy-native.py'))
ntfy = importlib.util.module_from_spec(_source)
_source.loader.exec_module(ntfy)
_web_source = importlib.util.spec_from_file_location('ntfy_original_web', Path(__file__).with_name('ntfy-browser.py'))
web = importlib.util.module_from_spec(_web_source)
_web_source.loader.exec_module(web)


class NtfyPhaseSourceTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        generation = 'q-' + 'a' * 12
        self.grants = {'schemaVersion': 1}
        for index, role in enumerate(('sso', 'publisher', 'owner')):
            self.grants[role + 'Token'] = 'tk_' + str(index) * 32
            self.grants[role + 'Hash'] = '$2b$14$' + 'x' * 53
            self.grants[role + 'Password'] = str(index) * 64
        config = ('auth-default-access: deny-all\nntfy-owner:p0-owner-*:read-write\n'
                  'ntfy-publisher:webservices-alerts:write-only\nntfy-sso:p0-owner-*:deny\n' +
                  '\n'.join(self.grants[role + 'Token'] for role in ('sso', 'publisher', 'owner'))).encode()
        graph = {'indexSha256': '1' * 64, 'manifestSha256': '2' * 64}
        manifest = {'name': generation + '-v2', 'store': 'CANONICAL_V2',
                    'processes': [{'id': 'ntfy'}],
                    'fragmentBinding': {'recipe': 'canonical-shared-core-v3', 'phase': 'INSTALL',
                        'resources': {'fragments/v3/canonical/r10/index.yaml': graph['indexSha256'],
                                      'fragments/v3/canonical/r10/manifest.yaml': graph['manifestSha256']}}}
        def record(name, contents):
            target = self.root / name
            target.write_bytes(contents)
            target.chmod(0o600)
            return str(target), ntfy.digest(contents)
        grant, grant_sha = record('grant.json', json.dumps(self.grants).encode())
        sealed, sealed_sha = record('config.yml', config)
        ca, ca_sha = record('ca.pem', b'private fixture CA')
        manifest_file, manifest_sha = record('manifest.json', json.dumps(manifest).encode())
        self.context = {'manifest': {'path': manifest_file, 'sha256': manifest_sha},
                        'selectedR10Graph': graph, 'canonicalRecipe': 'canonical-shared-core-v3',
                        'originalGenerationId': generation,
                        'ntfyOriginalGrantFile': grant, 'ntfyOriginalGrantSha256': grant_sha,
                        'originalNtfyGrantSha256': grant_sha,
                        'ntfySealedConfigFile': sealed, 'ntfySealedConfigSha256': sealed_sha,
                        'originalNtfyConfigSha256': sealed_sha,
                        'ntfyCaFile': ca, 'ntfyCaSha256': ca_sha,
                        'ntfyLeafSha256': '4' * 64, 'ntfySelectedHost': ntfy.NATIVE}
        self.request = {'invocation': {'serviceId': 'ntfy', 'surface': 'HEADLESS',
                                       'binding': {'phase': 'INSTALL', 'generationId': generation}},
                        'context': self.context}
        self.manifest = manifest

    def test_qclient_refuses_foreign_owner_proof_alias_before_read(self):
        current = self.root / 'ntfy--workflow--headless--native' / 'owner-proofs'
        foreign = self.root / 'element--workflow--headless--native' / 'owner-proofs'
        current.mkdir(parents=True); foreign.mkdir(parents=True)
        with patch.dict(os.environ, {'P0V3_QCLIENT_INVOCATION_ID': 'case-one',
                                     'P0V3_CASE_ID': 'ntfy', 'P0V3_CASE_JOURNEY': 'workflow',
                                     'P0V3_CASE_SURFACE': 'HEADLESS', 'P0V3_CASE_VARIANT': 'NATIVE'}):
            self.assertEqual(ntfy.case_local(current / 'source-oracle.json'),
                             Path('/case/owner-proofs/source-oracle.json'))
            with self.assertRaisesRegex(ValueError, 'Foreign ntfy owner-proof path'):
                ntfy.private(foreign / 'source-oracle.json')
            with self.assertRaisesRegex(ValueError, 'Foreign ntfy owner-proof path'):
                ntfy.startup_request({'context': {'sourceOracleFile': str(foreign / 'source-oracle.json'),
                    'restoreStartupReceiptFile': str(current / 'restore-startup.json')}})

    def test_selected_scoped_grants_only(self):
        grants, ca = ntfy.binding(self.request, self.manifest, ntfy.NATIVE)
        self.assertEqual(grants['ownerToken'], self.grants['ownerToken'])
        self.assertEqual(ca, 'private fixture CA')
        with self.assertRaises(ValueError):
            ntfy.binding(self.request, self.manifest, 'notify.datamancy.net')

    def test_restore_requires_original_grant_config_and_selected_r10(self):
        self.request['invocation']['binding'] = {'phase': 'RESTORE', 'generationId': 'q-' + 'b' * 12}
        self.manifest['fragmentBinding']['phase'] = 'RESTORE'
        self.manifest['name'] = 'q-' + 'b' * 12 + '-v2'
        path = Path(self.context['manifest']['path'])
        path.write_bytes(json.dumps(self.manifest).encode())
        self.context['manifest']['sha256'] = ntfy.digest(path.read_bytes())
        ntfy.binding(self.request, self.manifest, ntfy.NATIVE)
        self.context['originalNtfyGrantSha256'] = '0' * 64
        with self.assertRaises(ValueError):
            ntfy.binding(self.request, self.manifest, ntfy.NATIVE)
        self.context['originalNtfyGrantSha256'] = self.context['ntfyOriginalGrantSha256']
        self.context['selectedR10Graph']['manifestSha256'] = '3' * 64
        with self.assertRaises(ValueError):
            ntfy.binding(self.request, self.manifest, ntfy.NATIVE)

    def test_uncertain_publish_intent_never_retries(self):
        invocation = 'invoke-one'
        ntfy.intent(self.root, 'INSTALL', invocation, 'p0-owner-1234', b'original')
        with self.assertRaises(FileExistsError):
            ntfy.intent(self.root, 'INSTALL', invocation, 'p0-owner-1234', b'original')

    def test_original_oracle_rejects_other_topic_grant_or_recreated_restore(self):
        oracle = {'topic': 'p0-owner-aabbccdd', 'message': 'p0v3 original notification fixture',
                  'eventId': 'original1', 'expires': 4102444800,
                  'originalGenerationId': self.context['originalGenerationId'],
                  'originalNtfyGrantSha256': self.context['ntfyOriginalGrantSha256'],
                  'originalNtfyConfigSha256': self.context['ntfySealedConfigSha256']}
        ntfy.oracle_input(oracle, self.context, 'RESTORE', 'ANDROID', 'q-' + 'b' * 12)
        with self.assertRaises(ValueError):
            ntfy.oracle_input(dict(oracle, topic='webservices-alerts'), self.context,
                              'RESTORE', 'ANDROID', 'q-' + 'b' * 12)
        with self.assertRaises(ValueError):
            ntfy.oracle_input(dict(oracle, originalNtfyGrantSha256='0' * 64), self.context,
                              'RESTORE', 'ANDROID', 'q-' + 'b' * 12)
        with self.assertRaises(ValueError):
            ntfy.oracle_input(oracle, self.context, 'RESTORE', 'ANDROID',
                              self.context['originalGenerationId'])

    def test_authenticated_outsider_is_not_anonymous_denial(self):
        owner_topic = 'p0-owner-aabbccdd'
        outsider = self.grants['ssoToken']  # r10 SSO has p0-owner-*:deny
        publisher = self.grants['publisherToken']  # r10 publisher has write-only on alerts
        class FakeClient:
            def __init__(self, result):
                self.result = result
                self.calls = []
            def call(self, method, path, token):
                self.calls.append((method, path, token))
                return self.result, b''
        for status in (401, 403):
            client = FakeClient(status)
            self.assertEqual(ntfy.authenticated_denial(client, owner_topic, outsider), status)
            self.assertEqual(client.calls, [('GET', '/' + owner_topic + '/json?poll=1&since=all', outsider)])
            other = FakeClient(status)
            self.assertEqual(ntfy.authenticated_denial(other, 'webservices-alerts', publisher), status)
            self.assertEqual(other.calls[0][2], publisher)
        for status in (200, 302):
            with self.assertRaises(ValueError):
                ntfy.authenticated_denial(FakeClient(status), owner_topic, outsider)
        anonymous = FakeClient(403)
        with self.assertRaises(ValueError):
            ntfy.authenticated_denial(anonymous, owner_topic, None)
        self.assertEqual(anonymous.calls, [])

    def test_anonymous_redirect_requires_approved_location_and_no_additional_content(self):
        client = ntfy.Client(dict(self.context, ntfySelectedHost=ntfy.WEB, ntfyScopedAddress='10.1.0.2',
                                  ntfyLeafSha256='a' * 64), ntfy.WEB, 'fixture CA', 'INSTALL')
        location = '/oauth2/start?x=1&y=2'
        stub = b'<a href="/oauth2/start?x=1&amp;y=2">Found</a>.\n\n'
        for url, body, allowed in [(location, stub, True), (location, b'', True), (None, b'', False),
                                   ('https://other.invalid/', b'', False), (location, stub + b'private', False)]:
            with patch.object(ntfy, '_PrivateConnection') as conn:
                response = conn.return_value.getresponse.return_value
                response.status = 302; response.getheader.return_value = url; response.read.return_value = body
                if allowed:
                    self.assertEqual(client.call('GET', '/webservices-alerts/json?poll=1'), (302, b''))
                else:
                    with self.assertRaises(ValueError): client.call('GET', '/webservices-alerts/json?poll=1')
                conn.return_value.close.assert_called_once()

    def test_error_status_cannot_hide_an_event_or_duplicate_error_field(self):
        valid = b'{"code":40301,"http":403,"error":"forbidden"}'
        ntfy.denial_body(403, valid + b'\n')
        ntfy.denial_body(401, b'{"code":40101,"error":"unauthorized","http":401}')
        for body in (valid[:-1] + b',"event":"message"}', valid + b'\n' + valid,
                     valid.replace(b'"error":', b'"error":"private value","error":'),
                     b'<html>private value</html>', b'X' * 1025):
            with self.assertRaisesRegex(ValueError, '^Unexpected ntfy denial body$'):
                ntfy.denial_body(403, body)
        with self.assertRaises(ValueError): ntfy.denial_body(302, valid)

    def test_original_completed_owner_and_exact_selected_issuer_cid(self):
        def private(name, body):
            file = self.root / name
            file.write_bytes(body)
            file.chmod(0o600)
            return str(file), ntfy.digest(body)
        owner = {'subject': '11111111-1111-4111-8111-111111111111', 'username': 'owner'}
        subject, subject_sha = private('identity-original-owner.json', json.dumps(owner).encode())
        password, password_sha = private('identity-operator-password.txt', b'7' * 64)
        totp, totp_sha = private('identity-browser-totp.json',
            json.dumps({'seed': 'A' * 32, 'algorithm': 'sha256'}).encode())
        context = dict(self.context, ntfyOriginalOwnerFile=subject,
            ntfyOriginalOwnerSha256=subject_sha,
            ntfyCompletedPasswordFile=password, ntfyCompletedPasswordSha256=password_sha,
            ntfyCompletedTotpFile=totp, ntfyCompletedTotpSha256=totp_sha,
            ntfyOriginalOwnerSubject=owner['subject'],
            ntfyScopedAddress='10.8.0.1', ntfyPublisherAddress='10.8.0.1',
            ntfyIssuerAddress='10.8.0.1', ntfyGatewayAddress='10.8.0.1',
            ntfyIssuerCaSha256=self.context['ntfyCaSha256'],
            ntfyGatewayCaSha256=self.context['ntfyCaSha256'],
            ntfyIssuerLeafSha256='a' * 64, ntfyGatewayLeafSha256='b' * 64)
        self.assertEqual(web.inherited_owner(context)[0], owner)
        self.assertEqual(set(web.selected_endpoints(context)),
            {ntfy.WEB, ntfy.NATIVE, 'auth.datamancy.net', web.GATEWAY})
        with self.assertRaises(ValueError):
            web.inherited_owner(dict(context, ntfyOriginalOwnerSubject='22222222-2222-4222-8222-222222222222'))
        with self.assertRaises(ValueError):
            web.selected_endpoints(dict(context, ntfyPublisherAddress='10.8.0.2'))
        with self.assertRaises(ValueError):
            web.selected_endpoints(dict(context, ntfyGatewayLeafSha256='not-an-issuer'))

    def test_web_login_attempt_is_one_use_before_any_issuer_effect(self):
        person = {'subject': '11111111-1111-4111-8111-111111111111', 'username': 'owner'}
        raw = {'invocationId': 'attempt-one', 'serviceId': 'ntfy', 'surface': 'WEB',
               'binding': {'phase': 'INSTALL', 'generationId': self.context['originalGenerationId']}}
        case = self.root / 'intent.json'
        case.write_bytes(json.dumps(raw).encode()); case.chmod(0o600)
        context = dict(self.context, bundleSha256='d' * 64,
                       ntfyOriginalOwnerSha256='e' * 64,
                       ntfyCompletedPasswordSha256='f' * 64,
                       ntfyCompletedTotpSha256='0' * 64)
        request = {'invocation': raw}
        sha = web.begin_login(request, self.root, context, person)
        attempt = self.root / 'ntfy-web-login.intent.json'
        self.assertEqual(ntfy.digest(attempt.read_bytes()), sha)
        self.assertEqual(json.loads(attempt.read_bytes())['caseIntentSha256'],
                         ntfy.digest(case.read_bytes()))
        with self.assertRaises(FileExistsError):
            web.begin_login(request, self.root, context, person)

    def test_wrong_restore_host_or_isolation_refused_before_socket(self):
        context = dict(self.context, ntfyScopedAddress='10.8.0.1',
                       bridge={'originalHost': ntfy.NATIVE, 'port': 443, 'address': '10.8.0.2',
                               'isolationProofSha256': '6' * 64},
                       targetIsolationProofSha256='6' * 64)
        with self.assertRaises(ValueError):
            ntfy.Client(context, ntfy.NATIVE, 'private fixture CA', 'RESTORE')
        with self.assertRaises(ValueError):
            ntfy.Client(context, 'notify.datamancy.net', 'private fixture CA', 'INSTALL')


if __name__ == '__main__':
    unittest.main()
