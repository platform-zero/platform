"""Pure injected Keycloak tests: original browser owner, one scoped retirement client,
then inherited native issuer/readback without a second first-use or client create.
No native issuer, browser, network or qualification result is exercised here.
"""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('d05_keycloak_native', Path(__file__).with_name('keycloak-native.py'))
native = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(native)


class KeycloakNativeTest(unittest.TestCase):
    subject = '11111111-1111-4111-8111-111111111111'
    retired = '22222222-2222-4222-8222-222222222222'
    mfa_client = '44444444-4444-4444-8444-444444444444'
    original_generation = 'q-111111111111'

    def put(self, path, value):
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        path.chmod(0o600)
        return str(path)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.root.chmod(0o700)
        self.proofs = self.root / 'owner-proofs'; self.proofs.mkdir(mode=0o700)
        self.bundle = self.put(self.root / 'source-bundle', {'request': {'id': self.original_generation}})
        self.browser = self.put(self.root / 'keycloak-browser-oracle.json', {
            'schemaVersion': 1, 'generationId': self.original_generation,
            'sourceBundleSha256': native.sha(Path(self.bundle).read_bytes()),
            'subject': self.subject, 'username': 'owner'})
        self.token = self.put(self.root / 'operator.token', b'owner-bearer')
        self.mfa = self.put(self.root / 'mfa.token', b'mfa-bearer')
        self.secret = self.put(self.root / 'introspection.secret', b'unit-only-private')
        self.state = {'retired': False, 'client': None, 'onboardingWrites': 0, 'creates': 0}
        self.calls = []
        outer = self

        class Authority:
            def authorize(self, bearer, permission):
                assert bearer == 'owner-bearer' and permission == 'identity:manage'
                return outer.subject

        class Journal:
            def execute(self, key, claim, effect):
                assert key == 'retire-source-' + outer.original_generation[2:]
                assert claim['actor'] == outer.subject
                return effect()

        class Api:
            origin = 'https://auth.datamancy.net'
            def request(self, method, path, token=None, body=None, form=None, expected=(200,), array=False):
                outer.calls.append((method, path, token, body, form, expected, array))
                if path == '/admin/realms/p0v3':
                    return {'enabled': True, 'registrationAllowed': False, 'sslRequired': 'all'}
                if method == 'POST' and path == '/admin/realms/p0v3/users' and token is None:
                    assert expected == (401, 403)
                    return {'error': 'forbidden'}
                if path == '/admin/realms/p0v3/clients' and method == 'POST':
                    assert expected == (201,) and body['clientId'].startswith('p0v3-qual-retire-')
                    outer.state['creates'] += 1
                    outer.state['client'] = body
                    return {}
                if path == '/admin/realms/p0v3/clients/' + outer.mfa_client:
                    return {'id': outer.mfa_client, 'clientId': 'keykeeper-human',
                            'standardFlowEnabled': True, 'directAccessGrantsEnabled': False,
                            'serviceAccountsEnabled': False, 'attributes': {'pkce.code.challenge.method': 'S256'}}
                client = outer.state['client']
                if client and path == '/admin/realms/p0v3/clients/' + client['id']:
                    return {'id': client['id'], 'clientId': client['clientId'],
                            'enabled': True, 'serviceAccountsEnabled': True,
                            'directAccessGrantsEnabled': False, 'fullScopeAllowed': False}
                if client and path == '/admin/realms/p0v3/clients/' + client['id'] + '/service-account-user':
                    return {'id': outer.retired, 'username': 'service-account-' + client['clientId'],
                            'enabled': not outer.state['retired']}
                if path == '/admin/realms/p0v3/users/' + outer.subject:
                    return {'id': outer.subject, 'username': 'owner', 'enabled': True, 'requiredActions': []}
                if path == '/admin/realms/p0v3/users/' + outer.retired:
                    return {'id': outer.retired, 'enabled': not outer.state['retired']}
                if path.endswith('/credentials'):
                    assert array
                    return [{'type': 'otp'}] if path.endswith(outer.subject + '/credentials') else []
                if path == '/realms/p0v3/protocol/openid-connect/token':
                    assert client and form['client_id'] == client['clientId']
                    assert form['client_secret'] == client['secret']
                    if outer.state['retired']:
                        assert expected == (400, 401, 403)
                        return {'error': 'invalid_client'}
                    return {'access_token': 'r' * 64, 'token_type': 'Bearer', 'expires_in': 120}
                if path == '/realms/p0v3/protocol/openid-connect/token/introspect':
                    if form['token'] == 'r' * 64:
                        return {'active': not outer.state['retired'], 'sub': outer.retired,
                                'azp': client['clientId'], 'iss': self.origin + '/realms/p0v3'}
                    assert form['token'] == 'mfa-bearer'
                    return {'active': True, 'sub': outer.subject, 'iss': self.origin + '/realms/p0v3',
                            'azp': 'keykeeper-human', 'auth_time': 1}
                raise AssertionError('Foreign Keycloak API call: ' + method + ' ' + path)

        self.api = Api()
        self.module = types.SimpleNamespace(Https=lambda *args: self.api,
            read_token=lambda path: Path(path).read_text(), IdentityAuthority=lambda *args: Authority(),
            Journal=lambda path: Journal(), canonical=lambda value: json.dumps(
                value,sort_keys=True,separators=(',',':')).encode(),
            private_create=lambda path, raw: self.put(Path(path), raw),
            private_read=lambda path: Path(path).read_bytes())

        class Lifecycle:
            def retire(self, operation, subject):
                assert operation == 'retire-op' and subject == outer.retired
                outer.state['retired'] = True
            def onboard(self, *args):
                outer.state['onboardingWrites'] += 1
                raise AssertionError('Native case cannot replay original browser first use')
        self.lifecycle = Lifecycle()

    def request(self, target='keycloak', phase='INSTALL', source=None):
        assertions = ({'authorization-denial','onboarding','session-revocation','totp-pkce'} if target == 'keycloak'
                      else {'authorization-denial','closed-enrollment','required-actions','retirement'})
        if phase == 'RESTORE':
            assertions |= {'source-oracle-readback','restore-isolation','bootstrap-not-replayed'}
        context = {'identitySecretsModule': '/controller-pinned/identity_secrets.py',
            'identity': {'origin': 'https://keycloak:8443','realm': 'p0v3',
                'caFile': self.bundle,'leafSha256': 'a' * 64,
                'authorityOrigin': 'https://auth.datamancy.net',
                'authorityCaFile': self.bundle,'authorityLeafSha256': 'b' * 64,
                'bearerFile': self.token,'introspectionClient': 'introspect',
                'introspectionSecretFile': self.secret,'audience': 'controller',
                'allowedSubjects': [self.subject]},
            'journalDirectory': str(self.root),'sourceBundleFile': self.bundle,
            'sourceBundleSha256': native.sha(Path(self.bundle).read_bytes()),
            'originalSourceBundleSha256': native.sha(Path(self.bundle).read_bytes()),
            'retirementOperation': 'retire-op','originalOwnerSubjectUuid': self.subject,
            'retirementCustodyDirectory': str(self.proofs),
            'browserSourceOracleFile': self.browser,
            'mfaAccessTokenFile': self.mfa,'mfaSubject': self.subject,
            'mfaClientId': 'keykeeper-human','mfaClientNativeId': self.mfa_client}
        custody = self.proofs / 'identity-retirement-client.json'
        if target != 'keycloak' or phase == 'RESTORE':
            context['sourceRetirementClientCustodyFile'] = str(custody)
        if target == 'identity-onboarding' and phase == 'INSTALL':
            context['keycloakNativeOracleFile'] = str(self.root / 'keycloak-native-oracle.json')
        return {'invocation': {'serviceId': target,'surface': 'HEADLESS','variant': 'NATIVE',
            'journey': 'workflow','requiredAssertions': sorted(assertions),'invocationId': 'native-invocation',
            'binding': {'phase': phase,'generationId': self.original_generation if phase == 'INSTALL'
                        else 'q-222222222222'}}, 'context': context,
            'artifactDirectory': str(self.root), 'sourceOracle': source}

    def installed(self):
        with mock.patch.object(native, 'secrets_module', return_value=self.module):
            assertions, oracle = native.execute(self.request(), self.lifecycle)
        self.put(self.root / 'keycloak-native-oracle.json', oracle)
        self.assertEqual(1, self.state['creates'])
        self.assertEqual(0, self.state['onboardingWrites'])
        self.assertTrue(all(assertions.values()))
        return oracle

    def test_original_owner_browser_precedes_native_retirement_and_denial(self):
        oracle = self.installed()
        self.assertEqual(self.subject, oracle['subject'])
        self.assertEqual(self.retired, oracle['retiredSubject'])
        self.assertEqual('p0v3-qual-retire-' + self.original_generation[2:], oracle['retirementClientName'])
        secret = self.state['client']['secret']
        self.assertNotIn(secret, json.dumps(oracle, sort_keys=True))
        self.assertNotIn(secret, (self.root / 'keycloak-native-oracle.json').read_text())
        self.assertTrue(any(call[1] == '/realms/p0v3/protocol/openid-connect/token' and
                            call[4] is not None and call[4].get('client_secret') == secret
                            for call in self.calls))
        self.assertTrue(any(call[2] is None and call[5] == (401,403) for call in self.calls))

    def test_missing_completed_browser_owner_refuses_before_retirement_client_create(self):
        request = self.request()
        del request['context']['browserSourceOracleFile']
        with mock.patch.object(native, 'secrets_module', return_value=self.module):
            with self.assertRaises(KeyError):
                native.execute(request, self.lifecycle)
        self.assertEqual(0, self.state['creates'])
        self.assertEqual(0, self.state['onboardingWrites'])

    def test_inherited_onboarding_and_restore_never_recreate_client_or_first_use(self):
        oracle = self.installed()
        with mock.patch.object(native, 'secrets_module', return_value=self.module):
            _, inherited = native.execute(self.request('identity-onboarding'), self.lifecycle)
            seen = []
            assertions, restored = native.execute(self.request('identity-onboarding','RESTORE',oracle),
                self.lifecycle, lambda context, invocation, source: seen.append(source) or
                    {'restore-isolation': True,'bootstrap-not-replayed': True})
        self.assertEqual(oracle, inherited)
        self.assertEqual(oracle, restored)
        self.assertEqual([oracle], seen)
        self.assertTrue(assertions['source-oracle-readback'])
        self.assertEqual(1, self.state['creates'])
        self.assertEqual(0, self.state['onboardingWrites'])
        self.assertFalse(any(call[0] == 'PUT' for call in self.calls))

    def test_foreign_source_or_missing_isolation_refuses_without_new_mutation(self):
        oracle = self.installed()
        bad = dict(oracle, subject='44444444-4444-4444-8444-444444444444')
        with mock.patch.object(native, 'secrets_module', return_value=self.module):
            with self.assertRaises(RuntimeError):
                native.execute(self.request(phase='RESTORE', source=bad), self.lifecycle, lambda *_: {})
            with self.assertRaises(RuntimeError):
                native.execute(self.request(phase='RESTORE', source=oracle), self.lifecycle, lambda *_: {})
        self.assertEqual(1, self.state['creates'])
        self.assertEqual(0, self.state['onboardingWrites'])


if __name__ == '__main__':
    unittest.main()
