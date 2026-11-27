"""Offline transport model for the shared native group contract; not an OpenBao emulator claim."""
import base64
from contextlib import nullcontext
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

import human_agent_bao as auth

SOURCE, TARGET = 'q-111111111111', 'q-222222222222'
OIDC_SUB, JWT_SUB, CONTROL_SUB, OIDC_ENTITY, JWT_ENTITY, OIDC_ALIAS, JWT_ALIAS, GROUP_ID = (
    f'{i:08x}-1234-1234-1234-123456789abc' for i in range(1, 9))
OIDC_ACCESSOR, JWT_ACCESSOR = 'auth_oidc_test01', 'auth_jwt_test02'
NOW, CLUSTER = 1000, 'fake-bao-original'
OIDC_TOKEN, JWT_TOKEN = 'synthetic-oidc-fixture', 'synthetic-jwt-fixture'
OBSERVER_TOKEN, ASSIGNMENT_TOKEN = 'o' * 30, 'a' * 30
RECORD = 'demos/authorization-' + 'a' * 24
GROUP_PATH = 'identity/group/id/' + GROUP_ID
FULL = {OIDC_ENTITY, JWT_ENTITY}


def render(rules):
    return '\n'.join(f'path "{path}" {{ capabilities = {json.dumps(caps)} }}' for path, caps in rules.items())


def jwt(client, subject, **fields):
    body = {'iss': auth.ISSUER, 'aud': client, 'azp': client, 'typ': 'Bearer', 'sub': subject,
            'iat': NOW - 1, 'exp': NOW + 90} | fields
    def b64(value):
        return base64.urlsafe_b64encode(auth.encoded(value)).rstrip(b'=').decode()
    return b64({'alg': 'RS256'}) + '.' + b64(body) + '.fakeSignature'


class FakeBao:
    def __init__(self, original=None, fault=None):
        self.kv = deepcopy(original or {})
        self.fault = fault
        self.calls = []
        self.revoked = set()
        self.bound = {}
        self.members = FULL.copy() if fault != 'wrong-members' else {OIDC_ENTITY}

    def bind_actor(self, token, entity):
        self.bound[token] = entity

    def call(self, method, endpoint, token=None, body=None, expected=200):
        path = endpoint.removeprefix('/v1/')
        self.calls.append((method, path, token, None if path.startswith('auth/') else body))
        status, reply = self.reply(method, path, token, body)
        auth.need(status in ((expected,) if isinstance(expected, int) else expected), 'Fixture wrong status')
        return reply

    def reply(self, method, path, token, body):
        if path == 'sys/seal-status':
            return 200, {'type': 'shamir', 't': 2, 'initialized': True, 'sealed': False,
                         'cluster_id': CLUSTER if self.fault != 'cluster' else 'foreign-cluster'}
        if token in self.revoked and self.fault != 'revocation':
            return 403, {}
        if path == 'auth/token/revoke-self':
            self.revoked.add(token)
            return 204, {}
        actor = {OIDC_TOKEN: OIDC_ENTITY, JWT_TOKEN: JWT_ENTITY}.get(token)
        assigned = actor is not None and (actor in self.members or self.fault == 'cached-role')
        if path == 'auth/token/lookup-self' and (actor or token in (OBSERVER_TOKEN, ASSIGNMENT_TOKEN)):
            if token == OBSERVER_TOKEN or token == ASSIGNMENT_TOKEN:
                return 200, {'data': {'type': 'service', 'policies': [auth.OBSERVER if token == OBSERVER_TOKEN else auth.ASSIGNER],
                                      'ttl': 500}}
            return 200, {'data': {'type': 'service', 'ttl': 300, 'policies': [auth.SESSION],
                                  'identity_policies': ([auth.POLICY] if assigned else []) +
                                      (['default'] if self.fault == 'inherited' and token == JWT_TOKEN else []),
                                  'path': auth.CALLBACK_API.removeprefix('/v1/') if token == OIDC_TOKEN else 'auth/keykeeper-jwt/login',
                                  'meta': {'role': auth.ROLE}, 'entity_id': actor}}
        if token == OBSERVER_TOKEN:
            if self.fault == 'missing-entity' and path == 'identity/entity/id/' + JWT_ENTITY:
                return 404, {}
            return 200, {'data': self.inspect(path)}
        if token == ASSIGNMENT_TOKEN and path == GROUP_PATH and method == 'POST':
            if set(body) != {'member_entity_ids'}:
                raise AssertionError('Membership update contained unrelated privileges')
            self.members = set(body['member_entity_ids'])
            return (500 if self.fault == 'lost-group-ack' else 204), {}
        if path in ('auth/keykeeper-jwt/login', 'auth/keykeeper-oidc/login'):
            if path == 'auth/keykeeper-oidc/login' or body['jwt'] == jwt(auth.CONTROL_CLIENT, CONTROL_SUB):
                return (200 if self.fault == 'wrong-login' else 400), {'errors': ['bound claim mismatch']}
            if body['jwt'] != jwt(auth.MACHINE_CLIENT, JWT_SUB):
                raise AssertionError('Unexpected JWT sent')
            return 200, {'auth': {'client_token': JWT_TOKEN, 'lease_duration': 300, 'token_type': 'service',
                                  'entity_id': OIDC_ENTITY if self.fault == 'same-entity' else JWT_ENTITY}}
        if path == 'sys/capabilities-self' and actor:
            caps = auth.SESSION_RULES | ({auth.data(RECORD): ['create', 'read', 'update'],
                   auth.MOUNT + '/metadata': ['list'], auth.MOUNT + '/metadata/' + RECORD: ['list', 'read']} if assigned else {})
            if self.fault == 'different-capability' and token == JWT_TOKEN:
                caps = caps | {auth.data(RECORD): ['read']}
            return 200, {p: caps.get(p, ['deny']) for p in body['paths']}
        if self.fault == 'legacy-allowed' and actor and path.startswith('keykeeper/data/'):
            return 200, {}
        if assigned and path.startswith(auth.MOUNT + '/metadata/'):
            if method == 'LIST':
                return 200, {'data': {'keys': [RECORD.split('/')[1]]}}
            return 200, {'data': {'current_version': self.kv[path.replace('/metadata/', '/data/', 1)][1]}}
        if assigned and path.startswith(auth.data('')):
            if method == 'GET':
                value, version = self.kv[path]
                return 200, {'data': {'data': {'value': value}, 'metadata': {'version': version,
                                     'destroyed': False, 'deletion_time': ''}}}
            if method == 'POST':
                if self.fault == 'write-method-proxy' and token == JWT_TOKEN:
                    return 403, {}
                current = self.kv.get(path, (None, 0))[1]
                cas = body.get('options', {}).get('cas')
                if cas != current and self.fault != 'cas':
                    return 400, {'errors': ['CAS required' if cas is None else 'CAS did not match']}
                self.kv[path] = (body['data']['value'], current + 1)
                return 200, {'data': {'version': current + 1}}
        return 403, {}

    def inspect(self, path):
        if path == 'sys/auth':
            return {auth.AUTH + '/': {'type': 'oidc', 'accessor': OIDC_ACCESSOR},
                    auth.MACHINE_AUTH + '/': {'type': 'jwt', 'accessor': JWT_ACCESSOR}}
        if path == GROUP_PATH:
            return {'id': GROUP_ID, 'name': auth.GROUP, 'type': 'internal', 'policies': [auth.POLICY],
                    'member_entity_ids': sorted(self.members), 'member_group_ids': []}
        if path.startswith('identity/entity/id/'):
            machine = path.endswith(JWT_ENTITY)
            entity = JWT_ENTITY if machine else OIDC_ENTITY
            alias = JWT_ALIAS if machine else OIDC_ALIAS
            subject = JWT_SUB if machine else OIDC_SUB
            groups = [GROUP_ID] if entity in self.members else []
            return {'id': entity, 'disabled': False, 'name': 'p0-keykeeper-' + auth.sha((auth.ISSUER + '\0' + subject).encode()),
                    'group_ids': groups, 'direct_group_ids': groups,
                    'inherited_group_ids': [GROUP_ID] if self.fault == 'hidden-group' and machine else [],
                    'metadata': {'issuer': auth.ISSUER, 'subject': subject},
                    'aliases': [{'canonical_id': entity, 'id': CONTROL_SUB if self.fault == 'new-alias' and machine else alias,
                                 'name': CONTROL_SUB if self.fault == 'wrong-subject' and machine else subject,
                                 'mount_accessor': JWT_ACCESSOR if machine else OIDC_ACCESSOR}]}
        if path.startswith('sys/policies/acl/'):
            name = path.split('/')[-1]
            if name == auth.ASSIGNER:
                return {'policy': auth.assignment_policy(GROUP_ID) + ('path "sys/mounts" {capabilities=["update"]}'
                                                  if self.fault == 'assigner-broad' else '')}
            rules = {auth.POLICY: auth.APP_RULES, auth.SESSION: auth.SESSION_RULES,
                     auth.OBSERVER: auth.observer_rules(GROUP_ID, FULL)}[name]
            if (self.fault, name) in [('extra-policy', auth.POLICY), ('observer-broad', auth.OBSERVER)]:
                rules = rules | {'secret/data/*': ['read']}
            return {'policy': render(rules)}
        machine = path.startswith('auth/' + auth.MACHINE_AUTH + '/')
        client = auth.MACHINE_CLIENT if machine else auth.CLIENT
        if path.endswith('/config'):
            return {'oidc_discovery_url': auth.ISSUER, 'bound_issuer': auth.ISSUER,
                    'jwt_supported_algs': ['RS256'], 'oidc_client_id': '' if machine else auth.CLIENT,
                    'oidc_response_types': ['code'], 'oidc_response_mode': 'query'}
        if '/role/' in path:
            return {'role_type': 'jwt' if machine else 'oidc', 'user_claim': 'sub', 'bound_audiences': [client],
                    'bound_claims_type': 'string', 'bound_claims': {'azp': client, 'typ': 'Bearer'} if machine else
                    {'azp': client}, 'token_no_default_policy': True,
                    'token_policies': [auth.POLICY if self.fault == 'login-grants' and machine else auth.SESSION],
                    'token_type': 'service', 'token_ttl': 299 if self.fault == 'role-changed' and machine else 300,
                    'token_explicit_max_ttl': 300, 'bound_subject': JWT_SUB if machine else '',
                    'allowed_redirect_uris': [auth.UI_CALLBACK, auth.CLI_CALLBACK],
                    'clock_skew_leeway': -1, 'expiration_leeway': -1, 'not_before_leeway': -1}
        raise AssertionError('Unexpected observer read')


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.browser = Mock()
        self.browser.page.side_effect = lambda: nullcontext(Mock())
        self.fixture = {'schemaVersion': 2, 'profile': auth.PROFILE, 'generationId': SOURCE, 'phase': 'INSTALL',
                        'oidc': {'username': 'member', 'subject': OIDC_SUB, 'entityId': OIDC_ENTITY,
                                 'password': self.file(b'p' * 24), 'totp': self.file({'seed': 'A' * 16, 'algorithm': 'sha1'})},
                        'jwt': {'clientSecret': self.file(b'm' * 30), 'subject': JWT_SUB, 'entityId': JWT_ENTITY},
                        'control': {'clientSecret': self.file(b'c' * 30)}, 'observerToken': self.file(b'o' * 30),
                        'assignmentToken': self.file(b'a' * 30), 'identityEndpoint': {}, 'groupId': GROUP_ID}

    def file(self, content, name=None):
        path = self.root / (name or ('input-' + str(len(list(self.root.iterdir())))))
        if not isinstance(content, bytes):
            content = auth.encoded(content)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
        return {'path': str(path), 'sha256': auth.sha(content)}

    def request(self, source=None):
        restore = source is not None
        gen, phase = (TARGET, 'RESTORE') if restore else (SOURCE, 'INSTALL')
        return {'schemaVersion': 1, 'sourceOracle': source, 'artifactDirectory': str(self.root), 'url': auth.ORIGIN,
                'invocation': {'invocationId': 'fixture', 'binding': {'generationId': gen, 'phase': phase},
                               'serviceId': 'human-agent-authorization', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                               'journey': 'workflow', 'requiredAssertions': sorted(auth.authorization_set(restore))},
                'context': {'bundle': {'sha256': 'b' * 64}}}

    def execute(self, api, request):
        def issue(_, client, secret):
            subject = JWT_SUB if client == auth.MACHINE_CLIENT and secret == 'm' * 30 else CONTROL_SUB
            return jwt(client, subject)
        def login(_, actor):
            self.assertEqual('member', actor[0])
            return OIDC_TOKEN
        return auth.workflow(request, self.fixture, RECORD, api, self.browser, issue=issue, login=login, now=lambda: NOW)

    def test_same_effective_permissions_and_group_transition_sequence_for_both(self):
        installed = FakeBao()
        original = self.execute(installed, self.request())
        self.assertEqual(set(original), auth.SOURCE_KEYS)
        self.assertEqual(installed.members, FULL)
        self.assertEqual(installed.revoked, {OIDC_TOKEN, JWT_TOKEN})
        self.assertEqual(installed.bound, {OIDC_TOKEN: OIDC_ENTITY, JWT_TOKEN: JWT_ENTITY})
        for actor in (OIDC_TOKEN, JWT_TOKEN):
            self.assertTrue(any(m == 'POST' and p == auth.data(RECORD) and t == actor and b['options']['cas'] in (1, 2, 3)
                                for m, p, t, b in installed.calls if b and 'options' in b))
        self.assertEqual([b['member_entity_ids'] for m, p, _, b in installed.calls if m == 'POST' and p == GROUP_PATH],
                         [[JWT_ENTITY], sorted(FULL), [OIDC_ENTITY], sorted(FULL)])
        restored = FakeBao(installed.kv)
        self.assertIs(self.execute(restored, self.request(original)), original)
        self.assertEqual(restored.kv, installed.kv)
        self.assertEqual({p for m, p, _, _ in restored.calls if m not in {'GET', 'LIST'}}, {
            'auth/keykeeper-jwt/login', 'auth/keykeeper-oidc/login', 'sys/capabilities-self', 'auth/token/revoke-self'})
        self.assertEqual(restored.revoked, {OIDC_TOKEN, JWT_TOKEN})

    def test_method_proxies_unscoped_authority_actual_deny_and_revocation_fail(self):
        for fault in ('same-entity', 'wrong-subject', 'inherited', 'extra-policy', 'observer-broad', 'assigner-broad',
                      'wrong-login', 'different-capability', 'login-grants', 'write-method-proxy', 'legacy-allowed',
                      'cas', 'revocation', 'cached-role', 'wrong-members', 'hidden-group'):
            with self.subTest(fault=fault), self.assertRaises(RuntimeError):
                self.execute(FakeBao(fault=fault), self.request())

    def test_lost_membership_ack_is_not_replayed_or_repaired(self):
        api = FakeBao(fault='lost-group-ack')
        with self.assertRaises(RuntimeError):
            self.execute(api, self.request())
        self.assertEqual([b for m, p, _, b in api.calls if m == 'POST' and p == GROUP_PATH],
                         [{'member_entity_ids': [JWT_ENTITY]}])
        self.assertEqual(api.members, {JWT_ENTITY})

    def test_restore_refuses_missing_or_recreated_identity_and_grant_before_login(self):
        installed = FakeBao()
        original = self.execute(installed, self.request())
        for fault in ('missing-entity', 'new-alias', 'role-changed', 'cluster', 'extra-policy', 'replacement', 'wrong-version'):
            with self.subTest(fault=fault):
                api = FakeBao(installed.kv, fault)
                if fault in ('replacement', 'wrong-version'):
                    api.kv[auth.data(RECORD)] = ('1' * 64, 4 if fault == 'replacement' else 5)
                self.browser.reset_mock()
                with self.assertRaises(RuntimeError):
                    self.execute(api, self.request(original))
                if fault not in {'replacement', 'wrong-version'}:
                    self.browser.page.assert_not_called()
                self.assertFalse(any(m == 'POST' and p.startswith((auth.MOUNT + '/', 'identity/group/'))
                                     for m, p, _, _ in api.calls))

    def test_install_cas0_never_overwrites_existing_record(self):
        preexisting = {auth.data(RECORD): ('9' * 64, 1)}
        api = FakeBao(preexisting)
        with self.assertRaises(RuntimeError):
            self.execute(api, self.request())
        self.assertEqual(api.kv, preexisting)

    def test_claim_shape_and_shared_policy_examples(self):
        self.assertEqual(auth.candidate_claims(jwt(auth.MACHINE_CLIENT, JWT_SUB), auth.MACHINE_CLIENT, NOW), JWT_SUB)
        for defect in ({'aud': [auth.MACHINE_CLIENT, 'extra']}, {'exp': NOW}, {'iat': NOW - 121}, {'typ': 'ID'},
                       {'iss': 'https://other.invalid'}, {'azp': auth.CLIENT}):
            with self.subTest(defect=defect), self.assertRaises(RuntimeError):
                auth.candidate_claims(jwt(auth.MACHINE_CLIENT, JWT_SUB, **defect), auth.MACHINE_CLIENT, NOW)
        examples = Path(__file__).resolve().parents[2] / 'platform/examples/openbao/principals-v2'
        for name, expected in (('application-role', auth.APP_RULES), ('session', auth.SESSION_RULES)):
            self.assertEqual(auth.exact_policy((examples / (name + '.hcl')).read_text(), expected), expected)
        with self.assertRaises(RuntimeError):
            auth.exact_policy(render(auth.APP_RULES) * 2, auth.APP_RULES)
        with self.assertRaises(RuntimeError):
            auth.strict_json(b'{"sub":"a","sub":"b"}')

    def gate(self, request, stop=None, ready=None):
        context = self.file(request['context'], 'context.json')
        request['invocation']['contextSha256'] = context['sha256']
        intent = self.file(request['invocation'], 'intent.json')
        self.file({'schemaVersion': 2, 'invocationId': 'fixture', 'caseIntentSha256': intent['sha256'],
                   'contextSha256': context['sha256'], 'mode': 'HOST_NATIVE', 'sourceStopped': stop,
                   'privateReadiness': ready}, 'qualification-case-gate.json')

    def bundle(self, target, phase, **kwargs):
        spec = {'name': target + '-v2', 'processes': [{'id': 'bao'}, {'id': 'keycloak'}], 'networks': ['private'],
                'fragmentBinding': {'recipe': auth.RECIPE, 'phase': phase}}
        lineage = kwargs.get('lineage')
        req = {'id': target} | ({'recoveredBaoOriginal': {'sha256': kwargs['issuer']}} if lineage else {})
        bundle = self.file({'request': req, 'members': [{'spec': spec, 'runtimeFingerprint': 'a' * 64}]} |
                           ({'recoverySourceKopia': lineage} if lineage else {}))
        fixture = self.fixture | {'bundleSha256': bundle['sha256'], 'generationId': target, 'phase': phase}
        if phase == 'RESTORE':
            del fixture['assignmentToken']
        return bundle, fixture, spec

    def test_owner_pins_fixture_and_new_assertion_contract_not_historical_sharing(self):
        request = self.request()
        bundle, fixture, _ = self.bundle(SOURCE, 'INSTALL')
        request['context'] = {'fixture': self.file(fixture), 'bundle': bundle, 'endpoint': {}, 'browserTool': {}}
        self.gate(request)
        self.assertEqual(auth.admission(request)[0], fixture)
        for defect in ('legacy', 'injected', 'missing-gate', 'url'):
            with self.subTest(defect=defect):
                bad = deepcopy(request)
                if defect == 'legacy':
                    bad['invocation']['requiredAssertions'] = ['authorization-denial', 'capability-parity',
                                                               'distinct-principals', 'sharing-revocation']
                elif defect == 'injected':
                    bad['context']['humanBearerFile'] = '/legacy'
                elif defect == 'missing-gate':
                    bad['artifactDirectory'] += '/absent'
                else:
                    bad['url'] = 'https://bao:9999'
                with self.assertRaises((RuntimeError, FileNotFoundError)):
                    auth.admission(bad)

    def test_restore_admission_requires_original_snapshot_and_held_source_target_proofs(self):
        original = self.execute(FakeBao(), self.request())
        request = self.request(original)
        origin_sha, issuer_sha, ca_sha, leaf_sha = 'b' * 64, 'c' * 64, 'd' * 64, 'e' * 64
        lineage = {'generation': SOURCE, 'bundleSha256': origin_sha, 'snapshotId': 'f' * 64}
        snapshot = self.file(lineage)
        bundle, fixture, spec = self.bundle(TARGET, 'RESTORE', lineage=lineage, issuer=issuer_sha)
        age = {'sourceGeneration': SOURCE, 'targetGeneration': TARGET, 'snapshotSha256': snapshot['sha256'],
               'originalInitSha256': '1' * 64, 'localAgeIdentitySha256': '2' * 64, 'recipientSha256': '3' * 64,
               'originalIssuerResultSha256': issuer_sha}
        plan = self.file(age | {'ciphertext': {'sha256': '4' * 64}})
        custody = {'snapshot': snapshot, 'localAgePlan': plan,
                   'localAgeResult': self.file(age | {'encryptedArchiveSha256': '4' * 64,
                       'decryptedOriginalInitSha256': age['originalInitSha256'], 'nativeDecryptionVerified': True,
                       'independentOffsiteCustodyVerified': False,
                       'qualificationScope': 'LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE'}),
                   'unsealResult': self.file({'generation': TARGET, 'bundleSha256': bundle['sha256'],
                       'originalIssuerResultSha256': issuer_sha, 'localAgePlanSha256': plan['sha256'],
                       'servedLeafDerSha256': leaf_sha, 'effectiveCaSha256': ca_sha,
                       'result': 'initialized-unsealed-original-raft'})}
        (self.root / 'owner-proofs').mkdir(mode=0o700)
        stop = self.file({'schemaVersion': 2, 'snapshotSha256': snapshot['sha256'], 'fences': ['held'],
                          'source': {'id': SOURCE, 'bundleSha256': origin_sha},
                          'target': {'id': TARGET, 'bundleSha256': bundle['sha256']}}, 'owner-proofs/source-stopped.json')
        ready = self.file({'name': spec['name'], 'fingerprint': 'a' * 64, 'maintenanceId': None,
                           'statuses': [{'id': p['id'], 'state': 'running'} for p in spec['processes']]},
                          'owner-proofs/private-readiness.json')
        request['context'] = {'fixture': self.file(fixture), 'bundle': bundle, 'endpoint': {'ca': {'sha256': ca_sha}, 'leafSha256': leaf_sha},
                              'browserTool': {}, 'recovery': custody, 'sourceInvocation': 'i', 'sourceObservation': 'o'}
        self.gate(request, dict(stop, path='owner-proofs/source-stopped.json'), dict(ready, path='owner-proofs/private-readiness.json'))
        self.assertEqual(auth.admission(request)[1], RECORD)
        for key, invalid in (('sourceBundleSha256', '9' * 64), ('groupId', CONTROL_SUB), ('jwtEntityId', OIDC_ENTITY)):
            bad = deepcopy(request)
            bad['sourceOracle'][key] = invalid
            with self.assertRaises(RuntimeError):
                auth.admission(bad)
        Path(ready['path']).unlink()
        with self.assertRaises(FileNotFoundError):
            auth.admission(request)

    def test_browser_writes_limited_to_auth_and_launcher_refuses_legacy_before_intent(self):
        for verb, url, allowed in (
            ('POST', auth.ISSUER + '/login-actions/authenticate?session_code=fixture', True),
            ('POST', auth.ORIGIN + '/v1/auth/keykeeper-oidc/oidc/auth_url', True),
            ('GET', auth.ORIGIN + auth.CALLBACK_API + '?code=fixture', True),
            ('POST', auth.ORIGIN + '/v1/' + auth.data(RECORD), False),
            ('POST', auth.ORIGIN + '/v1/' + GROUP_PATH, False),
            ('POST', 'https://wrong.invalid/v1/auth/keykeeper-oidc/oidc/auth_url', False),
        ):
            route = Mock()
            route.request.method, route.request.url = verb, url
            auth.login_only(route)
            self.assertEqual(route.fallback.call_count, int(allowed))
            self.assertEqual(route.abort.call_count, int(not allowed))
        request = self.request()
        request['invocation']['requiredAssertions'] = ['authorization-denial', 'capability-parity',
                                                       'distinct-principals', 'sharing-revocation']
        result = self.root / 'result.json'
        adapter = Path(__file__).with_name('human-agent-authorization-native.py')
        argv = [sys.executable, '-B', str(adapter)]
        self.assertEqual(subprocess.run(argv + ['--help'], capture_output=True).returncode, 0)
        refused = subprocess.run(argv + ['--request', self.file(request)['path'], '--result', str(result)], capture_output=True)
        self.assertEqual(refused.returncode, 1)
        self.assertIn(b'fixture refused or uncertain', refused.stderr)
        self.assertFalse(result.exists())
        self.assertFalse((self.root / 'native-human-agent-intent.json').exists())


if __name__ == '__main__':
    unittest.main()
