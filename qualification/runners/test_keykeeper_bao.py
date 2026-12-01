"""Focused offline tests for native Bao case logic; no browser, CLI or service is started."""
from contextlib import contextmanager
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlencode

import keykeeper_bao as bao

SOURCE = 'q-111111111111'
TARGET = 'q-222222222222'
RECORD = 'demos/acceptance-cli-' + '0' * 24
ORIGINAL = 'protected-synthetic-original'
TOKEN = 'protected-synthetic-bao-token'
OUTSIDER_TOKEN = 'protected-synthetic-outsider-token'
MEMBER = {'actor': 'member', 'subject': '11111111-1111-4111-8111-111111111111',
          'entityId': '44444444-4444-4444-8444-444444444444'}
OUTSIDER = {'actor': 'outsider', 'subject': '22222222-2222-4222-8222-222222222222',
            'entityId': '55555555-5555-4555-8555-555555555555'}
GROUP_ID = '66666666-6666-4666-8666-666666666666'
OBSERVER_TOKEN = 'offline-keykeeper-observer-only'
ACTORS = {actor['entityId']: actor for actor in (MEMBER, OUTSIDER)}
CLUSTER = '11111111-1111-4111-8111-111111111111'
ROOT = Path(__file__).resolve().parents[1]


class NativeApi:
    def __init__(self):
        self.calls = []
        self.entity = '44444444-4444-4444-8444-444444444444'
        self.extra_permission = None
        self.bypass = None
        self.policy = bao.POLICY
        self.direct_policy = False
        self.outsider_member = False
        self.alias_mutated = False
        self.bound = {}
        self.cas = True
        self.revoked = set()
        self.doc = {'data': {'value': ORIGINAL}, 'metadata': {'version': 2, 'destroyed': False, 'deletion_time': ''}}

    def bind_actor(self, token, entity):
        self.bound[token] = entity

    def observe(self, path):
        if path == '/v1/auth/token/lookup-self':
            return {'policies': [bao.KEYKEEPER_OBSERVER], 'type': 'service', 'ttl': 500}
        if path == '/v1/sys/auth':
            return {bao.AUTH + '/': {'type': 'oidc', 'accessor': 'auth_oidc_fixture'}}
        if path == '/v1/identity/group/id/' + GROUP_ID:
            return {'id': GROUP_ID, 'type': 'internal', 'name': bao.GROUP, 'policies': [bao.POLICY],
                    'member_entity_ids': list(ACTORS) if self.outsider_member else [MEMBER['entityId']]}
        if path.startswith('/v1/identity/entity/id/'):
            entity = path.split('/')[-1]
            subject = ACTORS[entity]['subject']
            groups = [GROUP_ID] if entity == MEMBER['entityId'] else []
            return {'id': entity, 'name': 'p0-keykeeper-' + bao.sha((bao.ISSUER + '\0' + subject).encode()),
                    'metadata': {'issuer': bao.ISSUER, 'subject': subject}, 'disabled': False,
                    'group_ids': groups, 'direct_group_ids': groups, 'inherited_group_ids': [],
                    'aliases': [{'canonical_id': entity, 'mount_accessor': 'auth_oidc_fixture', 'name': subject,
                                 'id': '77777777-7777-4777-8777-777777777777' if self.alias_mutated and entity == MEMBER['entityId']
                                 else subject}]}
        if path == '/v1/auth/' + bao.AUTH + '/config':
            return {'bound_issuer': bao.ISSUER, 'oidc_discovery_url': bao.ISSUER, 'jwt_supported_algs': ['RS256'],
                    'oidc_client_id': bao.CLIENT, 'oidc_response_types': ['code'], 'oidc_response_mode': 'query'}
        if path == '/v1/auth/' + bao.AUTH + '/role/' + bao.ROLE:
            return {'role_type': 'oidc', 'user_claim': 'sub', 'bound_audiences': [bao.CLIENT], 'bound_claims_type': 'string',
                    'bound_claims': {'azp': bao.CLIENT}, 'token_policies': [bao.SESSION], 'token_no_default_policy': True,
                    'token_type': 'service', 'token_ttl': 300, 'token_explicit_max_ttl': 300,
                    'allowed_redirect_uris': [bao.UI_CALLBACK, bao.CLI_CALLBACK]}
        observer_paths = ('auth/token/lookup-self', 'sys/auth', 'identity/group/id/' + GROUP_ID,
                          'auth/' + bao.AUTH + '/config', 'auth/' + bao.AUTH + '/role/' + bao.ROLE,
                          *('identity/entity/id/' + identity for identity in ACTORS),
                          *('sys/policies/acl/' + name for name in (bao.KEYKEEPER_OBSERVER, bao.POLICY, bao.SESSION)))
        rules = {bao.POLICY: bao.APP_RULES, bao.SESSION: bao.SESSION_RULES,
                 bao.KEYKEEPER_OBSERVER: dict.fromkeys(observer_paths, ['read'])}[path.split('/')[-1]]
        return {'policy': '\n'.join(f'path "{p}" {{ capabilities = {json.dumps(caps)} }}' for p, caps in rules.items())}

    def call(self, method, path, token=None, body=None, expected=200):
        self.calls.append((method, path, token, body, expected))
        status, reply = 200, {}
        if path == '/v1/sys/seal-status':
            reply = {'initialized': True, 'sealed': False, 'type': 'shamir', 't': 2, 'cluster_id': CLUSTER}
        elif token == OBSERVER_TOKEN:
            reply = {'data': self.observe(path)}
        elif path == '/v1/auth/token/lookup-self':
            reply = {'data': {'path': bao.CALLBACK_API.removeprefix('/v1/'),
                              'policies': [bao.POLICY] if self.direct_policy else [bao.SESSION],
                              'identity_policies': [self.policy] if token == TOKEN else [], 'type': 'service',
                              'entity_id': self.entity if token == TOKEN else OUTSIDER['entityId'],
                              'meta': {'role': bao.ROLE}, 'ttl': 300}}
        elif path == '/v1/sys/capabilities-self':
            observed = bao.SESSION_RULES | ({bao.MOUNT + '/metadata': ['list'],
                        bao.MOUNT + '/metadata/' + RECORD: ['read', 'list'],
                        bao.MOUNT + '/data/' + RECORD: ['update', 'read', 'create']} if token == TOKEN else {})
            reply = {p: observed.get(p, ['deny']) for p in body['paths']}
            if self.extra_permission:
                reply[self.extra_permission] = ['read', 'sudo']
        elif path == '/v1/auth/token/revoke-self':
            self.revoked.add(token)
            status = 204
        elif self.bypass == path:
            pass
        elif path == '/v1/' + bao.data_path(RECORD) and token == TOKEN and token not in self.revoked:
            if method == 'GET':
                reply = {'data': self.doc}
            elif self.cas:
                status = 400
                reply = {'errors': ['check-and-set parameter did not match' if 'options' in body else 'check-and-set is required']}
        else:
            status = 403
        bao.need(status == expected)
        return reply


class BaoTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='offline-bao-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.api = NativeApi()
        observer = self.root / 'observer'
        fd = os.open(observer, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(OBSERVER_TOKEN.encode())
        self.observer = {'path': str(observer), 'sha256': bao.sha(OBSERVER_TOKEN.encode())}

    def file(self, name, data):
        path = self.root / name
        bao.save(path, data)
        return {'path': str(path), 'sha256': bao.sha(bao.read(path))}

    def request(self, surface='HEADLESS', restore=False):
        generation = TARGET if restore else SOURCE
        cfg = {'bundle': {'sha256': 'b' * 64}, 'member': MEMBER.copy(), 'outsider': OUTSIDER.copy(),
               'principalGroupId': GROUP_ID, 'observerToken': self.observer,
               'endpoint': {'leafSha256': 'f' * 64, 'ca': {'sha256': 'a' * 64}}, 'browserTool': {}}
        if surface == 'HEADLESS':
            cfg['baoTool'] = {}
        return {'schemaVersion': 1, 'context': cfg, 'artifactDirectory': str(self.root), 'sourceOracle': None,
                'url': bao.ORIGIN if surface == 'HEADLESS' else bao.UI,
                'invocation': {'serviceId': 'keykeeper', 'journey': 'workflow', 'surface': surface,
                               'variant': 'NATIVE' if surface == 'HEADLESS' else 'BROWSER',
                               'invocationId': 'fixture', 'requiredAssertions': sorted(bao.assertions(surface, restore)),
                               'binding': {'phase': 'RESTORE' if restore else 'INSTALL', 'generationId': generation}}}

    def execute(self, request, restore=False, record=RECORD):
        page = object()

        @contextmanager
        def pages():
            yield page

        def credential(cfg):
            return cfg['actor'], cfg['actor'] + '-synthetic-password', {'seed': cfg['actor'] + '-totp'}

        def login(_page, actor):
            return OUTSIDER_TOKEN if actor[0] == 'outsider' else TOKEN

        def run_cli(token, path, value, version, readonly):
            self.assertEqual((TOKEN, record, 2, restore), (token, path, version, readonly))
            if readonly:
                self.assertIsNone(value)
            else:
                self.api.doc['data']['value'] = value[1]
            return self.api.doc['data']['value']

        cli = Mock(record=Mock(side_effect=run_cli))
        cli.login.side_effect = login
        with patch.object(bao, 'credentials', side_effect=credential), patch.object(bao, 'ui_login', side_effect=login) as ui:
            result = bao.workflow(request, 'HEADLESS', self.api, Mock(page=pages), cli, restore, record)
            ui.assert_not_called()
            self.assertEqual(cli.login.call_count, 2)
            return result

    def test_install_and_restore_reopen_same_value_version_and_grant_without_writes(self):
        oracle = self.execute(self.request())
        self.assertEqual(oracle['version'], 2)
        self.assertEqual(oracle['valueSha256'], bao.sha(self.api.doc['data']['value'].encode()))
        serialized = json.dumps(oracle)
        for protected in (self.api.doc['data']['value'], TOKEN, OBSERVER_TOKEN, self.api.entity, 'password', 'outsider'):
            self.assertNotIn(protected, serialized)
        negative_writes = [(p, b) for method, p, _, b, _ in self.api.calls if method == 'POST' and '/data/' in p]
        self.assertEqual([{'cas': 1}, None], [b.get('options') for _, b in negative_writes])
        self.api.calls.clear()
        self.api.revoked.clear()
        restore = self.request(restore=True)
        restore['sourceOracle'] = oracle
        self.assertEqual(self.execute(restore, restore=True), oracle)
        self.assertEqual({('/v1/sys/capabilities-self', 200), ('/v1/auth/token/revoke-self', 204)},
                         {(path, status) for method, path, _, _, status in self.api.calls if method == 'POST'})
        self.assertEqual(self.api.revoked, {TOKEN, OUTSIDER_TOKEN})
        self.assertEqual(self.api.bound, {TOKEN: MEMBER['entityId'], OUTSIDER_TOKEN: OUTSIDER['entityId']})

    def test_refuses_login_grants_and_assigned_control(self):
        for defect in ('direct_policy', 'outsider_member'):
            with self.subTest(defect=defect):
                self.api = NativeApi()
                setattr(self.api, defect, True)
                with self.assertRaises(RuntimeError):
                    self.execute(self.request())

    def test_restore_refuses_changed_data_version_grant_or_admin_access(self):
        oracle = self.execute(self.request())
        restore = self.request(restore=True)
        restore['sourceOracle'] = oracle
        original = copy.deepcopy(self.api.doc)
        for defect in ('version', 'value', 'entity', 'alias', 'policy', 'capability', 'admin'):
            with self.subTest(defect=defect):
                self.api = NativeApi()
                self.api.doc = copy.deepcopy(original)
                if defect == 'version':
                    self.api.doc['metadata']['version'] = 3
                elif defect == 'value':
                    self.api.doc['data']['value'] = 'replacement'
                elif defect == 'entity':
                    self.api.entity = self.api.entity.replace('4', '5')
                elif defect == 'alias':
                    self.api.alias_mutated = True
                elif defect == 'policy':
                    self.api.policy = 'root'
                elif defect == 'capability':
                    self.api.extra_permission = 'sys/policies/acl'
                else:
                    self.api.bypass = '/v1/sys/policies/acl'
                with self.assertRaises(RuntimeError):
                    self.execute(restore, restore=True)
                self.assertFalse(any('/data/' in p and m != 'GET' for m, p, *_ in self.api.calls))

    def test_cas_and_bao_denial_are_not_inferred_from_a_token_or_status_alone(self):
        self.api.cas = False
        with self.assertRaises(RuntimeError):
            self.execute(self.request())
        self.assertTrue(self.api.revoked)
        for path in bao.forbidden_paths(RECORD):
            self.api = NativeApi()
            self.api.bypass = '/v1/' + path
            with self.assertRaises(RuntimeError):
                self.execute(self.request())

    def test_restoration_owner_proofs_bind_original_local_age_snapshot_and_both_daemons(self):
        request = self.request(restore=True)
        raw = request['context']
        request['sourceOracle'] = {'schemaVersion': 2, 'generationId': SOURCE, 'sourceBundleSha256': 'b' * 64,
                                   'path': RECORD, 'version': 2, 'valueSha256': 'a' * 64, 'grantSha256': 'c' * 64,
                                   'identitySha256': 'e' * 64,
                                   'clusterId': CLUSTER, 'callersSha256': 'd' * 64}
        lineage = {'generation': SOURCE, 'bundleSha256': 'b' * 64, 'snapshotId': 'c' * 64}
        snapshot = self.file('recovery.source.json', lineage)
        spec = {'name': TARGET + '-v2', 'processes': [{'id': 'bao'}, {'id': 'keycloak'}], 'networks': ['private'],
                'fragmentBinding': {'recipe': bao.RECIPE, 'phase': 'RESTORE'}}
        issuer = 'e' * 64
        raw['bundle'] = self.file('bundle.json', {'request': {'id': TARGET, 'recoveredBaoOriginal': {'sha256': issuer}},
                                                 'recoverySourceKopia': lineage,
                                                 'members': [{'spec': spec, 'runtimeFingerprint': 'c' * 64}]})
        refs = {'sourceGeneration': SOURCE, 'targetGeneration': TARGET, 'snapshotSha256': snapshot['sha256'],
                'originalInitSha256': 'd' * 64, 'localAgeIdentitySha256': 'a' * 64,
                'recipientSha256': 'b' * 64, 'originalIssuerResultSha256': issuer}
        plan = self.file('age-intent.json', refs | {'ciphertext': {'sha256': 'f' * 64}})
        result = refs | {'encryptedArchiveSha256': 'f' * 64, 'decryptedOriginalInitSha256': 'd' * 64,
                         'qualificationScope': 'LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE',
                         'nativeDecryptionVerified': True, 'independentOffsiteCustodyVerified': False}
        raw['recovery'] = {'snapshot': snapshot, 'localAgePlan': plan, 'localAgeResult': self.file('age.json', result),
                           'unsealResult': self.file('unseal.json', {'generation': TARGET, 'bundleSha256': raw['bundle']['sha256'],
                               'originalIssuerResultSha256': issuer, 'localAgePlanSha256': plan['sha256'],
                               'servedLeafDerSha256': 'f' * 64, 'effectiveCaSha256': 'a' * 64,
                               'result': 'initialized-unsealed-original-raft'})}
        (self.root / 'owner-proofs').mkdir(mode=0o700)
        stopped = self.file('owner-proofs/source-stopped.json', {'source': {'id': SOURCE, 'bundleSha256': 'b' * 64},
                           'target': {'id': TARGET, 'bundleSha256': raw['bundle']['sha256']}, 'schemaVersion': 2,
                           'snapshotSha256': snapshot['sha256'], 'fences': {'original-member': 'present'}})
        ready = self.file('owner-proofs/private-readiness.json', {'name': spec['name'], 'fingerprint': 'c' * 64,
                          'maintenanceId': None, 'statuses': [dict(p, state='running') for p in spec['processes']]})
        context = self.file('context.json', raw)
        request['invocation']['contextSha256'] = context['sha256']
        intent = self.file('intent.json', request['invocation'])
        gate = {'invocationId': 'fixture', 'schemaVersion': 2, 'mode': 'HOST_NATIVE',
                'caseIntentSha256': intent['sha256'], 'contextSha256': context['sha256'],
                'sourceStopped': stopped | {'path': 'owner-proofs/source-stopped.json'},
                'privateReadiness': ready | {'path': 'owner-proofs/private-readiness.json'}}
        self.file('qualification-case-gate.json', gate)
        self.assertEqual((True, RECORD), bao.admission(request, 'HEADLESS'))
        # Gate/layout and content mismatches fail before browser, CLI or native TLS can be attempted.
        for defect in ('source', 'keycloak', 'decryption', 'bootstrap'):
            with self.subTest(defect=defect):
                bad = copy.deepcopy(request)
                bad_bundle = json.loads(bao.read(raw['bundle']['path']))
                if defect == 'source':
                    bad['sourceOracle']['sourceBundleSha256'] = '9' * 64
                elif defect == 'keycloak':
                    bad_bundle['members'][0]['spec']['processes'].pop()
                elif defect == 'decryption':
                    bad['context']['recovery']['localAgeResult'] = self.file('foreign-age.json',
                        result | {'decryptedOriginalInitSha256': '9' * 64})
                else:
                    bad_bundle['request']['baoBootstrapOperation'] = 'unexpected'
                with self.assertRaises(RuntimeError):
                    bao.recovery_admission(bad, bad_bundle, gate)
        bad = copy.deepcopy(request)
        bad['context']['endpoint']['leafSha256'] = '0' * 64
        with self.assertRaises(RuntimeError):
            bao.admission(bad, 'HEADLESS')
        os.unlink(self.root / 'owner-proofs/private-readiness.json')
        with self.assertRaises(OSError):
            bao.admission(request, 'HEADLESS')

    def test_cli_commands_use_cas_stdin_and_original_version_without_system_or_write_on_restore(self):
        cli = object.__new__(bao.Cli)
        cli.command = Mock(side_effect=[{'data': {'version': 1}}, {'data': {'version': 2}}, [RECORD.split('/')[1]],
                                       {'data': {'current_version': 2}}, {'data': self.api.doc}])
        self.assertEqual(cli.record(TOKEN, RECORD, ['prior', ORIGINAL], 2, False), ORIGINAL)
        calls = cli.command.call_args_list
        self.assertEqual([b'prior', ORIGINAL.encode()], [c.kwargs['data'] for c in calls[:2]])
        self.assertTrue(all('value=-' in c.args and TOKEN not in c.args and ORIGINAL not in c.args for c in calls[:2]))
        self.assertEqual(['-cas=0', '-cas=1'], [next(a for a in c.args if a.startswith('-cas=')) for c in calls[:2]])
        cli.command.reset_mock()
        cli.command.side_effect = [[RECORD.split('/')[1]], {'data': {'current_version': 2}}, {'data': self.api.doc}]
        self.assertEqual(cli.record(TOKEN, RECORD, None, 2, True), ORIGINAL)
        self.assertEqual(['list', 'metadata', 'get'], [c.args[1] for c in cli.command.call_args_list])
        self.assertIn('-version=2', cli.command.call_args.args)

    def test_authorize_rejects_wrong_client_pkce_callback_duplicate_or_host_before_credentials(self):
        fields = {'client_id': bao.CLIENT, 'redirect_uri': bao.CLI_CALLBACK, 'scope': 'openid', 'response_type': 'code',
                  'code_challenge_method': 'S256', 'code_challenge': 'C' * 43, 'state': 'S' * 43}
        good = bao.AUTH_URL + '?' + urlencode(fields)
        self.assertEqual(bao.check_authorization(good, bao.CLI_CALLBACK), fields['state'])
        for changed in (good + '&client_id=rogue', good.replace('S256', 'plain'), good.replace('auth.datamancy.net', 'bao:8200'),
                        good.replace(bao.CLIENT, 'keykeeper-human'), good.replace('8250', '8251'), good + '#fragment'):
            with self.assertRaises(RuntimeError):
                bao.check_authorization(changed, bao.CLI_CALLBACK)
        with self.assertRaises(RuntimeError):
            bao.check_authorization(good, bao.UI_CALLBACK)

    def test_ui_record_never_opens_create_or_edit_in_restore_and_requires_native_reveal(self):
        @contextmanager
        def expecting(predicate):
            self.assertTrue(predicate(reply))
            yield Mock(value=reply)

        record = RECORD.replace('-cli-', '-ui-')
        reply = Mock(url=bao.ORIGIN + '/v1/' + bao.data_path(record), status=200)
        reply.request.method, reply.request.redirected_from = 'GET', None
        reply.json.return_value = {'data': self.api.doc}
        page = Mock(expect_response=expecting)
        session = bao.WebSession(page, bao.ISSUER, record)
        session.token, page.url = TOKEN, session.details
        reply.request.frame = page.main_frame
        reply.request.header_value.return_value = TOKEN
        self.assertEqual(ORIGINAL, bao.ui_record(session, None, 2, bao.sha(ORIGINAL.encode())))
        page.goto.assert_called_once_with(bao.UI + 'vault/secrets/' + bao.MOUNT + '/kv/' +
                                          record.replace('/', '%2F') + '/details')
        page.get_by_role.return_value.click.assert_called_once()
        page.get_by_text.assert_called_once_with(ORIGINAL, exact=True)
        page.get_by_text.return_value.wait_for.assert_called_once_with(state='visible')
        guard = page.context.route.call_args.args[1]
        route = Mock()
        route.request.url, route.request.method = bao.ORIGIN + '/v1/sys/capabilities-self', 'POST'
        guard(route)
        route.fallback.assert_called_once()
        for path in ('/v1/' + bao.data_path(record), '/v1/sys/policies/acl/example'):
            route = Mock()
            route.request.url, route.request.method = bao.ORIGIN + path, 'POST'
            guard(route)
            route.abort.assert_called_once()
            route.fallback.assert_not_called()

    def test_manifest_separates_restore_assertions_and_does_not_claim_legacy_phases(self):
        manifest = json.loads((ROOT / 'cases/manifest.json').read_text())
        cases = [case for case in manifest['cases'] if case['serviceId'] == 'keykeeper']
        self.assertEqual({case['surface'] for case in cases}, {'HEADLESS', 'WEB'})
        for case in cases:
            surface = case['surface']
            self.assertEqual(case['url'], bao.ORIGIN if surface == 'HEADLESS' else bao.UI)
            self.assertEqual(set(case['assertions']), bao.assertions(surface, False))
            self.assertEqual(set(case['restoreAssertions']), bao.assertions(surface, True))
            self.assertEqual(case['adapter'], 'runners/keykeeper-native.py')
            self.assertTrue(os.access(ROOT / case['adapter'], os.X_OK))
            self.assertIn('runners/keykeeper_bao.py', case['runnerFiles'])
            self.assertIn('runners/d05_identity_common.py', case['runnerFiles'])
        for case in manifest['cases']:
            if case['serviceId'] in {'human-agent-authorization', 'openbao'}:
                self.assertEqual(case['implementedPhases'], [])


if __name__ == '__main__':
    unittest.main()
