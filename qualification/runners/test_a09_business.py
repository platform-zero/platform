#!/usr/bin/python3
"""Injected A09 source regressions. No product, adb, browser, network or native helper is run at import."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

RUNNERS = Path(__file__).resolve().parent
sys.path.insert(0, str(RUNNERS))
import a09_business as shared


def adapter(filename):
    location = RUNNERS / filename
    spec = importlib.util.spec_from_file_location(filename.replace('-', '_').removesuffix('.py'), location)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BusinessAdapterSourceTest(unittest.TestCase):
    def artifact(self, root, name, payload):
        path = root / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as output:
            json.dump(payload, output)
        return str(path)

    def context(self, root):
        return {'origin': 'https://forgejo.datamancy.net/',
                'caFile': self.artifact(root, 'ca.pem.json', {'ca': 'source'}),
                'sourceLeafSha256': 'f' * 64,
                'ownerCredentialFile': self.artifact(root, 'owner.json',
                    {'username': 'original-owner', 'password': '1' * 64}),
                'outsiderCredentialFile': self.artifact(root, 'outsider.json',
                    {'username': 'original-outsider', 'password': '2' * 64})}

    def fake_original_ci_custody(self, root, ctx):
        # Injected unit-only terminal shape. Production C1 verifies native run/job,
        # rootless guard and imported original bytes before projecting this file.
        proofs = root / 'owner-proofs'; proofs.mkdir(mode=0o700)
        intent_sha = 'a' * 64
        record = {'schemaVersion': 1, 'intentSha256': intent_sha,
            'generation': 'q-111111111111', 'repository': 'qualified-ci-original',
            'trustedCommit': 'c' * 40, 'workflowPath': '.forgejo/workflows/test.yml',
            'workflowSha256': 'b' * 64, 'runId': 11, 'jobId': 12,
            'runnerId': 13, 'jobImageId': 'sha256:' + 'd' * 64,
            'rootlessJobCid': 'e' * 64, 'guardCreateSha256': '1' * 64,
            'guardStartSha256': '2' * 64, 'guardWaitSha256': '3' * 64,
            'nativeRunSha256': '4' * 64, 'nativeJobSha256': '5' * 64,
            'terminalSuccess': True}
        path = self.artifact(proofs, 'forgejo-original-job.json', record)
        digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        original = 'case-11111111-1111-4111-8111-111111111111'
        ctx.update(ciJobResultFile=path, ciJobResultSha256=digest,
                   ciJobIntentSha256=intent_sha, ciJobOriginalInvocationId=original)
        job = {key: record[key] for key in ('generation','repository','trustedCommit','workflowSha256',
            'runId','jobId','runnerId','jobImageId','intentSha256')}
        job.update(resultSha256=digest, originalInvocationId=original)
        return job

    def donetick_context(self, root):
        ctx = self.context(root)
        ctx['ownerCredentialFile'] = self.artifact(root, 'donetick-owner.json',
            {'username': 'owner', 'password': '1' * 64})
        ctx['outsiderCredentialFile'] = self.artifact(root, 'donetick-outsider.json',
            {'username': 'outsider', 'password': '2' * 64})
        ctx['appNonMemberCredentialFile'] = self.artifact(root, 'donetick-app.json',
            {'username': 'app-nonmember', 'password': '3' * 64})
        ctx['ownerSsoCredentialFile'] = self.artifact(root, 'donetick-owner-sso.json',
            {'username': 'owner', 'password': '4' * 64})
        ctx['appNonMemberSsoCredentialFile'] = self.artifact(root, 'donetick-app-sso.json',
            {'username': 'app-nonmember', 'password': '5' * 64})
        ctx['gatewayOutsiderSsoCredentialFile'] = self.artifact(root, 'donetick-gateway-sso.json',
            {'username': 'outsider', 'password': '6' * 64})
        ctx['appNonMemberSubject'] = 'app-nonmember'
        ctx['gatewayOutsiderSubject'] = 'outsider'
        ctx['ownerIssuerSubjectUuid'] = '00000000-0000-4000-8000-000000000001'
        ctx['appNonMemberIssuerSubjectUuid'] = '00000000-0000-4000-8000-000000000002'
        ctx['gatewayOutsiderIssuerSubjectUuid'] = '00000000-0000-4000-8000-000000000003'
        return ctx

    def request(self, root, ctx, phase='INSTALL', oracle=None):
        assertions = {'authorization-denial', 'git-commit-readback', 'isolated-ci-job', 'issue-comment-readback'}
        if phase == 'RESTORE':
            assertions |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
        return {'schemaVersion': 1, 'invocation': {'invocationId': 'case-11111111-1111-4111-8111-111111111111',
            'binding': {'phase': phase, 'generationId': 'q-111111111111' if phase == 'INSTALL' else
                        'q-222222222222'}, 'serviceId': 'forgejo', 'surface': 'HEADLESS',
            'variant': 'NATIVE', 'requiredAssertions': sorted(assertions)},
            'context': ctx, 'artifactDirectory': str(root), 'sourceOracle': oracle}

    def test_bridge_refuses_foreign_hosts_and_unstopped_source(self) -> None:
        ctx = {'caFile': '/source/ca', 'targetIsolationProofSha256': 'b' * 64,
               'bridge': {'originalHost': 'forgejo.datamancy.net', 'address': '10.203.1.15', 'port': 443,
                          'caFile': '/source/ca', 'clientNetwork': 'forgejo-web',
                          'sourceStoppedProofSha256': 'a' * 64, 'targetIsolationProofSha256': 'b' * 64}}
        self.assertEqual('10.203.1.15', shared.original_bridge(ctx, 'forgejo.datamancy.net'))
        with self.assertRaises(ValueError):
            shared.original_bridge(ctx, 'outside.example.org')
        with self.assertRaises(ValueError):
            shared.original_bridge({**ctx, 'bridge': {**ctx['bridge'],
                'sourceStoppedProofSha256': 'b' * 64}}, 'forgejo.datamancy.net')
        with self.assertRaises(ValueError):
            shared.original_bridge({**ctx, 'bridge': {**ctx['bridge'],
                'address': '127.0.0.1'}}, 'forgejo.datamancy.net')
        with self.assertRaises(ValueError):
            shared.original_bridge({**ctx, 'bridge': {**ctx['bridge'],
                'caFile': '/foreign/ca'}}, 'forgejo.datamancy.net')
        with self.assertRaises(ValueError):
            shared.original_bridge({**ctx, 'bridge': {**ctx['bridge'],
                'address': '0.0.0.0'}}, 'forgejo.datamancy.net')

    def test_browser_pin_and_original_host_scoped_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'chromium'
            binary.write_bytes(b'private injected browser bytes')
            ctx = {'origin': 'https://forgejo.datamancy.net/', 'sourceLeafSha256': 'f' * 64,
                   'browserExecutable': str(binary),
                   'browserSha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                   'caFile': '/source/ca', 'targetIsolationProofSha256': 'b' * 64}
            path, args = shared.browser_args(ctx, 'forgejo.datamancy.net', 'INSTALL')
            self.assertEqual(str(binary), path)
            self.assertFalse(any('host-resolver-rules' in item for item in args))
            ctx['bridge'] = {'originalHost': 'forgejo.datamancy.net', 'address': '10.203.1.15',
                'port': 443, 'caFile': '/source/ca', 'clientNetwork': 'forgejo-web',
                'sourceStoppedProofSha256': 'a' * 64, 'targetIsolationProofSha256': 'b' * 64}
            _, restored_args = shared.browser_args(ctx, 'forgejo.datamancy.net', 'RESTORE')
            self.assertIn('MAP forgejo.datamancy.net 10.203.1.15', ' '.join(restored_args))
            with self.assertRaises(ValueError):
                shared.browser_args(ctx, 'forgejo.datamancy.net', 'INSTALL')
            with self.assertRaises(ValueError):
                shared.browser_args({**ctx, 'browserSha256': '0' * 64}, 'forgejo.datamancy.net', 'RESTORE')

    def test_bookstack_two_original_hosts_share_one_scoped_identity_browser_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'chromium'
            binary.write_bytes(b'injected official browser pin')
            bridge = {'originalHost': 'bookstack.datamancy.net', 'address': '10.203.1.15',
                      'port': 443, 'caFile': '/protected/source-public-ca',
                      'clientNetwork': 'bookstack-guest',
                      'sourceStoppedProofSha256': 'a' * 64,
                      'targetIsolationProofSha256': 'b' * 64}
            issuer = {**bridge, 'originalHost': 'auth.datamancy.net', 'sourceLeafSha256': 'e' * 64}
            ctx = {'origin': 'https://bookstack.datamancy.net/',
                   'approvedHosts': ['auth.datamancy.net', 'bookstack.datamancy.net'],
                   'caFile': bridge['caFile'], 'sourceLeafSha256': 'f' * 64,
                   'sourceIdentityLeafSha256': 'e' * 64,
                   'targetIsolationProofSha256': 'b' * 64,
                   'browserExecutable': str(binary),
                   'browserSha256': hashlib.sha256(binary.read_bytes()).hexdigest()}
            _, install = shared.bookstack_browser_args(ctx, 'INSTALL')
            self.assertFalse(any('host-resolver-rules' in arg for arg in install))
            ctx.update(bridge=bridge, issuerBridge=issuer)
            _, restored = shared.bookstack_browser_args(ctx, 'RESTORE')
            self.assertIn('MAP bookstack.datamancy.net 10.203.1.15,MAP auth.datamancy.net 10.203.1.15',
                          restored[-1])
            with self.assertRaises(ValueError):
                shared.bookstack_browser_args({**ctx, 'issuerBridge': {**issuer, 'address': '10.203.1.16'}}, 'RESTORE')
            with self.assertRaises(ValueError):
                shared.bookstack_browser_args({**ctx, 'approvedHosts': ['*.datamancy.net']}, 'RESTORE')
            with self.assertRaises(ValueError):
                shared.bookstack_browser_args({**ctx, 'sourceIdentityLeafSha256': 'f' * 64}, 'RESTORE')

    def test_private_accounts_reject_symlinks_and_phase_drift(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ctx = self.context(root)
            self.assertEqual('original-owner', shared.sealed_account(ctx, 'ownerCredentialFile')['username'])
            alias = root / 'account-link'
            alias.symlink_to(ctx['ownerCredentialFile'])
            with self.assertRaises(ValueError):
                shared.sealed_account({**ctx, 'ownerCredentialFile': str(alias)}, 'ownerCredentialFile')
            request = self.request(root, ctx)
            self.assertEqual('INSTALL', shared.assert_case(request, 'forgejo', 'HEADLESS', {'NATIVE'},
                {'authorization-denial', 'git-commit-readback', 'isolated-ci-job', 'issue-comment-readback'})[0])
            request['invocation']['requiredAssertions'] = ['git-commit-readback']
            with self.assertRaises(ValueError):
                shared.assert_case(request, 'forgejo', 'HEADLESS', {'NATIVE'},
                    {'authorization-denial', 'git-commit-readback', 'isolated-ci-job', 'issue-comment-readback'})

    def test_original_git_commit_denial_readback_and_lost_ack_never_replay(self) -> None:
        git = adapter('forgejo-native.py')
        class FakeGit:
            def __init__(self, ctx, phase, *, lost_ack=False):
                self.phase = phase; self.lost_ack = lost_ack; self.calls = []
                self.owner = shared.sealed_account(ctx, 'ownerCredentialFile')
                self.outsider = shared.sealed_account(ctx, 'outsiderCredentialFile')
                self.content = b''
            def request(self, method, path, identity, body=None, expected=(200,)):
                self.calls.append((method, path, identity['username']))
                if self.phase == 'RESTORE' and method != 'GET':
                    raise AssertionError('restored Git object write attempted')
                if method == 'POST' and path == '/api/v1/user/repos':
                    if self.lost_ack:
                        raise ConnectionError('ack lost after repo attempt')
                    self.repo = body['name']
                    return {'name': self.repo, 'private': True, 'owner': {'login': self.owner['username']}}
                if method == 'POST' and path.endswith('/contents/README.md'):
                    self.content = base64.b64decode(body['content'])
                    return {'commit': {'sha': '3' * 40}}
                if method == 'POST' and path.endswith('/issues'):
                    return {'number': 7}
                if method == 'POST' and path.endswith('/comments'):
                    return {'id': 9}
                if method == 'GET' and path.endswith('/contents/README.md'):
                    return {'sha': '4' * 40, 'content': base64.b64encode(self.content).decode()}
                if method == 'GET' and '/git/commits/' in path:
                    return {'sha': '3' * 40}
                if method == 'GET' and path.endswith('/issues/7'):
                    return {'title': self.oracle['title']}
                if method == 'GET' and path.endswith('/issues/7/comments'):
                    return [{'id': 9, 'body': self.oracle['body']}]
                if method == 'GET' and path.endswith('/actions/runs'):
                    return {}
                if method == 'GET' and identity == self.outsider:
                    return {'message': 'Not found'}
                raise AssertionError('unreviewed Git request: ' + method + ' ' + path)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ctx = self.context(root)
            with self.assertRaises(KeyError):
                git.execute(self.request(root, ctx), lambda context, phase: FakeGit(context, phase))
            self.assertFalse((root / 'forgejo-repository-intent.json').exists())
            self.fake_original_ci_custody(root,ctx)
            with self.assertRaises(ConnectionError):
                git.execute(self.request(root, ctx), lambda context, phase: FakeGit(context, phase, lost_ack=True))
            self.assertTrue((root / 'forgejo-repository-intent.json').is_file())
            with self.assertRaises(FileExistsError):
                git.execute(self.request(root, ctx), lambda context, phase: FakeGit(context, phase))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ctx = self.context(root)
            job = self.fake_original_ci_custody(root,ctx)
            fake = FakeGit(ctx, 'INSTALL')
            # Acknowledged source IDs and private input remain only inside this injected fixture.
            original = {'owner': fake.owner['username'], 'repository': 'p0v3-' + 'a' * 24,
                        'commit': '3' * 40, 'content': 'Source Git file ' + 'a' * 24 + '\n',
                        'issue': 7, 'comment': 9, 'title': 'Source issue ' + 'a' * 24,
                        'body': 'Source comment ' + 'a' * 24, 'ciJob': job}
            fake.oracle = original; fake.content = original['content'].encode()
            ctx['bridge'] = {'originalHost': 'forgejo.datamancy.net', 'address': '10.203.1.15',
                             'port': 443, 'caFile': ctx['caFile'], 'clientNetwork': 'forgejo-web',
                             'sourceStoppedProofSha256': 'a' * 64, 'targetIsolationProofSha256': 'b' * 64}
            ctx['targetIsolationProofSha256'] = 'b' * 64
            result = git.execute(self.request(root, ctx, 'RESTORE', original),
                                 lambda context, phase: fake)
            self.assertEqual(original, result['oracle'])
            self.assertEqual({'GET'}, {call[0] for call in fake.calls})
            self.assertTrue(all(result['assertions'].values()))

    def test_original_chore_history_and_uncertain_completion_never_replayed(self) -> None:
        chores = adapter('donetick-native.py')
        class FakeChores:
            def __init__(self, ctx, phase, *, lose=False):
                self.phase = phase; self.lose = lose; self.calls = []
                self.owner = shared.sealed_account(ctx, 'ownerCredentialFile')
                self.outsider = shared.sealed_account(ctx, 'appNonMemberCredentialFile')
                self.name = ''; self.note = ''
            def login(self, account, sso_account):
                return 'o' * 32 if account == self.owner else 'x' * 32
            def gateway_denial(self, sso, uuid, chore_id):
                if sso['username'] != 'outsider' or uuid != ctx['gatewayOutsiderIssuerSubjectUuid']:
                    raise AssertionError('gateway subject mismatch')
                return 403
            def request(self, method, path, *, token=None, payload=None, expected=(200,)):
                self.calls.append((method, path))
                if self.phase == 'RESTORE' and method != 'GET':
                    raise AssertionError('chore replay')
                if method == 'POST' and path == '/api/v1/chores/':
                    self.name = payload['name']; return {'res': 7}
                if method == 'GET' and path == '/api/v1/chores/7':
                    return {'res': {'name': self.name}} if token == 'o' * 32 else {'message': 'not found'}
                if method == 'POST' and path == '/api/v1/chores/7/do':
                    self.note = payload['notes']
                    if self.lose:
                        raise ConnectionError('completion response lost')
                    return {'res': True}
                if method == 'GET' and path == '/api/v1/chores/7/history':
                    return {'res': [{'id': 9, 'notes': self.note}]}
                raise AssertionError('unexpected chore action')
        def invocation(root, ctx, phase, oracle):
            assertions = {'authorization-denial', 'chore-history', 'membership-denial'}
            if phase == 'RESTORE':
                assertions |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
            return {'schemaVersion': 1, 'invocation': {'invocationId': 'source-chore',
                'binding': {'phase': phase, 'generationId': 'q-aaaaaaaaaaaa'}, 'serviceId': 'donetick', 'surface': 'HEADLESS',
                'variant': 'NATIVE', 'requiredAssertions': sorted(assertions)},
                'context': {**ctx, 'origin': 'https://donetick.datamancy.net/',
                    'appNonMemberSubject': 'app-nonmember',
                    'gatewayOutsiderSubject': 'outsider'},
                'artifactDirectory': str(root), 'sourceOracle': oracle}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ctx = self.donetick_context(root)
            fake = FakeChores(ctx, 'INSTALL', lose=True)
            with self.assertRaises(ConnectionError):
                chores.execute(invocation(root, ctx, 'INSTALL', None), lambda *_: fake)
            self.assertTrue((root / 'donetick-create-intent.json').is_file())
            self.assertTrue((root / 'donetick-completion-intent.json').is_file())
            with self.assertRaises(FileExistsError):
                chores.execute(invocation(root, ctx, 'INSTALL', None), lambda *_: FakeChores(ctx, 'INSTALL'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ctx = self.donetick_context(root)
            fake = FakeChores(ctx, 'RESTORE')
            oracle = {'owner': 'owner', 'name': 'Original chore ' + 'a' * 24,
                      'choreId': 7, 'note': 'Original completion ' + 'a' * 24, 'completionId': 9}
            fake.name = oracle['name']; fake.note = oracle['note']
            result = chores.execute(invocation(root, ctx, 'RESTORE', oracle), lambda *_: fake)
            self.assertEqual(oracle, result['oracle'])
            self.assertEqual({'GET'}, {method for method, _ in fake.calls})
            self.assertEqual('outsider', json.loads((root / 'donetick-gateway-denial-proof.json')
                .read_text())['gatewayOutsiderSubject'])
            wrong = invocation(root, ctx, 'RESTORE', oracle)
            wrong['context']['gatewayOutsiderSubject'] = 'app-nonmember'
            with self.assertRaises(ValueError):
                chores.execute(wrong, lambda *_: fake)
            wrong = invocation(root, ctx, 'RESTORE', oracle)
            wrong['context']['appNonMemberCredentialFile'] = ctx['outsiderCredentialFile']
            with self.assertRaises(ValueError):
                chores.execute(wrong, lambda *_: fake)
            wrong = invocation(root, ctx, 'RESTORE', oracle)
            wrong['context']['appNonMemberSsoCredentialFile'] = ctx['appNonMemberCredentialFile']
            with self.assertRaises(ValueError):
                chores.execute(wrong, lambda *_: fake)

    def test_donetick_cookie_is_exact_site_only_and_never_forwards_erp_sid(self) -> None:
        class Response:
            status = 200
            def read(self, _limit): return b'{}'
        with tempfile.TemporaryDirectory() as directory:
            ctx = {**self.context(Path(directory)), 'origin': 'https://donetick.datamancy.net/'}
            seen = []
            def record(_self, method, path, *, body=None, headers=None):
                seen.append((method, path, dict(headers)))
            with mock.patch.object(shared.ssl, 'create_default_context', return_value=mock.Mock()), \
                 mock.patch.object(shared.http.client.HTTPSConnection, 'request', record), \
                 mock.patch.object(shared.http.client.HTTPSConnection, 'getresponse', return_value=Response()):
                native = shared.PrivateHostSession(ctx, 'donetick.datamancy.net', 'INSTALL')
                cookie = '_p0v3_edge=' + 'o' * 32
                native.request('GET', '/api/v1/chores/7', headers={'Cookie': cookie})
                self.assertEqual('donetick.datamancy.net', seen[-1][2]['Host'])
                self.assertEqual(cookie, seen[-1][2]['Cookie'])
                for bad in (cookie + '; sid=' + 'x' * 32, 'sid=' + 'x' * 32,
                            '_p0v3_edge=' + 'o' * 23, cookie + '\nAuthorization: token'):
                    with self.assertRaises(ValueError):
                        native.request('GET', '/api/v1/chores/7', headers={'Cookie': bad})
                foreign = shared.PrivateHostSession({**ctx, 'origin': 'https://forgejo.datamancy.net/'},
                    'forgejo.datamancy.net', 'INSTALL')
                with self.assertRaises(ValueError):
                    foreign.request('GET', '/api/v1/user', headers={'Cookie': cookie})

    def test_donetick_group_bearers_require_distinct_actual_edge_sessions(self) -> None:
        chores = adapter('donetick-native.py')
        class FakeTransport:
            def __init__(self): self.calls = []
            def request(self, method, path, *, headers, body=None, expected=(200,)):
                self.calls.append((method, path, dict(headers)))
                if path == '/api/v1/auth/login':
                    username = json.loads(body)['username']
                    self_session = '_p0v3_edge=' + ('o' if username == 'owner' else 'x') * 32
                    if headers.get('Cookie') != self_session: raise AssertionError('GROUP session replaced')
                    return {'token': ('o' if username == 'owner' else 'x') * 32}
                return {'message': 'not found'}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ctx = {**self.donetick_context(root), 'origin': chores.ORIGIN}
            transport = FakeTransport()
            with mock.patch.object(chores, 'PrivateHostSession', return_value=transport):
                native = chores.DonetickNative(ctx, 'INSTALL')
            native.group_session = lambda account: '_p0v3_edge=' + (
                'o' if account['username'] == 'owner' else 'x') * 32
            owner = shared.sealed_account(ctx, 'ownerCredentialFile')
            outsider = shared.sealed_account(ctx, 'appNonMemberCredentialFile')
            gateway = shared.sealed_account(ctx, 'outsiderCredentialFile')
            owner_sso = shared.sealed_account(ctx, 'ownerSsoCredentialFile')
            app_sso = shared.sealed_account(ctx, 'appNonMemberSsoCredentialFile')
            owner_token = native.login(owner, owner_sso)
            outsider_token = native.login(outsider, app_sso)
            self.assertNotEqual(owner_token, outsider_token)
            self.assertNotEqual(native.sessions[owner['username']][0], native.sessions[outsider['username']][0])
            native.request('GET', '/api/v1/chores/7', token=owner_token, expected=(403,))
            native.request('GET', '/api/v1/chores/7', token=outsider_token, expected=(403,))
            self.assertEqual('_p0v3_edge=' + 'o' * 32, transport.calls[-2][2]['Cookie'])
            self.assertEqual('_p0v3_edge=' + 'x' * 32, transport.calls[-1][2]['Cookie'])
            sealed = native.session_receipt(owner, outsider, gateway)
            self.assertNotEqual(sealed['ownerCookie'], sealed['appNonMemberCookie'])
            self.assertEqual('outsider', sealed['gatewayOutsiderSubject'])
            with self.assertRaises(ValueError):
                native.request('GET', '/api/v1/chores/7', token='foreign' * 8)
            with self.assertRaises(ValueError):
                native.login(owner, owner_sso)
            with mock.patch.object(chores, 'PrivateHostSession', return_value=transport):
                fake = chores.DonetickNative(ctx, 'RESTORE')
            fake.group_session = lambda account: '_p0v3_edge=' + 'o' * 32
            fake.login(owner, owner_sso)
            with self.assertRaises(ValueError):
                fake.login(outsider, app_sso)  # no shared owner SSO cookie for app non-member
            with self.assertRaises(ValueError):
                fake.login(gateway, app_sso)  # gateway outsider cannot borrow app SSO

    def test_firefly_browser_original_ids_amounts_and_owner_fail_closed(self) -> None:
        browser = adapter('firefly-iii-browser.py')
        original = {'owner': 'owner@localhost.invalid',
                    'accountUrl': 'https://firefly.datamancy.net/accounts/show/7',
                    'transactionUrl': 'https://firefly.datamancy.net/transactions/show/11',
                    'accountName': 'Original wallet ' + 'a' * 24,
                    'expenseName': 'Original expense ' + 'a' * 24,
                    'merchantName': 'Original merchant ' + 'a' * 24,
                    'firstUseOwnerName': 'Original onboarding owner ' + 'a' * 24,
                    'firstUseOutsiderName': 'Original onboarding outsider ' + 'a' * 24,
                    'firstUseOwnerUrl': 'https://firefly.datamancy.net/accounts/show/2',
                    'firstUseOutsiderUrl': 'https://firefly.datamancy.net/accounts/show/4',
                    'amount': '12.34', 'balance': '87.66'}
        browser.oracle_check(original)
        with self.assertRaises(ValueError):
            browser.oracle_check({**original, 'transactionUrl': 'https://finance.example.org/transactions/show/11'})
        with self.assertRaises(ValueError):
            browser.oracle_check({**original, 'amount': '0.00'})
        with self.assertRaises(ValueError):
            browser.oracle_check({**original, 'firstUseOutsiderUrl': original['firstUseOwnerUrl']})
        with self.assertRaises(ValueError):
            browser.oracle_check({**original, 'firstUseOwnerName': 'Recreated fixture'})
        with self.assertRaises(ValueError):
            browser.oracle_check({**original, 'merchantName': 'Original merchant ' + 'b' * 24})
        with self.assertRaises(ValueError):
            browser.oracle_check({**original, 'accountUrl': 'https://firefly.datamancy.net/accounts/show/8',
                                  'transactionUrl': 'https://firefly.datamancy.net/transactions/create/withdrawal'})
        class ReadOnlyPage:
            url = 'https://firefly.datamancy.net/'
            def __init__(self):
                self.urls = []
            def goto(self, url, **kwargs):
                self.urls.append(url)
            def get_by_text(self, text, **kwargs):
                self.text = text
                return mock.Mock()
            def evaluate(self, script, account_id):
                self.account_id = account_id
                self.script = script
                return {'name': original['firstUseOwnerName'], 'currency_code': 'EUR',
                        'current_balance': '1000.00'}
        page = ReadOnlyPage()
        self.assertEqual(original['firstUseOwnerUrl'], browser.native_first_use(
            page, original['firstUseOwnerName'], Path('/never-used'), 'owner', 'RESTORE',
            original['firstUseOwnerUrl']))
        self.assertEqual([original['firstUseOwnerUrl']], page.urls)
        self.assertEqual('2', page.account_id)
        self.assertIn("fetch('/api/v1/accounts/'+id,{headers:h})", page.script)
        with self.assertRaises(ValueError):
            browser.native_first_use(page, original['firstUseOwnerName'], Path('/never-used'),
                                     'owner', 'RESTORE', None)

    def test_donetick_exact_reviewed_release_certificate_pin_is_only_a_prerequisite(self) -> None:
        android = adapter('donetick-android.py')
        catalog = json.loads((Path(__file__).resolve().parents[1] / 'cases/android-apps.json').read_bytes())
        row, = [app for app in catalog['apps'] if 'donetick' in app['serviceIds']]
        self.assertEqual('05bd4c66650858d3f3bf4d370aaaccd872cfd85b41acaddb3e43d9214db5c920', row['sha256'])
        self.assertEqual('ef452740a2d211e427ab9a7ac6e13bcad4de6a0ac3810558d889f1fa4ecb44f3', row['signerSha256'])
        self.assertEqual(('com.donetick.app', 24), (row['packageName'], row['minApi']))
        context = {'android': {'packageName': row['packageName'], 'apkSha256': row['sha256'],
                               'signerSha256': row['signerSha256']}}
        with mock.patch.object(android.subprocess, 'run', side_effect=AssertionError('adb called')):
            self.assertEqual(row, android.pinned_client({'context': context}))
            with self.assertRaises(ValueError):
                android.pinned_client({'context': {'android': dict(context['android'], signerSha256='f' * 64)}})

    def donetick_android_phase_fixture(self, phase, variant):
        # Source-only UI boundary fixture; no guest, APK install or native phase pass.
        android = adapter('donetick-android.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog = json.loads((RUNNERS.parent / 'cases/android-apps.json').read_bytes())
            app, = [row for row in catalog['apps'] if row['serviceIds'] == ['donetick']]
            name = 'Original chore ' + 'a' * 24
            context = {'origin': android.HOST, 'android': {'serial': 'emulator-5554',
                'packageName': app['packageName'], 'apkSha256': app['sha256'],
                'signerSha256': app['signerSha256']}}
            if phase == 'RESTORE':
                context['android']['scopedBridge'] = {'originalHost': 'donetick.datamancy.net',
                    'address': '127.0.0.1', 'port': 443, 'dnsIsolationProofSha256': 'a' * 64,
                    'caAdoptionProofSha256': 'b' * 64}
            required = set(android.NATIVE) | (set(android.RESTORE) if phase == 'RESTORE' else set())
            request = {'schemaVersion': 1, 'invocation': {'invocationId': 'q-aaaaaaaaaaaa',
                'serviceId': 'donetick', 'surface': 'ANDROID', 'variant': variant,
                'binding': {'phase': phase}, 'requiredAssertions': sorted(required)},
                'url': android.HOST, 'context': context, 'artifactDirectory': str(root),
                'sourceOracle': {'owner': 'owner', 'choreName': name, 'choreId': 57}
                    if phase == 'RESTORE' else None}
            state = {'role': None, 'taps': []}
            def fake_login(ctx, pinned, identity): state['role'] = identity['username']
            def fake_visible(ctx, pattern):
                if 'log\\s*in' in pattern and any('log\\s*out' in tap for tap in state['taps']):
                    return [object()]
                return [object()] if state['role'] == 'owner' and 'Original' in pattern else []
            def fake_adb(ctx, *args, **kwargs):
                if args[-1] == 'ro.build.version.sdk': return variant[3:]
                if args[-1] == 'ro.kernel.qemu': return '1'
                return ''
            def fake_account(ctx, key):
                return {'username': 'owner' if key == 'ownerCredentialFile' else 'app-nonmember',
                        'password': 'a' * 64 if key == 'ownerCredentialFile' else 'b' * 64}
            with mock.patch.object(android, 'adb', side_effect=fake_adb), \
                 mock.patch.object(android, 'login', side_effect=fake_login), \
                 mock.patch.object(android, 'tap', side_effect=lambda ctx, pat: state['taps'].append(pat)), \
                 mock.patch.object(android, 'visible', side_effect=fake_visible), \
                 mock.patch.object(android, 'ui', return_value=[android.ET.Element('node', {'text': 'Chore ID: 57'})]), \
                 mock.patch.object(android, 'sealed_account', side_effect=fake_account), \
                 mock.patch.object(android, 'original_bridge', return_value='127.0.0.1'):
                result = android.execute(request)
            self.assertEqual(phase, json.loads((root / 'donetick-android-proof.json').read_bytes())['phase'])
            self.assertEqual(required, set(result['assertions']))
            self.assertEqual(phase == 'INSTALL', (root / 'donetick-android-intent.json').exists())
            self.assertEqual(phase == 'INSTALL', any('add chore' in tap for tap in state['taps']))
            self.assertEqual(57, result['oracle']['choreId'])

    def test_donetick_api34_install_adapter_source_only(self) -> None:
        self.donetick_android_phase_fixture('INSTALL', 'API34')

    def test_donetick_api34_restore_adapter_source_only_no_bootstrap(self) -> None:
        self.donetick_android_phase_fixture('RESTORE', 'API34')

    def test_donetick_api36_install_adapter_source_only(self) -> None:
        self.donetick_android_phase_fixture('INSTALL', 'API36')

    def test_donetick_api36_restore_adapter_source_only_no_bootstrap(self) -> None:
        self.donetick_android_phase_fixture('RESTORE', 'API36')

    def test_donetick_official_prerequisite_denies_device_before_provenance(self) -> None:
        android = adapter('donetick-android.py')
        with mock.patch.object(android.Path, 'read_bytes', return_value=b'{"apps":[]}'), \
                mock.patch.object(android.subprocess, 'run', side_effect=AssertionError('adb called')):
            with self.assertRaises(ValueError):
                android.pinned_client({'context': {'android': {}}})


if __name__ == '__main__':
    unittest.main()
