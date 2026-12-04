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


if __name__ == '__main__':
    unittest.main()
