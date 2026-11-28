#!/usr/bin/python3
"""Native Forgejo repository, Git commit and issue workflow against the original private site.

No bootstrap user creation, credential reset, installation or external URL is performed here.
INSTALL writes durable attempted intents before each state-changing request; lost ACK never retries.
RESTORE only GETs original IDs. Control must supply a stopped-source, scoped target bridge.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import base64
import hashlib
import http.client
import json
import socket
from pathlib import Path
import re
import ssl
from urllib.parse import quote
from a09_business import assert_case, decode, original_bridge, original_leaf, private, require, save, sealed_account

ORIGIN = 'https://forgejo.datamancy.net/'
NATIVE = {'git-commit-readback', 'issue-comment-readback', 'isolated-ci-job', 'authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


class ForgejoNative:
    def __init__(self, context, phase):
        require(context['origin'] == ORIGIN, 'foreign Git hostname')
        self.phase = phase
        self.leaf = original_leaf(context)
        self.ca = ssl.create_default_context(cadata=private(context['caFile']).decode())
        self.address = 'forgejo.datamancy.net'
        if phase == 'RESTORE':
            self.address = original_bridge(context, 'forgejo.datamancy.net')
        else:
            require(context.get('bridge') is None, 'install must not redirect original Git hostname')
        self.owner = sealed_account(context, 'ownerCredentialFile', user_pattern=r'[a-z][a-z0-9-]{2,40}')
        self.outsider = sealed_account(context, 'outsiderCredentialFile', user_pattern=r'[a-z][a-z0-9-]{2,40}')
        require(self.owner['username'] != self.outsider['username'], 'denial identity equals source owner')

    def request(self, method, path, identity, body=None, expected=(200,)):
        require(method in {'GET', 'POST', 'PUT'} and path.startswith('/api/v1/') and
                not any(part in path for part in ('..', '%2f', '#', '?', '\\')),
                'unsafe native Forgejo path')
        require(self.phase != 'RESTORE' or method == 'GET', 'cold Forgejo must never create source state')
        auth = base64.b64encode((identity['username'] + ':' + identity['password']).encode()).decode()
        class PinnedConnection(http.client.HTTPSConnection):
            def connect(scoped):
                raw = socket.create_connection((self.address, 443), scoped.timeout)
                try:
                    scoped.sock = scoped._context.wrap_socket(raw, server_hostname='forgejo.datamancy.net')
                    require(hashlib.sha256(scoped.sock.getpeercert(binary_form=True)).hexdigest() == self.leaf,
                            'Git TLS leaf differs from original certificate')
                except BaseException:
                    raw.close()
                    raise
        connection = PinnedConnection('forgejo.datamancy.net', 443, context=self.ca, timeout=20)
        raw = None if body is None else json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
        headers = {'Host': 'forgejo.datamancy.net', 'Authorization': 'Basic ' + auth,
                   'Accept': 'application/json', 'Cache-Control': 'no-store'}
        if raw is not None:
            headers['Content-Type'] = 'application/json'
        try:
            connection.request(method, path, body=raw, headers=headers)
            response = connection.getresponse()
            data = response.read(1048577)
            require(len(data) <= 1048576 and response.status in expected,
                    'native Forgejo response uncertain or denied')
            return decode(data) if data else {}
        finally:
            connection.close()


def oracle_check(oracle):
    require(isinstance(oracle, dict) and set(oracle) ==
            {'owner', 'repository', 'commit', 'content', 'issue', 'comment', 'title', 'body', 'ciJob'},
            'foreign original Git oracle')
    require(re.fullmatch(r'[a-z][a-z0-9-]{2,40}', oracle['owner']) and
            re.fullmatch(r'p0v3-[a-f0-9]{24}', oracle['repository']) and
            re.fullmatch(r'[a-f0-9]{40}', oracle['commit']) and
            isinstance(oracle['issue'], int) and oracle['issue'] > 0 and
            isinstance(oracle['comment'], int) and oracle['comment'] > 0 and
            re.fullmatch(r'Source Git file [a-f0-9]{24}\n', oracle['content']) and
            re.fullmatch(r'Source issue [a-f0-9]{24}', oracle['title']) and
            re.fullmatch(r'Source comment [a-f0-9]{24}', oracle['body']) and
            isinstance(oracle['ciJob'], dict) and
            set(oracle['ciJob']) == {'generation', 'repository', 'trustedCommit', 'workflowSha256',
                                    'runId', 'jobId', 'runnerId', 'jobImageId', 'intentSha256',
                                    'resultSha256', 'originalInvocationId'}, 
            'original repository identifiers or content invalid')


def verified_ci_job(context, invocation, source_oracle):
    path = Path(context['ciJobResultFile'])
    require(path.name == 'forgejo-original-job.json' and path.parent.name == 'owner-proofs' and
            re.fullmatch(r'[a-f0-9]{64}', context['ciJobResultSha256']), 'Foreign original CI job file')
    raw = private(path)
    require(hashlib.sha256(raw).hexdigest() == context['ciJobResultSha256'], 'Original CI job changed')
    result = decode(raw)
    require(isinstance(result, dict) and set(result) == {'schemaVersion', 'intentSha256', 'generation',
            'repository', 'trustedCommit', 'workflowPath', 'workflowSha256', 'runId', 'jobId',
            'runnerId', 'jobImageId', 'rootlessJobCid', 'guardCreateSha256', 'guardStartSha256',
            'guardWaitSha256', 'nativeRunSha256', 'nativeJobSha256', 'terminalSuccess'} and
            result['schemaVersion'] == 1 and result['terminalSuccess'] is True and
            result['intentSha256'] == context['ciJobIntentSha256'] and
            re.fullmatch(r'q-[a-f0-9]{12}', result['generation']) and
            re.fullmatch(r'[a-f0-9]{40}', result['trustedCommit']) and
            re.fullmatch(r'\.forgejo/workflows/[a-z0-9_-]+\.ya?ml', result['workflowPath']) and
            re.fullmatch(r'sha256:[a-f0-9]{64}', result['jobImageId']) and
            all(re.fullmatch(r'[a-f0-9]{64}', result[k]) for k in ('intentSha256', 'workflowSha256',
                'rootlessJobCid', 'guardCreateSha256', 'guardStartSha256',
                'guardWaitSha256', 'nativeRunSha256', 'nativeJobSha256')) and
            all(type(result[k]) is int and result[k] > 0 for k in ('runId', 'jobId', 'runnerId')),
            'No exact successful post-start original isolated CI job')
    original_id = context['ciJobOriginalInvocationId']
    require(re.fullmatch(r'case-[a-f0-9-]{36}', original_id) and
            (invocation['binding']['phase'] != 'INSTALL' or
             original_id == invocation['invocationId'] and
             result['generation'] == invocation['binding']['generationId']),
            'CI result has no original case binding')
    proof = {k: result[k] for k in ('generation', 'repository', 'trustedCommit', 'workflowSha256',
        'runId', 'jobId', 'runnerId', 'jobImageId', 'intentSha256')}
    proof.update(resultSha256=context['ciJobResultSha256'], originalInvocationId=original_id)
    if invocation['binding']['phase'] == 'RESTORE':
        require(result['generation'] != invocation['binding']['generationId'] and
                source_oracle is not None and source_oracle.get('ciJob') == proof,
                'Imported CI job differs from original stopped source')
    return proof


def execute(request, client_factory=ForgejoNative):
    invocation = request['invocation']; phase = invocation['binding']['phase']
    phase, required = assert_case(request, 'forgejo', 'HEADLESS', {'NATIVE'}, NATIVE)
    ctx = request['context']; client = client_factory(ctx, phase)
    # Execution-only post-start source: no result => no case-created mutations.
    # Source sealing and CI registration never demand a future job ACK.
    job = verified_ci_job(ctx, invocation, request.get('sourceOracle'))
    directory = Path(request['artifactDirectory']); owner = client.owner
    if phase == 'INSTALL':
        require(request['sourceOracle'] is None, 'install inherited source oracle')
        import secrets
        nonce = secrets.token_hex(12); repo = 'p0v3-' + nonce
        content = 'Source Git file ' + nonce + '\n'; title = 'Source issue ' + nonce
        body = 'Source comment ' + nonce
        save(directory / 'forgejo-repository-intent.json', {'repo': repo, 'owner': owner['username']})
        created = client.request('POST', '/api/v1/user/repos', owner,
                                 {'name': repo, 'private': True, 'auto_init': False}, (201,))
        require(created.get('name') == repo and created.get('private') is True and
                created.get('owner', {}).get('login') == owner['username'], 'original private repo not acknowledged')
        path = '/api/v1/repos/' + quote(owner['username']) + '/' + repo
        save(directory / 'forgejo-commit-intent.json', {'repo': repo, 'contentSha256': hashlib.sha256(content.encode()).hexdigest()})
        committed = client.request('POST', path + '/contents/README.md', owner,
            {'message': 'Original private commit', 'content': base64.b64encode(content.encode()).decode()}, (201,))
        commit = committed['commit']['sha']
        save(directory / 'forgejo-issue-intent.json', {'repo': repo, 'title': title})
        issue = client.request('POST', path + '/issues', owner, {'title': title, 'body': 'Private original issue'}, (201,))
        issue_number = issue['number']
        save(directory / 'forgejo-comment-intent.json', {'repo': repo, 'issue': issue_number, 'body': body})
        comment = client.request('POST', path + '/issues/' + str(issue_number) + '/comments', owner,
                                 {'body': body}, (201,))
        oracle = {'owner': owner['username'], 'repository': repo, 'commit': commit, 'content': content,
                  'issue': issue_number, 'comment': comment['id'], 'title': title, 'body': body,
                  'ciJob': job}
    else:
        oracle = request['sourceOracle']; oracle_check(oracle)
        require(ctx['targetIsolationProofSha256'] == ctx['bridge']['targetIsolationProofSha256'] and
                oracle['owner'] == owner['username'], 'source identity/isolation changed')
        path = '/api/v1/repos/' + quote(oracle['owner']) + '/' + oracle['repository']
    oracle_check(oracle)
    file = client.request('GET', path + '/contents/README.md', owner)
    require(file.get('sha') and base64.b64decode(file['content']) == oracle['content'].encode(),
            'original Git file/content changed')
    commit = client.request('GET', path + '/git/commits/' + oracle['commit'], owner)
    require(commit.get('sha') == oracle['commit'], 'original Git commit identity changed')
    issue = client.request('GET', path + '/issues/' + str(oracle['issue']), owner)
    comments = client.request('GET', path + '/issues/' + str(oracle['issue']) + '/comments', owner)
    require(issue['title'] == oracle['title'] and
            any(item.get('id') == oracle['comment'] and item.get('body') == oracle['body'] for item in comments),
            'original issue/comment not restored')
    denied = client.request('GET', path, client.outsider, expected=(403, 404))
    require(not denied.get('private'), 'outsider learned original private repository')
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)}, 'artifacts': {
                'forgejo-native-proof.json': save(directory / 'forgejo-native-proof.json',
                    {'sourceCommit': oracle['commit'], 'sourceIssue': oracle['issue'], 'phase': phase,
                     'originalCiJobResultSha256': job['resultSha256'], 'originalCiRunId': job['runId']})}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = decode(private(args.request))
        value = execute(request)
        save(args.result, value)
    except Exception:
        raise SystemExit('Native Git outcome uncertain: retain intents and source, never replay') from None


if __name__ == '__main__':
    main()
