#!/usr/bin/python3
"""Huly native account membership + original Elasticsearch indexed collaboration readback.

Original workspace/issue/second editor come from the REAL Huly browser source
journey. This variant uses native /_accounts RPC under three separate identities,
checks the original issue's own native ES index ID/title/description/member edit,
and refuses outsider workspace selection. No generic status/health success or writes.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import quote


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_a08 = sibling('a08_collaboration.py')
_browser = sibling('huly-browser.py')


def account(transport, role, identity, original):
    _a08.require(role in {'owner', 'reader', 'outsider'} and identity['email'] == original[role] and
        re.fullmatch(r'[a-f0-9]{64}', identity['password']), 'Original Huly account changed')
    action = _a08.encoded({'id': 1, 'method': 'login', 'params':
        {'email': identity['email'], 'password': identity['password']}})
    status, data, _ = transport.request('POST', '/_accounts', action, {'Content-Type': 'application/json'})
    _a08.require(status == 200, 'Original Huly native login failed')
    login = json.loads(data, object_pairs_hook=_a08.unique)
    token = login.get('result', {}).get('token')
    _a08.require('error' not in login and isinstance(token, str) and len(token) in range(16, 8193) and
        re.fullmatch(r'[a-zA-Z0-9_.-]+', token), 'Huly native scoped login token absent')
    selection = _a08.encoded({'id': 1, 'method': 'selectWorkspace', 'params':
        {'workspaceUrl': original['workspaceUrl'], 'kind': 'external'}})
    outcome, payload, _ = transport.request('POST', '/_accounts', selection,
        {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    _a08.require(outcome == 200, 'Huly workspace selection transport uncertain')
    result = json.loads(payload, object_pairs_hook=_a08.unique)
    if role == 'outsider':
        _a08.require(result.get('error', {}).get('code', '').endswith(':Forbidden'),
            'Foreign Huly principal selected original workspace')
    else:
        granted = result.get('result')
        _a08.require('error' not in result and isinstance(granted, dict) and
            isinstance(granted.get('token'), str) and granted['token'] != token,
            'Original collaborative Huly member lost native workspace authority')
    return role != 'outsider'


def canonical_podman():
    # Exactly the canonical V2 rootful store; no caller supplied command or ambient store.
    return ['sudo', '-n', 'podman', '--remote=false',
        '--module=/mnt/media/p0-v3/runtime-stores/canonical-v2/containers.conf',
        '--root=/mnt/media/p0-v3/runtime-stores/canonical-v2/graph',
        '--runroot=/run/p0-v3-canonical-v2/store',
        '--network-config-dir=/mnt/media/p0-v3/runtime-stores/canonical-v2/networks']


def native_command(*args, stdin=None, timeout=30):
    _a08.require(timeout in range(1, 61), 'Native Elasticsearch readback deadline unbounded')
    result = subprocess.run(canonical_podman() + list(args), input=stdin,
        capture_output=True, timeout=timeout,
        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': '/nonexistent'})
    # Never put Podman inspect environment or curl --config credentials in error output.
    _a08.require(result.returncode == 0 and len(result.stdout) <= 1048576 and
        len(result.stderr) <= 4096, 'Pinned canonical Huly native index readback failed')
    return result.stdout


def index(context, original):
    container = context['elasticContainerName']; generation = context['targetGeneration']
    _a08.require(re.fullmatch(r'q-[a-f0-9]{12}', generation) and
        re.fullmatch(r'p0v3-live-[a-z0-9-]{1,120}-huly-elastic', container) and
        generation in container and
        re.fullmatch(r'[a-f0-9]{64}', context['expectedElasticImageId']),
        'Foreign Huly specialized native search engine')
    inspected = json.loads(native_command('inspect', container), object_pairs_hook=_a08.unique)
    if isinstance(inspected, list):
        _a08.require(len(inspected) == 1, 'Multiple native Elasticsearch containers')
        inspected = inspected[0]
    _a08.require(inspected['Image'].removeprefix('sha256:') == context['expectedElasticImageId'] and
        inspected['State']['Running'] is True and
        inspected['Config']['Labels']['io.p0v3.private-deployment'] ==
            context['targetDeploymentName'], 'Elasticsearch index is not owned running target')
    account = _a08.read_json(context['searchReadOnlyPrincipalFile'])
    _a08.require(account == {'username': 'huly', 'password': account.get('password')} and
                 re.fullmatch(r'[a-f0-9]{64}', account['password']),
        'Native Huly Elasticsearch read-only application principal missing')
    query = quote(original['issueTitle'], safe='')
    # curl reads its complete fixed transport configuration from stdin, never argv/env/logs.
    config = ('silent\nshow-error\ncacert="/configuration/es-ca.pem"\n'
        'user="huly:' + account['password'] + '"\n'
        'url="https://huly-elastic:9200/huly*/_search?size=20&q=' + query + '"\n')
    deadline = time.monotonic() + 55
    while time.monotonic() < deadline:
        data = native_command('exec', '-i', container, 'curl', '--config', '-', stdin=config.encode(), timeout=30)
        result = json.loads(data, object_pairs_hook=_a08.unique)
        hits = result.get('hits', {}).get('hits', [])
        _a08.require(isinstance(hits, list) and len(hits) <= 20, 'Unbounded or foreign Huly index result')
        present = [hit for hit in hits if all(value in json.dumps(hit.get('_source', {}), ensure_ascii=False)
            for value in (original['issueTitle'], original['issueDescription'], original['readerMarker']))]
        if present:
            _a08.require(len(present) == 1 and re.fullmatch(r'[a-zA-Z0-9_.:+-]{8,128}', present[0]['_id']),
                'Native Huly issue indexed under ambiguous original ID')
            return present[0]
        time.sleep(2)  # Read-only index propagation; never resubmit original issue/member edit.
    raise _a08.A08Refused('Native Huly original issue/second editor not indexed before deadline')


def execute(request):
    _a08.require(request.get('schemaVersion') == 1, 'Unknown Huly native invocation')
    invocation = request['invocation']; phase = invocation['binding']['phase']
    _a08.require(invocation['serviceId'] == 'huly' and invocation['surface'] == 'HEADLESS' and
        invocation['variant'] == 'NATIVE' and phase in ('INSTALL', 'RESTORE'),
        'Foreign Huly native journey')
    expected = {'authorization-denial', 'collaboration', 'fulltext-readback', 'membership-denial'}
    if phase == 'RESTORE': expected.update({'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})
    _a08.require(set(invocation['requiredAssertions']) == expected, 'Huly native assertions changed')
    context = request['context']
    if phase == 'RESTORE':
        oracle = request['sourceOracle']
        _a08.require(isinstance(oracle, dict) and set(oracle) == {'browserSource', 'indexId', 'indexSourceSha256'},
            'Foreign original Huly index oracle')
        _browser.validate(oracle['browserSource'])
        receipt = _a08.startup(request, oracle,
            {'huly-database-init', 'huly-elastic-config-init', 'huly-elastic-users',
             'huly-account-bootstrap', 'huly-redpanda-acl'})
        _a08.require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
            'Original Huly source index not in privately isolated target')
    else:
        _a08.require(request['sourceOracle'] is None, 'Huly install cannot adopt recovered workspace')
        original = _a08.read_json(context['hulyBrowserSourceOracleFile'])
        _browser.validate(original)
        oracle = {'browserSource': original, 'indexId': '', 'indexSourceSha256': ''}
    transport = _a08.ScopedHttps(context, 'work.datamancy.net', phase)
    users = _a08.read_json(context['hulyAccountFile'])
    _a08.require(set(users) == {'owner', 'reader', 'outsider'}, 'Original three Huly members absent')
    original = oracle['browserSource']
    _a08.require(account(transport, 'owner', users['owner'], original) and
                 account(transport, 'reader', users['reader'], original) and
                 account(transport, 'outsider', users['outsider'], original) is False,
                 'Huly actual membership/denial not preserved')
    hit = index(context, original)
    source_hash = _a08.sha(_a08.encoded(hit['_source']))
    if phase == 'INSTALL':
        oracle.update(indexId=hit['_id'], indexSourceSha256=source_hash)
    else:
        _a08.require(hit['_id'] == oracle['indexId'] and source_hash == oracle['indexSourceSha256'],
            'Native Huly original Elasticsearch document ID/bytes were reindexed or replaced')
    proof = {'phase': phase, 'originalWorkspaceId': original['workspaceId'],
        'originalIssueLink': original['issuePermalink'], 'indexedId': oracle['indexId'],
        'indexedSourceSha256': oracle['indexSourceSha256'], 'readerMarkerSha256':
            _a08.sha(original['readerMarker'].encode()), 'outsiderMembershipDenied': True}
    artifact = _a08.artifact(request['artifactDirectory'], 'huly-native-proof.json', _a08.encoded(proof))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': {'huly-native-proof.json': artifact}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        value = execute(_a08.read_json(args.request))
        _a08.artifact(Path(args.result).parent, Path(args.result).name, _a08.encoded(value))
    except Exception:
        raise SystemExit('Huly native original membership/index uncertain; preserve source, no replay') from None


if __name__ == '__main__':
    main()
