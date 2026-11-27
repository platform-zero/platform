#!/usr/bin/env python3
"""OpenBao infrastructure case entrypoint for the retained generation owner.

The CLI admits only the native infrastructure proof contract. Legacy journal readers
remain importable for historical offline fixture inspection, not as a CLI fallback.
"""
if not __debug__:
    raise SystemExit("Optimized Python is prohibited before imports/effects")
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
from urllib.parse import urlsplit


def need(value, reason="Bao identity journey refused"):
    if not value:
        raise RuntimeError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def private(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        stat = os.fstat(fd)
        need((stat.st_mode & 0o170000) == 0o100000 and (stat.st_mode & 0o777) == 0o600 and
             stat.st_uid == os.getuid() and stat.st_nlink == 1 and 0 < stat.st_size <= 1024 * 1024)
        return os.read(fd, 1024 * 1024 + 1)
    finally:
        os.close(fd)


def persist(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        remaining = memoryview(raw)
        while remaining:
            remaining = remaining[os.write(fd, remaining):]
        os.fsync(fd)
    finally:
        os.close(fd)
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return digest(raw)


class Bao:
    def __init__(self, endpoint):
        url = urlsplit(endpoint['origin'])
        need(url.scheme == 'https' and url.hostname and url.username is None and url.password is None and
             url.path in ('', '/') and not url.query and not url.fragment and
             re.fullmatch('[a-f0-9]{64}', endpoint['leafSha256']))
        self.host, self.port, self.pin = url.hostname, url.port or 443, endpoint['leafSha256']
        self.tls = ssl.create_default_context(cadata=private(endpoint['caFile']).decode('ascii'))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.calls = []

    def call(self, method, path, token=None, body=None, status=200):
        need(re.fullmatch(r'/v1/[A-Za-z0-9/_.-]{1,180}', path) and method in {'GET', 'POST'})
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=15, context=self.tls)
        try:
            conn.connect()
            need(digest(conn.sock.getpeercert(binary_form=True)) == self.pin, 'Bao TLS identity changed')
            headers = {'Accept': 'application/json'}
            if token is not None:
                need(1 <= len(token) <= 4096 and '\r' not in token and '\n' not in token)
                headers['X-Vault-Token'] = token
            data = None if body is None else json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
            if data is not None:
                headers['Content-Type'] = 'application/json'
            conn.request(method, path, data, headers)
            response = conn.getresponse()
            raw = response.read(1024 * 1024 + 1)
            self.calls.append({'method': method, 'path': path, 'status': response.status})
            need(len(raw) <= 1024 * 1024 and response.status == status, 'Bao native API refused')
            return json.loads(raw) if raw else {}
        finally:
            conn.close()


def chain(raw):
    head = '0' * 64
    records = []
    pending = {}
    completed = set()
    for line in raw.splitlines():
        record = json.loads(line)
        seal = record.pop('sha256')
        need(record['previous'] == head and record['sequence'] == len(records) and
             seal == digest(json.dumps(record, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()),
             'Bao custody chain changed')
        operation = record.get('operation')
        need(isinstance(operation, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}', operation) and
             isinstance(record.get('binding'), dict) and record.get('phase') in {'intent', 'complete'},
             'Bao native custody record changed')
        if record['phase'] == 'intent':
            need(operation not in pending and operation not in completed, 'Replayed Bao custody intent')
            pending[operation] = record['binding']
        else:
            need(operation in pending and pending.pop(operation) == record['binding'],
                 'Bao native result has no matching durable pre-effect intent')
            completed.add(operation)
        head = seal
        records.append(record)
    need(not pending, 'Uncertain native Bao mutation is not a completed restore')
    return records


def execute(request, api_factory=Bao, restore_check=None):
    invocation = request['invocation']
    need(invocation['serviceId'] == 'openbao' and invocation['surface'] == 'HEADLESS' and
         invocation['variant'] == 'NATIVE' and invocation['journey'] == 'workflow')
    phase = invocation['binding']['phase']
    need(phase in {'INSTALL', 'RESTORE'})
    assertions = {'authorization-denial', 'ordinary-boot-sealed', 'recovery-unseal-binding',
                  'root-retirement', 'scoped-access', 'threshold-unseal'}
    if phase == 'RESTORE':
        assertions |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(set(invocation['requiredAssertions']) == assertions)
    context = request['context']
    api = api_factory(context['endpoint'])
    journal = chain(private(context['unsealJournalFile']))
    binding = context['unsealBinding']
    need(binding['generation'] == invocation['binding']['generationId'] and
         binding['endpoint'].rstrip('/') == context['endpoint']['origin'].rstrip('/') and
         binding['leafSha256'] == context['endpoint']['leafSha256'])
    unseal_action = 'bao-install-unseal' if phase == 'INSTALL' else 'bao-recovery-unseal'
    complete = [r for r in journal if r['phase'] == 'complete' and r['binding'].get('action') == unseal_action
                and r['binding'].get('recovery', {}).get('generation') == binding['generation']]
    need(len(complete) == 1 and complete[0]['binding']['recovery']['clusterId'] == binding['clusterId'],
         'No exact completed threshold unseal custody')
    if phase == 'INSTALL':
        init = [r for r in journal if r['phase'] == 'complete' and r['binding'].get('action') == 'bao-initialize'
                and r['binding'].get('generation') == binding['generation']]
        need(len(init) == 1 and type(init[0]['binding'].get('threshold')) is int and
             type(init[0]['binding'].get('shares')) is int and
             2 <= init[0]['binding']['threshold'] <= init[0]['binding']['shares'] <= 10,
             'No exact journalled first-generation Shamir initialization')

    bootstrap = [r for r in journal if r['phase'] == 'complete' and
                 r['binding'].get('action') == 'bao-bootstrap-keykeeper' and
                 r['binding'].get('clusterId') == binding['clusterId']]
    retired = [r for r in journal if r['phase'] == 'complete' and r['binding'].get('action') == 'bao-root-retirement'
               and r['binding'].get('clusterId') == binding['clusterId']]
    need(len(bootstrap) == 1 and len(retired) == 1 and
         bootstrap[0]['sequence'] < retired[0]['sequence'] and
         re.fullmatch(r'[a-f0-9]{64}', retired[0]['binding']['accessorSha256']),
         'KV/role/issuer native bootstrap must precede completed original root retirement')
    if phase == 'INSTALL':
        need(bootstrap[0]['binding']['generation'] == binding['generation'], 'Foreign generation KV bootstrap')
    state = api.call('GET', '/v1/sys/seal-status')
    need(state['initialized'] is True and state['sealed'] is False and state['cluster_id'] == binding['clusterId'] and
         state['type'] == 'shamir' and type(state['t']) is int and state['t'] >= 1)
    if phase == 'INSTALL':
        need(state['t'] == init[0]['binding']['threshold'], 'Initialized Shamir threshold changed')
    scope = private(context['scopedTokenFile']).decode().strip()
    token = api.call('GET', '/v1/auth/token/lookup-self', scope)['data']
    need(set(token['policies']) == {'keykeeper'} and token.get('ttl', 0) > 0 and token.get('accessor') and
         token.get('orphan') is True and 'root' not in token['policies'], 'Root or unleased Bao token forbidden')
    api.call('GET', '/v1/keykeeper/metadata/qualification-forbidden', status=403)
    source = request.get('sourceOracle')
    if phase == 'INSTALL':
        need(source is None)
        key = 'qualified-' + digest(invocation['invocationId'].encode())[:24]
        value = 'bao-original-' + digest(os.urandom(32))
        oracle = {'schemaVersion': 1, 'generationId': binding['generation'], 'clusterId': binding['clusterId'],
                  'key': key, 'valueSha256': digest(value.encode()), 'sourceBundleSha256': context['sourceBundleSha256']}
        raw = private(context['sourceBundleFile'])
        need(digest(raw) == oracle['sourceBundleSha256'] and json.loads(raw)['request']['id'] == binding['generation'])
        # The caller's durable intent file is created before this first external mutation.
        api.call('POST', '/v1/keykeeper/data/' + key, scope, {'data': {'value': value}}, status=200)
    else:
        need(isinstance(source, dict) and source.get('schemaVersion') == 1 and
             source.get('generationId') != binding['generation'] and source.get('clusterId') == binding['clusterId'] and
             re.fullmatch(r'qualified-[a-f0-9]{24}', source.get('key', '')) and
             re.fullmatch(r'[a-f0-9]{64}', source.get('valueSha256', '')))
        oracle = source
        need(bootstrap[0]['binding']['generation'] == oracle['generationId'],
             'Cold recovery must retain source native KV bootstrap, not reinstall it')
        reissued = [r for r in journal if r['phase'] == 'complete' and
                    r['binding'].get('action') == 'bao-recover-keykeeper-issuer' and
                    r['binding'].get('generation') == binding['generation'] and
                    r['binding'].get('sourceGeneration') == oracle['generationId'] and
                    r['binding'].get('clusterId') == binding['clusterId'] and
                    r['binding'].get('sourceRecoveryCustodySha256') == context['originalRecoveryCustodySha256']]
        need(len(reissued) == 1 and re.fullmatch(r'[a-f0-9]{64}', context['originalRecoveryCustodySha256']),
             'Aged cold recovery requires original AppRole custody and a new scoped issuer')
        need(restore_check is not None)
        observed = restore_check(context, invocation, oracle)
        need(observed == {'restore-isolation': True, 'bootstrap-not-replayed': True})
    stored = api.call('GET', '/v1/keykeeper/data/' + oracle['key'], scope)['data']
    need(stored['metadata']['version'] >= 1 and
         digest(stored['data']['value'].encode()) == oracle['valueSha256'] and
         api.call('GET', '/v1/sys/seal-status')['cluster_id'] == oracle['clusterId'],
         'Original encrypted raft value or cluster changed')
    return {key: True for key in assertions}, oracle, api.calls


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        import openbao_infra as infra
        raw = infra.private(args.request, 1048576)
        request = infra.load(raw)
        root = Path(request['artifactDirectory'])
        infra.directory(root)
        need(Path(args.request) == root / 'adapter-request.json' and
             Path(args.result) == root / 'adapter-result.json' and not os.path.lexists(args.result))
        invocation = request['invocation']
        attempt = persist(root / 'bao-native-attempt.json', {'invocationId': invocation['invocationId'],
                                                             'requestSha256': digest(raw)})
        assertions, oracle, readback = infra.execute(request)
        proof = root / 'bao-native-readback.json'
        proof_sha = persist(proof, readback)
        persist(args.result, {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
                             'assertions': assertions, 'oracle': oracle,
                             'artifacts': {proof.name: proof_sha, 'bao-native-attempt.json': attempt}})
    except (Exception, KeyboardInterrupt):
        print('Bao native infrastructure refused; retain attempt and owner evidence', file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == '__main__':
    main()
