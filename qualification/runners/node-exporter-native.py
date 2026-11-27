#!/usr/bin/python3
"""Actual node-exporter mTLS textfile scrape, no host collector, exact cold readback.

No host process/network/mount probing by this adapter; A13 alone owns target-local
socket and records real TLS client-certificate failure for unauthorized identities.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
from pathlib import Path
import re
from observability_native import NativeQualificationTransport, load_json, need, save_json

PROBE = 'p0v3_synthetic_probe{fixture="node-exporter"} 42'


def fixture(text):
    need(isinstance(text, str) and 0 < len(text) <= 1048576 and PROBE in text.splitlines(),
         'Original textfile fixture not returned by real mTLS exporter')
    names = [line for line in text.splitlines() if line and not line.startswith('#')]
    need(len([line for line in names if line.startswith('p0v3_synthetic_probe{')]) == 1 and
         not any(line.startswith(('node_cpu_seconds_total', 'node_filesystem_', 'node_memory_',
                                  'node_network_', 'node_disk_')) for line in names),
         'Default host telemetry enabled or original synthetic fixture duplicated')
    return hashlib.sha256((PROBE + '\n').encode()).hexdigest()


def workflow(request, client):
    invocation = request['invocation']; phase = invocation['binding']['phase']; context = request['context']
    need(request['schemaVersion'] == 1 and invocation['serviceId'] == 'node-exporter' and
         invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE' and
         phase in ('INSTALL', 'RESTORE'), 'Foreign node-exporter native case')
    required = {'authenticated-scrape', 'authorization-denial', 'host-collector-denial', 'synthetic-metrics'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(set(invocation['requiredAssertions']) == required, 'Exporter semantics changed')
    tls = context['nodeTls']
    need(set(tls) == {'caFile', 'caSha256', 'clientCertFile', 'clientCertSha256',
                     'clientKeyFile', 'clientKeySha256', 'serverLeafSha256'} and
         all(re.fullmatch(r'[a-f0-9]{64}', tls[field]) for field in
             ('caSha256', 'clientCertSha256', 'clientKeySha256', 'serverLeafSha256')),
         'Generation-bound original node exporter PKI required')
    status, exposition = client.request('node-exporter', 'original-textfile-scrape', 'GET', '/metrics')
    need(status == 200, 'Native mTLS exporter did not return actual metrics')
    sample_sha = fixture(exposition)
    if phase == 'INSTALL':
        need(request['sourceOracle'] is None, 'Exporter install inherited source restoration')
        oracle = {'kind': 'node-exporter-original', 'sourceGenerationId': invocation['binding']['generationId'],
                  'metric': 'p0v3_synthetic_probe', 'sampleSha256': sample_sha,
                  'caSha256': tls['caSha256'], 'serverLeafSha256': tls['serverLeafSha256'],
                  'clientCertSha256': tls['clientCertSha256'], 'clientKeySha256': tls['clientKeySha256'],
                  'targetProcessId': 'node', 'fixtureValue': 42}
    else:
        oracle = request['sourceOracle']
        need(isinstance(oracle, dict) and oracle.get('kind') == 'node-exporter-original' and
             oracle['sourceGenerationId'] != invocation['binding']['generationId'] and
             oracle['sampleSha256'] == sample_sha and oracle['caSha256'] == tls['caSha256'] and
             oracle['serverLeafSha256'] == tls['serverLeafSha256'] and
             oracle['clientCertSha256'] == tls['clientCertSha256'] and
             oracle['clientKeySha256'] == tls['clientKeySha256'] and
             oracle['targetProcessId'] == 'node' and
             oracle['metric'] == 'p0v3_synthetic_probe' and oracle['fixtureValue'] == 42 and
             context['bootstrapReplayed'] is False and
             re.fullmatch(r'[a-f0-9]{64}', context['targetIsolationProofSha256']),
             'Restored exporter fabricated fresh PKI, sample, or initial seed')
    denied, alert = client.request('node-exporter', 'foreign-client-mtls-denial', 'GET', '/metrics', unauthorized=True)
    need(denied == 0 and alert['path'] == '/metrics' and
         alert['expectedServerLeafSha256'] == oracle['serverLeafSha256'],
         'Exporter mTLS actually accepted a client without scoped certificate')
    evidence = {'phase': phase, 'sourceGenerationId': oracle['sourceGenerationId'],
                'sampleSha256': sample_sha, 'caSha256': oracle['caSha256'],
                'nativeTlsAlertCode': alert['alertCode']}
    artifact = save_json(Path(request['artifactDirectory']) / 'node-original-mtls.json', evidence)
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'node-original-mtls.json': artifact}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = load_json(args.request)
        save_json(args.result, workflow(request, NativeQualificationTransport(request)))
    except Exception:
        raise SystemExit('Original exporter PKI, metric or TLS denial not observed; no reset') from None


if __name__ == '__main__':
    main()
