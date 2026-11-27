#!/usr/bin/python3
"""Actual Loki indexed original Alloy stream and cold historical-log readback.

Loki never creates a log fixture: the preceding Alloy case owns the ONE source POST.
Native GET/negative foreign net access are solely through A13's typed transport.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
from pathlib import Path
import re
from urllib.parse import urlencode
from observability_native import NativeQualificationTransport, load_json, need, save_json, private


def query(original):
    need(re.fullmatch(r'obs-[a-f0-9]{12}', original['run']) and
         type(original['stamp']) is int and original['stamp'] > 0 and
         re.fullmatch(r'[a-f0-9]{64}', original['messageSha256']),
         'Foreign original Alloy source stream')
    return '/loki/api/v1/query_range?' + urlencode({
        'query': '{job="p0v3-acceptance",run="' + original['run'] + '"}',
        'start': str(original['stamp'] - 1_000_000_000),
        'end': str(original['stamp'] + 5_000_000_000), 'limit': '10'})


def readback(client, original, tag):
    status, response = client.request('loki', tag, 'GET', query(original))
    need(status == 200 and response['status'] == 'success' and
         response['data']['resultType'] == 'streams', 'Real Loki query did not return a stream')
    matched = [(row, stream['stream']) for stream in response['data']['result']
               for row in stream['values'] if stream['stream'].get('job') == 'p0v3-acceptance' and
               stream['stream'].get('run') == original['run'] and row[0] == str(original['stamp'])]
    need(len(matched) == 1 and matched[0][0][1] == original['message'] and
         hashlib.sha256(matched[0][0][1].encode()).hexdigest() == original['messageSha256'],
         'Original Loki indexed log/content/labels was absent or changed')
    return matched[0]


def workflow(request, client):
    invocation = request['invocation']; phase = invocation['binding']['phase']; context = request['context']
    need(request['schemaVersion'] == 1 and invocation['serviceId'] == 'loki' and
         invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE' and
         phase in ('INSTALL', 'RESTORE'), 'Foreign Loki native case')
    required = {'authorization-denial', 'historical-log-readback', 'owned-log-query'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(set(invocation['requiredAssertions']) == required, 'Loki semantic requirements changed')
    root = Path(request['artifactDirectory'])
    if phase == 'INSTALL':
        need(request['sourceOracle'] is None and
             re.fullmatch(r'[a-f0-9]{64}', context['alloySourceOracleSha256']) and
             hashlib.sha256(private(context['alloySourceOracleFile'])).hexdigest() ==
                context['alloySourceOracleSha256'], 'Previous Alloy original source case missing')
        source_file = Path(context['alloySourceOracleFile'])
        native_file = Path(context['alloySourceObservationFile'])
        need(source_file.name == 'oracle.json' and native_file == source_file.parent / 'native-result.json' and
             re.fullmatch(r'[a-f0-9]{64}', context['alloySourceObservationSha256']) and
             hashlib.sha256(private(native_file)).hexdigest() == context['alloySourceObservationSha256'],
             'Actual prior same-cycle Alloy native result must authenticate Loki source oracle')
        observed = load_json(native_file)
        need(observed['schemaVersion'] == 2 and observed['serviceId'] == 'alloy' and
             observed['variant'] == 'NATIVE' and observed['phase'] == 'INSTALL' and
             observed['generationId'] == invocation['binding']['generationId'] and
             observed['artifacts']['oracle.json'] == context['alloySourceOracleSha256'] and
             observed['assertions'] and all(observed['assertions'].values()),
             'Loki cannot accept a fabricated or incomplete Alloy source result')
        source = load_json(source_file)
        need(source['kind'] == 'alloy-original-log' and
             source['sourceGenerationId'] == invocation['binding']['generationId'],
             'Loki may only query same original generation Alloy fixture')
        oracle = {'kind': 'loki-original-history', 'sourceGenerationId': source['sourceGenerationId'],
                  'run': source['run'], 'stamp': source['stamp'], 'message': source['message'],
                  'messageSha256': source['messageSha256'],
                  'originalAlloyOracleSha256': context['alloySourceOracleSha256']}
    else:
        oracle = request['sourceOracle']
        need(isinstance(oracle, dict) and oracle.get('kind') == 'loki-original-history' and
             oracle['sourceGenerationId'] != invocation['binding']['generationId'] and
             re.fullmatch(r'[a-f0-9]{64}', oracle['originalAlloyOracleSha256']) and
             re.fullmatch(r'[a-f0-9]{64}', context['targetIsolationProofSha256']) and
             context['bootstrapReplayed'] is False and
             not (root / 'loki-original-history.intent.json').exists(),
             'Restored Loki cannot seed its original log or bypass isolation')
    readback(client, oracle, 'original-stream-readback')
    denied, refusal = client.request('loki', 'unprivileged-network-denial', 'GET', query(oracle),
                                    unauthorized=True)
    need(denied == 0 and refusal['dropCounterAfter'] > refusal['dropCounterBefore'],
         'Foreign source can access the private original Loki log')
    proof_sha = save_json(root / 'loki-original-history.json', {
        'run': oracle['run'], 'stamp': oracle['stamp'], 'messageSha256': oracle['messageSha256'],
        'sourceGenerationId': oracle['sourceGenerationId'], 'phase': phase})
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'loki-original-history.json': proof_sha}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = load_json(args.request)
        save_json(args.result, workflow(request, NativeQualificationTransport(request)))
    except Exception:
        raise SystemExit('Original Loki log unavailable or private network admission uncertain') from None


if __name__ == '__main__':
    main()
