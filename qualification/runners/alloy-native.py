#!/usr/bin/python3
"""Original Alloy ingest -> actual Loki owned-log query, no RESTORE POST or invented log.

Native sockets belong exclusively to A13's one-use controller: the Alloy case has a
fixed, independently admitted Loki GET cross-edge, never a generic provider proxy.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
from pathlib import Path
import re
import time
from urllib.parse import urlencode
from observability_native import NativeQualificationTransport, load_json, need, save_json


def query(run, stamp):
    need(re.fullmatch(r'obs-[a-f0-9]{12}', run) and isinstance(stamp, int) and stamp > 0,
         'Foreign original Alloy synthetic log selector')
    selector = '{job="p0v3-acceptance",run="' + run + '"}'
    return '/loki/api/v1/query_range?' + urlencode({'query': selector,
        'start': str(stamp - 1_000_000_000), 'end': str(stamp + 5_000_000_000), 'limit': '10'})


def original_log(client, oracle, tag):
    status, data = client.request('alloy', tag, 'GET', query(oracle['run'], oracle['stamp']))
    need(status == 200 and data['status'] == 'success' and data['data']['resultType'] == 'streams',
         'Real Loki did not index original Alloy log')
    matches = [(stream['stream'], row) for stream in data['data']['result'] for row in stream['values']
               if stream['stream'].get('job') == 'p0v3-acceptance' and
                  stream['stream'].get('run') == oracle['run'] and
                  row[0] == str(oracle['stamp']) and row[1] == oracle['message']]
    need(len(matches) <= 1, 'Original Alloy log duplicated or rewritten')
    if not matches:
        return None  # Real HTTP200 with empty index, not a lost native-client ACK.
    need(hashlib.sha256(matches[0][1][1].encode()).hexdigest() == oracle['messageSha256'],
         'Original Alloy log contents changed')
    return matches[0]


def workflow(request, client):
    invocation = request['invocation']; phase = invocation['binding']['phase']; context = request['context']
    need(request['schemaVersion'] == 1 and invocation['serviceId'] == 'alloy' and
         invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE' and
         phase in ('INSTALL', 'RESTORE'), 'Foreign Alloy native case')
    required = {'authorization-denial', 'foreign-source-denial', 'owned-log-forwarding'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(set(invocation['requiredAssertions']) == required, 'Alloy case requirements changed')
    root = Path(request['artifactDirectory'])
    if phase == 'INSTALL':
        need(request['sourceOracle'] is None, 'Original Alloy case inherited a restoration source')
        run = 'obs-' + hashlib.sha256(invocation['invocationId'].encode()).hexdigest()[:12]
        stamp = time.time_ns()
        message = 'P0 private original Alloy log ' + run
        oracle = {'kind': 'alloy-original-log', 'sourceGenerationId': invocation['binding']['generationId'],
                  'run': run, 'stamp': stamp, 'message': message,
                  'messageSha256': hashlib.sha256(message.encode()).hexdigest()}
        body = {'streams': [{'stream': {'job': 'p0v3-acceptance', 'run': run},
                             'values': [[str(stamp), message]]}]}
        intent_sha = save_json(root / 'alloy-source-log.intent.json', {
            'schemaVersion': 1, 'run': run, 'stamp': stamp,
            'bodySha256': hashlib.sha256(__import__('json').dumps(body, sort_keys=True,
                separators=(',', ':')).encode()).hexdigest()})
        posted, _ = client.request('alloy', 'owned-source-log-push', 'POST', '/loki/api/v1/push', body)
        need(posted in (200, 202, 204), 'Alloy accepted ACK unknown; never replay original log')
        artifacts = {'alloy-source-log.intent.json': intent_sha}
    else:
        oracle = request['sourceOracle']
        need(isinstance(oracle, dict) and oracle.get('kind') == 'alloy-original-log' and
             oracle['sourceGenerationId'] != invocation['binding']['generationId'] and
             re.fullmatch(r'obs-[a-f0-9]{12}', oracle['run']) and
             context['bootstrapReplayed'] is False and
             re.fullmatch(r'[a-f0-9]{64}', context['targetIsolationProofSha256']) and
             not (root / 'alloy-source-log.intent.json').exists(),
             'Restored Alloy may only read original log in isolated target')
        artifacts = {}
    # Bounded source-only query polling uses fresh independent one-use GET operations; no
    # uncertain POST retry, no source timestamp reset, no invented Loki success.
    for attempt in range(8):
        witness = original_log(client, oracle, 'owned-log-readback-' + str(attempt))
        if witness is not None:
            break
        if attempt == 7:
            raise ValueError('Original Alloy -> Loki log did not appear after eight successful native GETs')
        time.sleep(1)
    denial_status, _ = client.request('alloy', 'foreign-source-denial', 'GET', query(oracle['run'], oracle['stamp']),
                                      unauthorized=True)
    need(denial_status == 0, 'A foreign native network identity reached private Loki')
    artifacts['alloy-original-log.json'] = save_json(root / 'alloy-original-log.json', {
        'sourceGenerationId': oracle['sourceGenerationId'], 'run': oracle['run'],
        'stamp': oracle['stamp'], 'messageSha256': oracle['messageSha256'], 'phase': phase})
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)}, 'artifacts': artifacts}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = load_json(args.request)
        result = workflow(request, NativeQualificationTransport(request))
        save_json(args.result, result)
    except Exception:
        raise SystemExit('Actual Alloy original log or admission proof uncertain; no replay') from None


if __name__ == '__main__':
    main()
