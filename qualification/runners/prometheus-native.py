#!/usr/bin/python3
"""Original Prometheus sample timestamp, real rule evaluation and historical cold query.

The frontend is reached only from A13's gated QClient through original-Host HTTPS,
Keykeeper bearer and Caddy policy; no private Prometheus socket bypass or new metric.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from pathlib import Path
import re
import time
from urllib.parse import urlencode
from observability_native import NativeQualificationTransport, load_json, need, save_json

METRIC = 'p0v3_synthetic_probe{fixture="node-exporter"}'
RULE = 'P0SyntheticMetricObserved'


def vector(client, expression, operation, at=None, empty_ok=False):
    parameters = {'query': expression}
    if at is not None:
        parameters['time'] = str(at)
    status, response = client.request('prometheus', operation, 'GET', '/api/v1/query?' + urlencode(parameters))
    need(status == 200 and response['status'] == 'success' and response['data']['resultType'] == 'vector',
         'Original Prometheus did not evaluate actual time series')
    rows = response['data']['result']
    if empty_ok and rows == []:
        return None  # Actual HTTP200 still has no indexed original sample; not a lost ACK.
    need(isinstance(rows, list) and len(rows) == 1 and rows[0]['metric']['fixture'] == 'node-exporter' and
         len(rows[0]['value']) == 2, 'Original exporter series absent/duplicated/foreign')
    return rows[0]


def rule(client, operation):
    status, response = client.request('prometheus', operation, 'GET', '/api/v1/rules?type=alert')
    need(status == 200 and response['status'] == 'success' and isinstance(response['data']['groups'], list),
         'Prometheus did not report native evaluated rules')
    found = [item for group in response['data']['groups'] for item in group['rules']
             if item.get('name') == RULE and item.get('type') == 'alerting']
    need(len(found) == 1 and found[0]['query'] == METRIC + ' == 42' and
         found[0]['labels']['scope'] == 'synthetic-only',
         'Synthetic-only Prometheus rule changed or was duplicated')
    return found[0]


def workflow(request, client):
    invocation = request['invocation']; phase = invocation['binding']['phase']; context = request['context']
    need(request['schemaVersion'] == 1 and invocation['serviceId'] == 'prometheus' and
         invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE' and
         phase in ('INSTALL', 'RESTORE'), 'Foreign Prometheus native case')
    required = {'authorization-denial', 'historical-samples', 'rule-evaluation'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(set(invocation['requiredAssertions']) == required, 'Prometheus case requirements changed')
    source = request['sourceOracle']
    if phase == 'RESTORE':
        need(isinstance(source, dict) and source.get('kind') == 'prometheus-original-sample' and
             source['sourceGenerationId'] != invocation['binding']['generationId'] and
             context['bootstrapReplayed'] is False and
             re.fullmatch(r'[a-f0-9]{64}', context['targetIsolationProofSha256']),
             'Historical Prometheus query lacks original isolated source oracle')
        instant = source['evaluationTime']
    else:
        need(source is None, 'Original Prometheus install inherited a source oracle')
        instant = None
    evaluated = None
    for attempt in range(45):
        # Choose one explicit instant per bounded INSTALL poll. RESTORE uses ONLY
        # the held original instant; both queries below get this same time= value.
        if phase == 'INSTALL':
            instant = int(time.time())
        evaluated = vector(client, METRIC, 'original-current-sample-' + str(attempt), instant,
                           empty_ok=True)
        if evaluated is not None:
            break
        if attempt == 44:
            raise ValueError('Actual Prometheus source sample never indexed within bounded scrape interval')
        time.sleep(1)
    need(float(evaluated['value'][1]) == 42.0, 'Actual synthetic exporter value changed')
    # Explicit SAME query time for both independent GETs; a scrape between
    # requests cannot silently replace the selected historical sample.
    evaluation_time = evaluated['value'][0]
    need(float(evaluation_time) == float(instant), 'Prometheus did not honor explicit evaluation time')
    raw_stamp = vector(client, 'timestamp(' + METRIC + ')', 'original-raw-sample-timestamp',
                       instant)
    sample_time = float(raw_stamp['value'][1])
    need(float(raw_stamp['value'][0]) == float(instant) and
         sample_time > 0 and sample_time <= float(instant),
         'No original recorded TSDB sample timestamp')
    if phase == 'INSTALL':
        oracle = {'kind': 'prometheus-original-sample',
                  'sourceGenerationId': invocation['binding']['generationId'],
                  'metric': METRIC, 'value': '42', 'evaluationTime': evaluated['value'][0],
                  'scrapeTime': raw_stamp['value'][1], 'ruleName': RULE}
    else:
        oracle = source
        need(oracle['metric'] == METRIC and oracle['value'] == '42' and
             oracle['scrapeTime'] == raw_stamp['value'][1] and
             float(oracle['evaluationTime']) == float(evaluated['value'][0]),
             'Cold Prometheus recreated fixture instead of retaining original TSDB sample')
    # The native rule must fire on the actual exporter series; read-only poll only after
    # successful HTTP200 and with distinct A13 one-use GET claims. No retry of lost ACK.
    for attempt in range(45):
        observed = rule(client, 'original-rule-readback-' + str(attempt))
        if observed['state'] == 'firing' and len(observed['alerts']) >= 1:
            break
        if attempt == 44:
            raise ValueError('Real Prometheus synthetic-only alert never evaluated')
        time.sleep(1)
    denied, _ = client.request('prometheus', 'unprivileged-read-denial', 'GET',
                               '/api/v1/query?' + urlencode({'query': METRIC}), unauthorized=True)
    need(denied in (401, 403), 'Unprivileged native client can query original TSDB')
    artifact = save_json(Path(request['artifactDirectory']) / 'prometheus-original-sample.json', {
        'metric': oracle['metric'], 'evaluationTime': oracle['evaluationTime'],
        'scrapeTime': oracle['scrapeTime'], 'ruleName': RULE, 'phase': phase})
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'prometheus-original-sample.json': artifact}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = load_json(args.request)
        save_json(args.result, workflow(request, NativeQualificationTransport(request)))
    except Exception:
        raise SystemExit('Prometheus original TSDB/rule or identity denied/uncertain; no reset') from None


if __name__ == '__main__':
    main()
