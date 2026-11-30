#!/usr/bin/python3
"""Real Grafana owner/viewer creation, durable dashboard and private datasource queries.

One original viewer principal is created using the sealed generation-bound viewer input
only on INSTALL. RESTORE reads the original numeric user/dashboard IDs and bytes; it
never re-creates a user, dashboard, datasource or replayed Alloy log.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlencode
from observability_native import NativeQualificationTransport, load_json, need, private, save_json

METRIC = 'p0v3_synthetic_probe{fixture="node-exporter"}'


def contents(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def accounts(client):
    status, rows = client.request('grafana', 'original-users-readback', 'GET', '/api/org/users')
    need(status == 200 and isinstance(rows, list) and len(rows) <= 1024,
         'Original Grafana organization identity readback missing')
    return rows


def verify_viewer(rows, login, user_id):
    matches = [row for row in rows if row.get('login') == login]
    need(len(matches) == 1 and type(matches[0].get('userId')) is int and
         matches[0]['userId'] == user_id and matches[0]['role'] == 'Viewer',
         'Original organization user ID or Viewer role changed')


def datasource_query(client, uid, path, tag):
    need(uid in ('p0-prometheus', 'p0-loki'), 'Foreign Grafana datasource')
    status, data = client.request('grafana', tag, 'GET', '/api/datasources/proxy/uid/' + uid + path)
    need(status == 200 and data['status'] == 'success', 'Actual Grafana datasource proxy did not query native provider')
    return data


def workflow(request, client):
    invocation = request['invocation']; phase = invocation['binding']['phase']; context = request['context']
    need(request['schemaVersion'] == 1 and invocation['serviceId'] == 'grafana' and
         invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE' and
         phase in ('INSTALL', 'RESTORE'), 'Foreign Grafana native case')
    required = {'authorization-denial', 'dashboard-query', 'role-denial'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(set(invocation['requiredAssertions']) == required, 'Grafana semantic requirements changed')
    root = Path(request['artifactDirectory'])
    viewer_file = Path(context['viewerAuthorizationFile'])
    viewer_bytes = private(viewer_file, 2048)
    need(hashlib.sha256(viewer_bytes).hexdigest() == context['viewerAuthorizationSha256'],
         'Original generation-bound Grafana viewer input changed')
    viewer = json.loads(viewer_bytes)
    need(set(viewer) == {'username', 'password', 'email'} and viewer['username'] == 'p0-observer' and
         viewer['email'] == 'p0-observer@localhost.invalid' and
         re.fullmatch(r'[a-f0-9]{64}', viewer['password']), 'Unsafe original viewer principal')
    status, ds = client.request('grafana', 'sealed-datasource-readback', 'GET', '/api/datasources')
    need(status == 200 and isinstance(ds, list) and
         sorted(row['uid'] for row in ds) == ['p0-loki', 'p0-prometheus'] and
         all(row['access'] == 'proxy' and row['readOnly'] is True for row in ds),
         'Grafana original private provisioned datasources changed')
    metric = datasource_query(client, 'p0-prometheus', '/api/v1/query?' + urlencode({'query': METRIC}),
                               'real-prometheus-proxy')
    series = metric['data']['result']
    need(metric['data']['resultType'] == 'vector' and len(series) == 1 and
         series[0]['metric']['fixture'] == 'node-exporter' and float(series[0]['value'][1]) == 42.0,
         'Grafana did not query real original Prometheus textfile series')
    if phase == 'INSTALL':
        need(request['sourceOracle'] is None, 'Original Grafana case inherited restoration authority')
        original_users = accounts(client)
        need(not any(row.get('login') == viewer['username'] for row in original_users),
             'Original viewer already exists: uncertain prior onboarding cannot replay')
        viewer_create = {'name': 'P0 private observability viewer', 'login': viewer['username'],
                         'email': viewer['email'], 'password': viewer['password']}
        viewer_attempt = save_json(root / 'grafana-viewer-create.intent.json', {
            'viewer': viewer['username'], 'credentialSha256': context['viewerAuthorizationSha256'],
            'bodySha256': contents(viewer_create), 'phase': 'INSTALL'})
        created, new_user = client.request('grafana', 'original-viewer-create', 'POST', '/api/admin/users', viewer_create)
        need(created in (200, 201) and type(new_user['id']) is int and new_user['id'] > 0,
             'Native Grafana viewer creation not accepted; never retry')
        user_id = new_user['id']
        verify_viewer(accounts(client), viewer['username'], user_id)
        uid = 'p0-' + hashlib.sha256(invocation['invocationId'].encode()).hexdigest()[:12]
        title = 'P0 original observability ' + uid
        dashboard = {'uid': uid, 'title': title, 'schemaVersion': 41,
                     'panels': [{'id': 1, 'type': 'timeseries', 'title': 'p0v3_synthetic_probe',
                                 'datasource': {'type': 'prometheus', 'uid': 'p0-prometheus'},
                                 'targets': [{'refId': 'A', 'expr': METRIC}],
                                 'gridPos': {'x': 0, 'y': 0, 'w': 12, 'h': 8}}]}
        payload = {'dashboard': dashboard, 'overwrite': False}
        dashboard_attempt = save_json(root / 'grafana-dashboard-create.intent.json', {
            'uid': uid, 'bodySha256': contents(payload), 'phase': 'INSTALL'})
        saved, posted = client.request('grafana', 'original-dashboard-create', 'POST', '/api/dashboards/db', payload)
        need(saved in (200, 201) and posted['uid'] == uid and type(posted['id']) is int and posted['id'] > 0,
             'Original Grafana dashboard creation uncertain; no retry')
        dashboard_id = posted['id']
        artifacts = {'grafana-viewer-create.intent.json': viewer_attempt,
                     'grafana-dashboard-create.intent.json': dashboard_attempt}
    else:
        oracle = request['sourceOracle']
        need(isinstance(oracle, dict) and oracle.get('kind') == 'grafana-original-dashboard' and
             oracle['sourceGenerationId'] != invocation['binding']['generationId'] and
             oracle['metricLabel'] == 'p0v3_synthetic_probe' and
             oracle['datasourceUids'] == ['p0-loki', 'p0-prometheus'] and
             oracle['viewerCredentialSha256'] == context['viewerAuthorizationSha256'] and
             context['bootstrapReplayed'] is False and
             re.fullmatch(r'[a-f0-9]{64}', context['targetIsolationProofSha256']) and
             not (root / 'grafana-viewer-create.intent.json').exists() and
             not (root / 'grafana-dashboard-create.intent.json').exists(),
             'Restored Grafana may only read original user/dashboard/source identities')
        uid = oracle['dashboardUid']; title = oracle['dashboardTitle']
        user_id = oracle['viewerUserId']; dashboard_id = oracle['dashboardId']
        verify_viewer(accounts(client), viewer['username'], user_id)
        artifacts = {}
    current, original = client.request('grafana', 'original-dashboard-readback', 'GET', '/api/dashboards/uid/' + uid)
    need(current == 200 and original['dashboard']['uid'] == uid and
         original['dashboard']['id'] == dashboard_id and original['dashboard']['title'] == title and
         original['dashboard']['panels'][0]['targets'][0]['expr'] == METRIC,
         'Actual Grafana original dashboard ID/query changed')
    dashboard_sha = contents(original['dashboard'])
    if phase == 'INSTALL':
        oracle = {'kind': 'grafana-original-dashboard',
                  'sourceGenerationId': invocation['binding']['generationId'],
                  'dashboardUid': uid, 'dashboardId': dashboard_id, 'dashboardTitle': title,
                  'dashboardSha256': dashboard_sha, 'viewerUserId': user_id,
                  'viewerCredentialSha256': context['viewerAuthorizationSha256'],
                  'metricLabel': 'p0v3_synthetic_probe', 'datasourceUids': ['p0-loki', 'p0-prometheus']}
    else:
        need(oracle['dashboardSha256'] == dashboard_sha,
             'Restored Grafana dashboard original content/permissions rewritten')
    read, visible = client.request('grafana', 'viewer-original-dashboard', 'GET',
        '/api/dashboards/uid/' + uid, principal='VIEWER')
    need(read == 200 and contents(visible['dashboard']) == dashboard_sha,
         'Authenticated original Viewer cannot read the owner dashboard')
    # A Viewer must not gain server-admin authority even if it can read the dashboard.
    # During INSTALL only, probe an already existing original UID with overwrite=false:
    # even if a policy is broken, no second dashboard can be inserted as a side effect.
    if phase == 'INSTALL':
        denied_write, _ = client.request('grafana', 'viewer-dashboard-write-denial', 'POST',
            '/api/dashboards/db', {'dashboard': {'uid': uid, 'title': title}, 'overwrite': False},
            principal='VIEWER', expect_denied=True)
        need(denied_write == 403, 'Viewer can write original Grafana dashboard')
    # /api/admin/users is a user creation POST, not a positive-control GET.
    status, stats = client.request('grafana', 'admin-stats-read', 'GET', '/api/admin/stats')
    need(status == 200 and isinstance(stats, dict) and type(stats.get('users')) is int and stats['users'] > 0,
         'Server administrator statistics not readable by original operator')
    denied, refusal = client.request('grafana', 'viewer-admin-denial', 'GET', '/api/admin/stats',
                                     principal='VIEWER', expect_denied=True)
    need(denied == 403 and isinstance(refusal, dict) and refusal.get('message'),
         'Missing signed-in Grafana application refusal')
    absent, _ = client.request('grafana', 'unprivileged-original-denial', 'GET',
                               '/api/dashboards/uid/' + uid, unauthorized=True)
    need(absent in (401, 403), 'Unprivileged client could enumerate original Grafana dashboard')
    proof = save_json(root / 'grafana-original-dashboard.json', {
        'sourceGenerationId': oracle['sourceGenerationId'], 'dashboardUid': uid,
        'viewerUserId': user_id, 'dashboardSha256': dashboard_sha, 'phase': phase})
    artifacts['grafana-original-dashboard.json'] = proof
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)}, 'artifacts': artifacts}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = load_json(args.request)
        save_json(args.result, workflow(request, NativeQualificationTransport(request)))
    except Exception:
        raise SystemExit('Grafana owner/viewer identity or dashboard original uncertain; no replay') from None


if __name__ == '__main__':
    main()
