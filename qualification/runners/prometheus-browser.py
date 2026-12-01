#!/usr/bin/env python3
"""Real Chromium Prometheus UI query against original private synthetic samples via Keykeeper."""
if not __debug__:
    raise SystemExit('Optimized Python is prohibited before imports/effects')
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit, urlencode
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

HOST = 'metrics.datamancy.net'
AUTH = 'auth.datamancy.net'
QUERY = 'p0v3_synthetic_probe{fixture="node-exporter"}'
RULE = 'P0SyntheticMetricObserved'


def need(yes, message):
    if not yes:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def private(path, expected, limit=16384):
    source = Path(path)
    need(source.is_absolute() and not source.is_symlink() and source.is_file() and
         (source.stat().st_mode & 0o777) == 0o600 and source.stat().st_uid == os.getuid() and
         source.stat().st_size in range(1, limit + 1), 'Only mode-600 original identity input allowed')
    value = source.read_bytes()
    need(digest(value) == expected and re.fullmatch('[a-f0-9]{64}', expected), 'Identity bytes changed')
    return value


def directory(path):
    root = Path(path)
    need(root.is_absolute() and root.resolve() == root and root.is_dir() and
         not root.is_symlink() and root.stat().st_uid == os.getuid() and
         (root.stat().st_mode & 0o777) == 0o700, 'Private browser artifact directory required')
    return root


def put(root, filename, value):
    fd = os.open(root / filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        need(os.write(fd, value) == len(value), 'Partial original browser evidence')
        os.fsync(fd)
    finally:
        os.close(fd)
    return root / filename


def pin_browser(context):
    binary = Path(context['browserExecutable'])
    need(binary.is_absolute() and not binary.is_symlink() and binary.is_file() and
         digest(binary.read_bytes()) == context['browserSha256'], 'Official browser build is not pinned')
    return binary


def subject_token(context, key):
    raw = private(context[key + 'BearerFile'], context[key + 'BearerSha256'], 8192)
    token = raw.decode('ascii').strip()
    need(re.fullmatch(r'[A-Za-z0-9_.-]{100,8192}', token) and token.count('.') == 2 and
         re.fullmatch(r'[a-f0-9-]{36}', context[key + 'Subject']),
         'Original Keykeeper subject token and role binding required')
    claims = json.loads(base64.urlsafe_b64decode(token.split('.')[1] + '=' * (-len(token.split('.')[1]) % 4)))
    need(claims.get('sub') == context[key + 'Subject'] and
         claims.get('iss') == 'https://auth.datamancy.net/realms/p0v3',
         'Original Keycloak subject must match actual Keykeeper-verified bearer')
    return token


def gate(root, invocation):
    expected = os.environ.get('P0V3_QCLIENT_GATE_SHA256', '')
    need(re.fullmatch(r'[a-f0-9]{64}', expected) and
         os.environ.get('P0V3_QCLIENT_INVOCATION_ID') == invocation['invocationId'],
         'No one-use physical qualification-client gate was injected')
    raw = private(root / 'qualification-client-gate.json', expected, 16384)
    claim = json.loads(raw)
    need(claim['invocationId'] == invocation['invocationId'] and
         re.fullmatch(r'[a-f0-9]{64}', claim['nativeContainerId']) and
         claim['nativeContainerId'] == os.environ.get('P0V3_QCLIENT_CONTAINER_ID') and
         all(re.fullmatch(r'[a-f0-9]{64}', claim[key]) for key in ('requestSha256', 'policySha256')),
         'Original browser was not a child of its pinned client namespace')
    return expected


def route_original(page, host):
    def route_original_host(route):
        parsed = urlsplit(route.request.url)
        if (parsed.scheme != 'https' or parsed.hostname not in {host, AUTH} or
                parsed.port is not None or parsed.username is not None or parsed.password is not None):
            route.abort()
        elif parsed.hostname == AUTH:
            # A bearer for the protected product must never be forwarded to the
            # identity provider during an actual unauthenticated redirect.
            clean = {key: value for key, value in route.request.headers.items()
                     if key.lower() not in {'authorization', 'cookie'}}
            route.continue_(headers=clean)
        else:
            route.continue_()
    page.route('**/*', route_original_host)


def denied_browser(instance, url, outsider, host, forbidden=()):
    # A fresh context cannot inherit owner cookies, localStorage or any original success.
    context = instance.new_context(ignore_https_errors=False, service_workers='block', accept_downloads=False,
        extra_http_headers={'Authorization': 'Bearer ' + outsider} if outsider else {})
    page = context.new_page(); route_original(page, host)
    response = page.goto(url, wait_until='domcontentloaded')
    code = response.status if response is not None else 0
    if outsider is not None:
        # Necessary response check, not independent proof the supplied identity
        # has a working gateway session. Never count an anonymous login here.
        need(code == 403 and page.url == url, 'Excluded subject requires product refusal')
    else:
        need((code in (401, 403) and page.url == url) or
             page.url.startswith('https://auth.datamancy.net/realms/p0v3/'),
             'Anonymous refusal or original auth redirect required')
    visible = page.locator('body').inner_text()
    need(QUERY not in visible and RULE not in visible and
         all(marker not in visible for marker in forbidden),
         'Forbidden browser leaked original private metric/rule/object')
    context.close()


def prepare(request, service, host):
    invocation, context = request['invocation'], request['context']
    phase = invocation['binding']['phase']
    required = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(request.get('schemaVersion') == 1 and invocation['serviceId'] == service and
         invocation['surface'] == 'WEB' and invocation['variant'] == 'BROWSER' and
         invocation['journey'] == 'workflow' and phase in ('INSTALL', 'RESTORE') and
         set(invocation['requiredAssertions']) == required and
         request['url'] == f'https://{host}/' and context['originalOrigin'] == f'https://{host}/',
         'Exact approved original UI, phase and browser assertions required')
    root = directory(request['artifactDirectory']); binary = pin_browser(context)
    need('qualifiedClientGateSha256' not in context, 'Post-intent browser gate cannot be in case context')
    gate(root, invocation)
    owner = subject_token(context, 'owner')
    other = subject_token(context, 'other')
    need(context['ownerSubject'] != context['otherSubject'] and
         context['ownerRole'] in {'monitor-owner', 'monitor-reader'} and
         context['otherRole'] == 'monitor-outsider', 'Distinct original provider roles required')
    oracle = request.get('sourceOracle')
    if phase == 'INSTALL':
        need(oracle is None, 'Never import an old oracle during original install')
    else:
        receipt = a.startup(request, [])
        need(isinstance(oracle, dict) and oracle.get('kind') == service + '-original-browser' and
             oracle.get('sourceGenerationId') == receipt['sourceGeneration'] and
             oracle['sourceGenerationId'] != invocation['binding']['generationId'] and
             oracle.get('ownerSubject') == context['ownerSubject'],
             'Original browser subject, held source, isolated target and nonreplay required')
    return invocation, context, phase, oracle, root, binary, owner, other


def native_source(request, service, phase, receipt=None):
    """Exact completed NATIVE oracle/observation projected by the typed predecessor edge.

    The executor and C1 independently check predecessor result.json/intent.json and
    raw hashes before mounting. A runner never accepts a caller-authored source.
    """
    need(service in {'prometheus','alertmanager'} and phase in {'INSTALL','RESTORE'},
         'Foreign observability source edge')
    context = request['context']; invocation = request['invocation']
    source = Path(context['sourceNativeOracleFile'])
    result = Path(context['sourceNativeObservationFile'])
    need(source.name == 'oracle.json' and result == source.parent / 'native-result.json' and
         re.fullmatch(r'[a-f0-9]{64}',context['sourceNativeOracleSha256']) and
         re.fullmatch(r'[a-f0-9]{64}',context['sourceNativeObservationSha256']),
         'Protected observability native predecessor not co-located')
    raw = a.protected(source); observed = a.protected(result)
    need(digest(raw) == context['sourceNativeOracleSha256'] and
         digest(observed) == context['sourceNativeObservationSha256'],
         'Selected original observability predecessor bytes changed')
    oracle = json.loads(raw,object_pairs_hook=a.unique)
    native = json.loads(observed,object_pairs_hook=a.unique)
    expected = ({'authorization-denial','historical-samples','rule-evaluation'} if service == 'prometheus'
                else {'alert-delivery','alert-resolution','durable-silence-readback','authorization-denial'})
    generation = (invocation['binding']['generationId'] if phase == 'INSTALL'
                  else receipt['sourceGeneration'])
    need(native['schemaVersion'] == 2 and native['serviceId'] == service and
         native['surface'] == 'HEADLESS' and native['variant'] == 'NATIVE' and
         native['phase'] == 'INSTALL' and native['generationId'] == generation and
         native['artifacts']['oracle.json'] == context['sourceNativeOracleSha256'] and
         set(native['assertions']) == expected and all(v is True for v in native['assertions'].values()) and
         oracle['sourceGenerationId'] == generation and
         (phase == 'INSTALL' or receipt['targetGeneration'] == invocation['binding']['generationId']),
         'Foreign/failed original native observability case')
    if service == 'prometheus':
        need(set(oracle) == {'kind','sourceGenerationId','metric','value','evaluationTime','scrapeTime','ruleName'} and
             oracle['kind'] == 'prometheus-original-sample' and oracle['metric'] == QUERY and
             oracle['value'] == '42' and oracle['ruleName'] == RULE and
             float(oracle['evaluationTime']) > 0 and 0 < float(oracle['scrapeTime']) <= float(oracle['evaluationTime']),
             'Original Prometheus TSDB sample is not pinned')
    else:
        labels = oracle['labels']
        need(set(oracle) == {'kind','sourceGenerationId','labels','fingerprint','configSha256',
            'startedAt','resolvedAt','receiver','silenceId','silenceMatchers','silenceStartedAt',
            'silenceEndsAt','silenceCreatedBy','silenceComment'} and
            oracle['kind'] == 'alertmanager-original-durable-silence' and
            set(labels) == {'alertname','scope','case'} and
            labels['alertname'] == 'P0SyntheticAcceptance' and labels['scope'] == 'synthetic-only' and
            re.fullmatch(r'[a-f0-9]{16}',labels['case']) and
            re.fullmatch(r'[a-f0-9]{16}',oracle['fingerprint']) and
            re.fullmatch(r'[a-f0-9]{64}',oracle['configSha256']) and
            re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',oracle['silenceId']) and
            oracle['receiver'] == 'private-inert' and
            oracle['silenceCreatedBy'] == 'p0v3-qualification' and
            oracle['silenceComment'] == 'Original private synthetic-only qualification ' + labels['case'] and
            oracle['silenceMatchers'] == [{'name':'case','value':labels['case'],
                'isRegex':False,'isEqual':True}] and
            all(isinstance(oracle[key],str) and oracle[key] for key in
                ('startedAt','resolvedAt','silenceStartedAt','silenceEndsAt')),
            'Original durable Alertmanager silence and INSTALL alert proof not pinned')
    return oracle


def browser_json(page, origin, path):
    """Read-only same-origin request in the signed-in Chromium context, never native impersonation."""
    need(origin in ('https://metrics.datamancy.net','https://alerts.datamancy.net') and
         path.startswith('/api/') and len(path) <= 4096 and not path.startswith('//'),
         'Foreign observability browser request')
    result = page.evaluate('''async ([origin, path]) => {
        if (location.origin !== origin) throw Error('Original UI origin changed');
        const reply = await fetch(path, {method:'GET', credentials:'same-origin',
            cache:'no-store', redirect:'error'});
        return {status:reply.status, body:await reply.json()};
    }''', [origin,path])
    need(result['status'] == 200 and isinstance(result['body'],(dict,list)),
         'Authenticated original browser API readback denied')
    return result['body']


def historical_sample(native, historical, value):
    need(isinstance(historical,dict) and isinstance(value,dict) and
         historical['status']=='success' and historical['data']['resultType']=='vector' and
         value['status']=='success' and value['data']['resultType']=='vector',
         'Actual browser historical Prometheus vector required')
    stamps=historical['data']['result']; samples=value['data']['result']
    need(isinstance(stamps,list) and len(stamps)==1 and isinstance(samples,list) and len(samples)==1 and
         stamps[0]['metric'].get('fixture')=='node-exporter' and
         samples[0]['metric'].get('fixture')=='node-exporter' and
         stamps[0]['value']==[native['evaluationTime'],native['scrapeTime']] and
         samples[0]['value']==[native['evaluationTime'],native['value']],
         'Original browser historical TSDB sample/value/timestamp changed')
    return native['scrapeTime']


def execute(request, browser_factory=None):
    invocation, context, phase, original, root, binary, owner, other = prepare(request, 'prometheus', HOST)
    receipt = a.startup(request, []) if phase == 'RESTORE' else None
    native = native_source(request, 'prometheus', phase, receipt)
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=str(binary), headless=True)
    else:
        playwright = None
    browser = None
    try:
        browser = browser_factory()
        owner_context = browser.new_context(ignore_https_errors=False, service_workers='block', accept_downloads=False,
            extra_http_headers={'Authorization': 'Bearer ' + owner})
        page = owner_context.new_page(); route_original(page, HOST)
        response = page.goto('https://metrics.datamancy.net/query', wait_until='networkidle', timeout=30000)
        need(response is not None and response.status == 200 and urlsplit(page.url).hostname == HOST,
             'Original Prometheus UI not actually served over pinned HTTPS')
        expression = page.locator('[data-testid="expression-input"], textarea, [role="textbox"]').first
        expression.fill(QUERY)
        page.get_by_role('button', name=re.compile('execute|run query', re.I)).first.click()
        page.get_by_text('p0v3_synthetic_probe', exact=False).first.wait_for(timeout=20000)
        need('42' in page.locator('body').inner_text() and
             'fixture' in page.locator('body').inner_text(), 'Original UI did not render synthetic metric 42')
        # The UI's own signed-in Chromium session reads the historical instant.
        # timestamp(series) yields the *underlying* original scrape time, not a
        # freshly generated equal-valued sample at the current evaluation time.
        historical = browser_json(page,'https://metrics.datamancy.net', '/api/v1/query?' + urlencode({
            'query':'timestamp(' + QUERY + ')', 'time':native['evaluationTime']}))
        value = browser_json(page,'https://metrics.datamancy.net','/api/v1/query?' + urlencode({
            'query':QUERY, 'time':native['evaluationTime']}))
        historical_sample(native,historical,value)
        page.goto('https://metrics.datamancy.net/alerts', wait_until='networkidle', timeout=30000)
        page.get_by_text(RULE, exact=False).first.wait_for(timeout=20000)
        need(RULE in page.locator('body').inner_text(), 'Actual original synthetic Prometheus rule absent')
        denied_browser(browser, 'https://metrics.datamancy.net/query', other, HOST)
        denied_browser(browser, 'https://metrics.datamancy.net/query', None, HOST)
        oracle = {'kind': 'prometheus-original-browser', 'sourceGenerationId':
            invocation['binding']['generationId'] if phase == 'INSTALL' else original['sourceGenerationId'],
            'ownerSubject': context['ownerSubject'], 'query': QUERY, 'rule': RULE, 'fixtureValue': 42,
            'nativeEvaluationTime':native['evaluationTime'], 'originalScrapeTime':native['scrapeTime'],
            'nativeOracleSha256':context['sourceNativeOracleSha256']}
        need(phase == 'INSTALL' or oracle == original, 'Cold browser UI must read original provider data')
        image = page.screenshot(full_page=False)
        need(len(image) in range(1, 4 * 1024 * 1024 + 1), 'Bounded browser observation required')
        screenshot = put(root, 'prometheus-browser.png', image)
        assertions = {name: True for name in invocation['requiredAssertions']}
        return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
                'assertions': assertions, 'oracle': oracle,
                'artifacts': {screenshot.name: digest(image)}}
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    request = json.loads(Path(args.request).read_text())
    result = execute(request)
    payload = json.dumps(result, sort_keys=True, separators=(',', ':')).encode()
    root = directory(request['artifactDirectory'])
    need(Path(args.result) == root / 'adapter-result.json', 'Qualified runner owns exact browser result path')
    put(root, 'adapter-result.json', payload)


if __name__ == '__main__': main()
