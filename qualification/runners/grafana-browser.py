#!/usr/bin/python3
"""Actual Grafana Chromium UI: original dashboard/metric, scoped viewer, no RESTORE writes.

The controller launches this adapter inside its separately attested qualification-web client;
this file never changes host DNS, CA trust, or a source listener. No API-only substitute.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
from urllib.parse import urlsplit

HOST = 'https://grafana.datamancy.net/'
HEX = re.compile(r'[a-f0-9]{64}\Z')


def require(value, why):
    if not value:
        raise ValueError(why)


def private(path, limit=1048576):
    path = Path(path)
    s = path.lstat()
    require(path.is_absolute() and path == path.resolve() and stat.S_ISREG(s.st_mode) and
            stat.S_IMODE(s.st_mode) == 0o600 and s.st_uid == os.getuid() and s.st_nlink == 1 and
            0 < s.st_size <= limit, 'Unowned or oversized Grafana source credential/oracle')
    return path.read_bytes()


def decode_bytes(raw):
    def distinct(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, 'Duplicate Grafana JSON key')
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=distinct)


def decode(path):
    return decode_bytes(private(path))


def emit(path, payload):
    data = (json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    require(len(data) <= 1048576, 'Oversized Grafana browser evidence')
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as output:
        output.write(data); output.flush(); os.fsync(output.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return hashlib.sha256(data).hexdigest()


def pinned_browser(context):
    executable = Path(context['browserExecutable'])
    metadata = executable.lstat()
    require(executable.is_absolute() and executable.resolve() == executable and
            stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1 and
            HEX.fullmatch(context['browserSha256']) and
            hashlib.sha256(executable.read_bytes()).hexdigest() == context['browserSha256'],
            'Unpinned original Chromium binary')
    require(HEX.fullmatch(context['sourceLeafSha256']) and
            'qualifiedClientGateSha256' not in context,
            'Original leaf is pinned; post-intent gate SHA must not cycle in context')
    return str(executable)


def login(page, principal):
    require(set(principal) == {'username', 'password'} and
            re.fullmatch(r'[a-z][a-z0-9_.-]{2,45}', principal['username']) and
            re.fullmatch(r'[a-f0-9]{64}', principal['password']), 'Foreign Grafana scoped principal')
    page.goto(HOST + 'login', wait_until='domcontentloaded', timeout=30000)
    require(page.url.startswith(HOST) and urlsplit(page.url).path == '/login', 'Not the original Grafana login')
    page.locator('input[name="user"]').fill(principal['username'], timeout=10000)
    page.locator('input[name="password"]').fill(principal['password'], timeout=10000)
    page.get_by_role('button', name=re.compile('log in|sign in', re.I)).click(timeout=10000)
    page.wait_for_url(re.compile(r'^https://grafana\.datamancy\.net/(?!login)'), timeout=30000)
    verify_profile(page, principal['username'])


def verify_profile(page, username):
    page.goto(HOST + 'profile', wait_until='domcontentloaded', timeout=30000)
    field = page.get_by_role('textbox', name='Username', exact=True)
    field.wait_for(state='visible', timeout=15000)
    require(page.url == HOST + 'profile' and field.input_value() == username,
            'Grafana profile does not show the original native login')


WINDOW_MS = 15 * 60 * 1000


def validate_sample(headers, cells, end_ms, expected=None):
    # The native oracle has one time series. Do not match the panel title, an axis
    # tick or an unrelated number elsewhere on the page. Bind a rendered row to
    # its labelled column in panel 1's stock Data inspector.
    require(len(headers) == len(cells) == 2 and headers[0] == 'Time' and
            re.fullmatch(r'p0v3_synthetic_probe\{[^{}]*\}', headers[1]) and
            'fixture="node-exporter"' in [p.strip() for p in headers[1].split('{')[1][:-1].split(',')] and
            re.fullmatch(r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?', cells[0]) and
            re.fullmatch(r'42(?:\.0+)?', cells[1]), 'No rendered original Grafana sample')

    timestamp = datetime.fromisoformat(cells[0]).replace(tzinfo=timezone.utc)
    require(end_ms - WINDOW_MS <= timestamp.timestamp() * 1000 <= end_ms,
            'Grafana rendered sample outside original absolute range')
    sample = {'column': headers[1], 'timeUTC': cells[0], 'value': cells[1]}
    require(expected is None or sample == expected, 'Grafana original rendered sample changed')
    return sample


def dashboard(page, oracle, end_ms, expected=None):
    require(type(end_ms) is int and 0 < end_ms - WINDOW_MS < end_ms < 10**13,
            'Invalid original Grafana dashboard time range')
    path = '/d/' + oracle['dashboardUid']
    page.goto(HOST.rstrip('/') + path, wait_until='domcontentloaded', timeout=30000)
    page.get_by_text(oracle['dashboardTitle'], exact=True).first.wait_for(state='visible', timeout=15000)
    page.get_by_text(oracle['metricLabel'], exact=True).first.wait_for(state='visible', timeout=15000)
    uri = urlsplit(page.url)
    require(page.url.startswith(HOST) and re.fullmatch(re.escape(path) + r'(?:/[a-z0-9-]+)?/?', uri.path),
            'Foreign original dashboard route')
    page.goto(HOST.rstrip('/') + uri.path + f'?inspect=1&inspectTab=data&from={end_ms-WINDOW_MS}&to={end_ms}&timezone=utc',
              wait_until='domcontentloaded', timeout=30000)
    drawer = page.get_by_role('dialog').filter(has_text='Inspect: ' + oracle['metricLabel'])
    table = drawer.locator('table:visible, [role="table"]:visible, [role="grid"]:visible')
    header = table.get_by_role('columnheader')
    rows = table.get_by_role('row').filter(has=page.get_by_text(re.compile(r'^42(?:\.0+)?$')))
    if expected is not None:
        rows = rows.filter(has=page.get_by_text(expected['timeUTC'], exact=True))
    row = rows.first
    row.wait_for(state='visible', timeout=15000)
    require(table.count() == 1 and urlsplit(page.url).path == uri.path and page.url.startswith(HOST),
            'Expected original panel data inspector')
    cells = row.locator('td:visible, [role="cell"]:visible, [role="gridcell"]:visible')
    return validate_sample(header.all_inner_texts(), cells.all_inner_texts(), end_ms, expected)


def viewer_denial(page):
    # A 401/login redirect, blank shell, missing Save button, or generic gateway
    # 403 cannot witness a signed-in native refusal. Never submit a dashboard.
    target = HOST + 'dashboard/new'
    response = page.goto(target, wait_until='domcontentloaded', timeout=30000)
    main = page.get_by_role('main')
    denial = main.get_by_text(re.compile(
        r'^(?:access denied|permission denied|you do not have permission to (?:create|save) dashboards?)[.!]?$', re.I))
    denial.first.wait_for(state='visible', timeout=15000)
    require(response is not None and response.status == 200 and page.url == target and
            page.get_by_role('navigation').first.is_visible() and
            not page.get_by_role('button', name=re.compile(r'^save dashboard$', re.I)).count(),
            'Missing signed-in Grafana refusal')


def execute(request, browser_factory=None):
    require(request.get('schemaVersion') == 1, 'Unknown Grafana browser request')
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    require(invocation['serviceId'] == 'grafana' and invocation['surface'] == 'WEB' and
            invocation['variant'] == 'BROWSER' and phase in ('INSTALL', 'RESTORE') and
            request['url'] == context['origin'] == HOST and invocation['journey'] == 'workflow', 'Foreign Grafana official UI case')
    required = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    require(set(invocation['requiredAssertions']) == required, 'Grafana UI assertions changed')
    if phase == 'INSTALL':
        original_file = Path(context['sourceNativeOracleFile'])
        native_file = Path(context['sourceNativeObservationFile'])
        require(original_file.name == 'oracle.json' and native_file == original_file.parent / 'native-result.json' and
                HEX.fullmatch(context['sourceNativeOracleSha256']) and
                HEX.fullmatch(context['sourceNativeObservationSha256']), 'Foreign native source reference')
        raw = private(original_file); observation = private(native_file)
        require(hashlib.sha256(raw).hexdigest() == context['sourceNativeOracleSha256'] and
                hashlib.sha256(observation).hexdigest() == context['sourceNativeObservationSha256'],
                'Original native Grafana browser oracle must be the completed prior native case')
        native = decode_bytes(observation)
        require(native['schemaVersion'] == 2 and native['serviceId'] == 'grafana' and
                (native['surface'], native['variant'], native['journey']) == ('HEADLESS', 'NATIVE', 'workflow') and
                native['phase'] == 'INSTALL' and native['generationId'] == invocation['binding']['generationId'] and
                native['artifacts']['oracle.json'] == context['sourceNativeOracleSha256'] and
                set(native['assertions']) == {'authorization-denial', 'dashboard-query', 'role-denial'} and
                all(v is True for v in native['assertions'].values()),
                'Grafana original account/dashboard oracle lacks successful native source provenance')
        oracle = decode_bytes(raw)
        require(oracle['sourceGenerationId'] == native['generationId'], 'Foreign native oracle generation')
    else:
        oracle = request['sourceOracle']
    require(oracle['kind'] == 'grafana-original-dashboard' and
            re.fullmatch(r'p0-[a-f0-9]{12}', oracle['dashboardUid']) and
            oracle['dashboardTitle'] == 'P0 original observability ' + oracle['dashboardUid'] and
            oracle['metricLabel'] == 'p0v3_synthetic_probe' and
            all(type(oracle[k]) is int and oracle[k] > 0 for k in ('dashboardId', 'viewerUserId')) and
            HEX.fullmatch(oracle['dashboardSha256']) and
            oracle['datasourceUids'] == ['p0-loki', 'p0-prometheus'], 'Missing original native dashboard evidence')
    if phase == 'RESTORE':
        require(HEX.fullmatch(context['targetIsolationProofSha256']) and
                context['sourceGenerationId'] == oracle['sourceGenerationId'] and
                context['sourceGenerationId'] != invocation['binding']['generationId'] and
                context['bootstrapReplayed'] is False, 'Restored Grafana UI had no original-source isolation')
    else:
        require(request['sourceOracle'] is None and 'targetIsolationProofSha256' not in context,
                'Install inherited restoration authority')
    principals_file = Path(context['scopedAccountFile'])
    raw = private(principals_file)
    require(HEX.fullmatch(context['scopedAccountSha256']) and
            hashlib.sha256(raw).hexdigest() == context['scopedAccountSha256'],
            'Grafana browser owner/viewer account bundle changed')
    principals = decode_bytes(raw)
    viewer_input = Path(context['originalViewerInputFile'])
    raw = private(viewer_input)
    require(HEX.fullmatch(oracle['viewerCredentialSha256']) and
            hashlib.sha256(raw).hexdigest() == oracle['viewerCredentialSha256'],
            'Restored Grafana viewer password was regenerated')
    original_viewer = decode_bytes(raw)
    owner_environment = Path(context['originalAdminEnvironmentFile'])
    raw = private(owner_environment)
    admin_sha = hashlib.sha256(raw).hexdigest()
    require(admin_sha == context['originalAdminEnvironmentSha256'] and
            (phase == 'INSTALL' or oracle['adminEnvironmentSha256'] == admin_sha),
            'Original Grafana administrator input changed')
    if phase == 'INSTALL':
        oracle = dict(oracle, adminEnvironmentSha256=admin_sha)
    lines = [line.split('=', 1) for line in raw.decode('ascii').splitlines()]
    require(all(len(line) == 2 and line[0].startswith('GF_') for line in lines) and
            len(set(line[0] for line in lines)) == len(lines),
            'Original Grafana admin environment contains a duplicate or foreign assignment')
    config = dict(lines)
    require(config['GF_SECURITY_ADMIN_USER'] == 'p0v3_private_operator' and
            original_viewer['username'] == 'p0-observer' and set(principals) == {'owner', 'reader'} and
            principals['reader'] == {'username': original_viewer['username'],
                                     'password': original_viewer['password']} and
            principals['owner'] == {'username': config['GF_SECURITY_ADMIN_USER'],
                                    'password': config['GF_SECURITY_ADMIN_PASSWORD']} and
            principals['owner']['username'] != principals['reader']['username'],
            'Browser must use exact original Grafana administrator and once-provisioned Viewer')
    executable = pinned_browser(context)
    gate_file = Path(request['artifactDirectory']) / 'qualification-client-gate.json'
    gate_bytes = private(gate_file, 16384)
    gate_sha = os.environ.get('P0V3_QCLIENT_GATE_SHA256', '')
    gate = json.loads(gate_bytes)
    require(HEX.fullmatch(gate_sha) and hashlib.sha256(gate_bytes).hexdigest() == gate_sha and
            os.environ.get('P0V3_QCLIENT_INVOCATION_ID') == invocation['invocationId'] and
            gate['invocationId'] == invocation['invocationId'] and
            HEX.fullmatch(gate['nativeContainerId']) and
            gate['nativeContainerId'] == os.environ.get('P0V3_QCLIENT_CONTAINER_ID') and
            HEX.fullmatch(gate['requestSha256']) and HEX.fullmatch(gate['policySha256']),
            'Original Grafana browser requires physical post-intent namespace gate')
    driver = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        driver = sync_playwright().start()
        browser_factory = lambda: driver.chromium.launch(executable_path=executable, headless=True,
            args=['--no-first-run', '--disable-sync', '--disable-background-networking'])
    try:
        browser = browser_factory()
        def same_host(route):
            target = urlsplit(route.request.url)
            if (target.scheme == 'https' and target.hostname == 'grafana.datamancy.net' and
                    target.port is None and target.username is None and target.password is None):
                route.continue_()
            else:
                route.abort()
        owner = browser.new_context(ignore_https_errors=False, service_workers='block', timezone_id='UTC')
        page = owner.new_page()
        page.route('**/*', same_host)
        login(page, principals['owner'])
        end_ms = int(time.time()) * 1000 if phase == 'INSTALL' else oracle['rangeEndMs']
        expected = None if phase == 'INSTALL' else oracle['renderedSample']
        require(phase == 'INSTALL' or isinstance(expected, dict), 'Missing original rendered Grafana sample')
        sample = dashboard(page, oracle, end_ms, expected)
        if phase == 'INSTALL':
            oracle.update(rangeEndMs=end_ms, renderedSample=sample)
        screenshot = page.screenshot(full_page=False)
        reader = browser.new_context(ignore_https_errors=False, service_workers='block', timezone_id='UTC')
        restricted = reader.new_page()
        restricted.route('**/*', same_host)
        login(restricted, principals['reader'])
        dashboard(restricted, oracle, end_ms, sample)
        viewer_denial(restricted)
        verify_profile(restricted, principals['reader']['username'])
        anonymous = browser.new_context(ignore_https_errors=False, service_workers='block')
        forbidden = anonymous.new_page()
        forbidden.route('**/*', same_host)
        refusal = forbidden.goto(HOST + 'd/' + oracle['dashboardUid'], wait_until='domcontentloaded', timeout=30000)
        require(refusal is not None and forbidden.url.startswith(HOST) and
                (refusal.status in (401, 403) or refusal.status == 200 and
                 urlsplit(forbidden.url).path == '/login' and
                 forbidden.locator('input[name="password"]').is_visible()) and
                oracle['dashboardTitle'] not in forbidden.locator('body').inner_text(),
                'Fresh anonymous Chromium context can read original Grafana dashboard')
    finally:
        if browser is not None:
            browser.close()
        if driver is not None:
            driver.stop()
    root = Path(request['artifactDirectory'])
    require(root.is_absolute() and root.resolve() == root and stat.S_IMODE(root.stat().st_mode) == 0o700,
            'Foreign Grafana artifact root')
    screenshot_path = root / 'grafana-original-browser.png'
    with os.fdopen(os.open(screenshot_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as output:
        output.write(screenshot); output.flush(); os.fsync(output.fileno())
    proof = {'originalDashboardUid': oracle['dashboardUid'], 'originalDashboardSha256': oracle['dashboardSha256'],
             'browserSha256': context['browserSha256'], 'sourceLeafSha256': context['sourceLeafSha256'],
             'clientGateSha256': gate_sha, 'phase': phase}
    digest = emit(root / 'grafana-original-browser.json', proof)
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'grafana-original-browser.png': hashlib.sha256(screenshot).hexdigest(),
                          'grafana-original-browser.json': digest}}


def execute_appliance_browser(binding, row, paths, verify, save, check_only):
    # No legacy QClient predecessor or live execution in the appliance review path.
    import runpy
    require(binding['case'] == 'grafana--workflow--web--browser' and
            row['adapter'] == 'runners/grafana-browser.py' and row['url'] == 'https://grafana.p0.home.arpa/',
            'Foreign appliance selection')
    require(check_only is True, 'Grafana live admission held')
    actors = runpy.run_path(str(Path(__file__).with_name('guest_grafana_policy.py')))['actors']
    return runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](
        binding, row, paths, verify, save, check_only, grafana_actors=actors)


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        result = execute(decode(args.request))
        emit(args.result, result)
    except Exception:
        raise SystemExit('Grafana original browser workflow uncertain or unauthorized; no automatic retry') from None


if __name__ == '__main__':
    main()
