#!/usr/bin/python3
"""Actual Grafana Chromium UI: original dashboard/metric, scoped viewer, no RESTORE writes.

The controller launches this adapter inside its separately attested qualification-web client;
this file never changes host DNS, CA trust, or a source listener. No API-only substitute.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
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


def decode(path):
    def distinct(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, 'Duplicate Grafana JSON key')
            value[key] = item
        return value
    return json.loads(private(path), object_pairs_hook=distinct)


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
    require(page.url.startswith(HOST), 'Grafana browser escaped exact origin')
    page.locator('input[name="user"]').fill(principal['username'], timeout=10000)
    page.locator('input[name="password"]').fill(principal['password'], timeout=10000)
    page.get_by_role('button', name=re.compile('log in|sign in', re.I)).click(timeout=10000)
    page.wait_for_url(re.compile(r'^https://grafana\.datamancy\.net/(?!login)'), timeout=30000)
    require(principal['username'] in page.locator('body').inner_text() or
            page.get_by_role('navigation').count() > 0, 'Grafana login lacked actual UI identity')


def execute(request, browser_factory=None):
    require(request.get('schemaVersion') == 1, 'Unknown Grafana browser request')
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    require(invocation['serviceId'] == 'grafana' and invocation['surface'] == 'WEB' and
            invocation['variant'] == 'BROWSER' and phase in ('INSTALL', 'RESTORE') and
            request['url'] == context['origin'] == HOST, 'Foreign Grafana official UI case')
    required = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE':
        required |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    require(set(invocation['requiredAssertions']) == required, 'Grafana UI assertions changed')
    if phase == 'INSTALL':
        original_file = Path(context['sourceNativeOracleFile'])
        native_file = Path(context['sourceNativeObservationFile'])
        require(original_file.name == 'oracle.json' and native_file == original_file.parent / 'native-result.json' and
                HEX.fullmatch(context['sourceNativeOracleSha256']) and
                HEX.fullmatch(context['sourceNativeObservationSha256']) and
                hashlib.sha256(private(original_file)).hexdigest() == context['sourceNativeOracleSha256'] and
                hashlib.sha256(private(native_file)).hexdigest() == context['sourceNativeObservationSha256'],
                'Original native Grafana browser oracle must be the completed prior native case')
        native = decode(native_file)
        require(native['schemaVersion'] == 2 and native['serviceId'] == 'grafana' and
                native['phase'] == 'INSTALL' and native['generationId'] == invocation['binding']['generationId'] and
                native['artifacts']['oracle.json'] == context['sourceNativeOracleSha256'] and
                native['assertions'] and all(native['assertions'].values()),
                'Grafana original account/dashboard oracle lacks successful native source provenance')
        oracle = decode(original_file)
    else:
        oracle = request['sourceOracle']
    require(oracle['kind'] == 'grafana-original-dashboard' and
            re.fullmatch(r'p0-[a-f0-9]{12}', oracle['dashboardUid']) and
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
    require(HEX.fullmatch(context['scopedAccountSha256']) and
            hashlib.sha256(private(principals_file)).hexdigest() == context['scopedAccountSha256'],
            'Grafana browser owner/viewer account bundle changed')
    principals = decode(principals_file)
    viewer_input = Path(context['originalViewerInputFile'])
    require(HEX.fullmatch(oracle['viewerCredentialSha256']) and
            hashlib.sha256(private(viewer_input)).hexdigest() == oracle['viewerCredentialSha256'],
            'Restored Grafana viewer password was regenerated')
    original_viewer = decode(viewer_input)
    owner_environment = Path(context['originalAdminEnvironmentFile'])
    require(HEX.fullmatch(context['originalAdminEnvironmentSha256']) and
            hashlib.sha256(private(owner_environment)).hexdigest() == context['originalAdminEnvironmentSha256'],
            'Original Grafana administrator input changed')
    lines = [line.split('=', 1) for line in private(owner_environment).decode('ascii').splitlines()]
    require(all(len(line) == 2 and line[0].startswith('GF_') for line in lines) and
            len(set(line[0] for line in lines)) == len(lines),
            'Original Grafana admin environment contains a duplicate or foreign assignment')
    config = dict(lines)
    require(set(principals) == {'owner', 'reader'} and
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
        owner = browser.new_context(ignore_https_errors=False, service_workers='block')
        page = owner.new_page()
        page.route('**/*', same_host)
        login(page, principals['owner'])
        page.goto(HOST + 'd/' + oracle['dashboardUid'], wait_until='networkidle', timeout=30000)
        text = page.locator('body').inner_text(timeout=15000)
        require(oracle['dashboardTitle'] in text and oracle['metricLabel'] in text,
                'Original Grafana dashboard and true Prometheus query absent from UI')
        screenshot = page.screenshot(full_page=False)
        reader = browser.new_context(ignore_https_errors=False, service_workers='block')
        restricted = reader.new_page()
        restricted.route('**/*', same_host)
        login(restricted, principals['reader'])
        restricted.goto(HOST + 'd/' + oracle['dashboardUid'], wait_until='networkidle', timeout=30000)
        require(oracle['dashboardTitle'] in restricted.locator('body').inner_text(),
                'Read-only Grafana viewer cannot see original dashboard')
        restricted.goto(HOST + 'dashboard/new', wait_until='domcontentloaded', timeout=30000)
        require(restricted.url.startswith(HOST) and
                (restricted.get_by_text(re.compile('permission|access denied|forbidden', re.I)).count() > 0 or
                 restricted.get_by_role('button', name=re.compile('save dashboard', re.I)).count() == 0),
                'Viewer UI can write a Grafana dashboard')
        anonymous = browser.new_context(ignore_https_errors=False, service_workers='block')
        forbidden = anonymous.new_page()
        forbidden.route('**/*', same_host)
        refusal = forbidden.goto(HOST + 'd/' + oracle['dashboardUid'], wait_until='domcontentloaded', timeout=30000)
        require((refusal is not None and refusal.status in (401, 403) or
                 urlsplit(forbidden.url).path.startswith('/login')) and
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
