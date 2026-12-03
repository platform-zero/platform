#!/usr/bin/env python3
"""Alertmanager silence detail on the canonical QClient route; no alert replay."""
if not __debug__:
    raise SystemExit('Optimized Python is prohibited before imports/effects')
import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re


def shared():
    # This immutable same-release runner file must also appear in the case runnerFiles closure.
    source = Path(__file__).resolve().with_name('prometheus-browser.py')
    spec = importlib.util.spec_from_file_location('p0v3_original_observability_browser', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def same_instant(actual, original):
    """Alertmanager normalizes RFC3339 zone spelling between POST and GET."""
    try:
        first = datetime.fromisoformat(actual.replace('Z', '+00:00'))
        second = datetime.fromisoformat(original.replace('Z', '+00:00'))
        return (first.tzinfo is not None and second.tzinfo is not None and
                first.astimezone(timezone.utc) == second.astimezone(timezone.utc))
    except (AttributeError, ValueError, TypeError):
        return False


def require_silence_detail(page, silence_url, native):
    """Check the rendered detail independently of any subsequent browser API GET."""
    comment = native['silenceComment']
    page.get_by_text(comment, exact=True).first.wait_for(state='visible', timeout=30000)
    body = page.locator('body').inner_text()
    # The generated comment already contains the entire case value. Seeing it
    # twice via substring locators was not evidence of a rendered matcher.
    case = re.escape(native['labels']['case'])
    matcher = rf'(?<![\w-])case\s*=\s*(?:"{case}"|{case}(?![\w-]))'
    if (page.url != silence_url or comment not in body or
            not re.search(matcher, body.replace(comment, ''))):
        raise ValueError('Original silence detail URL, visible comment and equality matcher required')


def original_durable_silence(native, row, status):
    """The original persisted silence, not the expired in-memory alert, is the readback."""
    h = shared()
    h.need(isinstance(row, dict) and isinstance(status, dict) and
        row.get('id') == native['silenceId'] and
        isinstance(row.get('status'),dict) and row['status'].get('state') == 'active' and
        same_instant(row.get('startsAt'),native['silenceStartedAt']) and
        same_instant(row.get('endsAt'),native['silenceEndsAt']) and
        row.get('createdBy') == native['silenceCreatedBy'] and
        row.get('comment') == native['silenceComment'] and
        isinstance(row.get('matchers'), list) and len(row['matchers']) == 1 and
        isinstance(row['matchers'][0], dict) and row['matchers'][0].get('isRegex') is False and
        row['matchers'][0].get('isEqual') is True and row['matchers'] == native['silenceMatchers'] and
        isinstance(status.get('config'),dict) and
        isinstance(status['config'].get('original'),str) and
        h.digest(status['config']['original'].encode()) == native['configSha256'] and
        'receiver: ' + native['receiver'] in status['config']['original'],
        'Original durable Alertmanager silence/config/routing changed or expired')
    return row['id']


def execute(request, browser_factory=None):
    h = shared()
    invocation, context, phase, original, root, binary, owner, other = h.prepare(
        request, 'alertmanager', 'alerts.datamancy.net')
    receipt = h.a.startup(request, []) if phase == 'RESTORE' else None
    native = h.native_source(request, 'alertmanager', phase, receipt)
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=str(binary), headless=True)
    else:
        playwright = None
    browser = None
    try:
        browser = browser_factory()
        account = browser.new_context(ignore_https_errors=False, service_workers='block', accept_downloads=False,
            extra_http_headers={'Authorization': 'Bearer ' + owner})
        page = account.new_page(); h.route_original(page, 'alerts.datamancy.net')
        # Resolved alerts are not persisted in Alertmanager's alert store. Instead,
        # the original API-assigned silence ID is durable and is visible in the
        # official silence UI, including after isolated RESTORE without any POST.
        silence_url = 'https://alerts.datamancy.net/#/silences/' + native['silenceId']
        response = page.goto(silence_url, wait_until='networkidle', timeout=30000)
        h.need(response is not None and response.status == 200,
               'Original Alertmanager silence UI not served')
        require_silence_detail(page, silence_url, native)
        observed = h.browser_json(page,'https://alerts.datamancy.net',
            '/api/v2/silence/' + native['silenceId'])
        status = h.browser_json(page,'https://alerts.datamancy.net','/api/v2/status')
        original_durable_silence(native,observed,status)
        for subject in (other,None):
            h.denied_browser(browser, silence_url, subject,
                'alerts.datamancy.net', (native['labels']['case'],native['silenceId'],native['silenceComment']))
        oracle = {'kind': 'alertmanager-original-browser', 'sourceGenerationId':
            invocation['binding']['generationId'] if phase == 'INSTALL' else original['sourceGenerationId'],
            'ownerSubject': context['ownerSubject'], 'rule': native['labels']['alertname'],
            'scope': 'synthetic-only','originalCase':native['labels']['case'],
            'originalSilenceId':native['silenceId'], 'originalSilenceEndsAt':native['silenceEndsAt'],
            'originalFingerprint':native['fingerprint'],'originalResolvedAt':native['resolvedAt'],
            'nativeOracleSha256':context['sourceNativeOracleSha256']}
        h.need(phase == 'INSTALL' or original == oracle,
               'Cold browser must display original persisted synthetic-only Alertmanager silence')
        image = page.screenshot(full_page=False)
        h.need(len(image) in range(1, 4 * 1024 * 1024 + 1), 'Bounded original browser evidence required')
        screenshot = h.put(root, 'alertmanager-browser.png', image)
        return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
                'assertions': {key: True for key in invocation['requiredAssertions']},
                'oracle': oracle, 'artifacts': {screenshot.name: h.digest(image)}}
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()


def execute_appliance_browser(binding, row, paths, verify, save, check_only):
    # The coordinator-reviewed v2 gate (not a canonical QClient or a second controller).
    import runpy
    if binding['case'] != 'alertmanager--workflow--web--browser' or row['serviceId'] != 'alertmanager':
        raise ValueError('foreign appliance case')
    return runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](
        binding, row, paths, verify, save, check_only, alerts_host=Path(__file__).with_name('guest_alertmanager_host.py'))


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    request = json.loads(Path(args.request).read_text()); result = execute(request)
    payload = json.dumps(result, sort_keys=True, separators=(',', ':')).encode()
    h = shared(); root = h.directory(request['artifactDirectory'])
    h.need(Path(args.result) == root / 'adapter-result.json', 'Qualified runner owns exact browser result path')
    h.put(root, 'adapter-result.json', payload)


if __name__ == '__main__': main()
