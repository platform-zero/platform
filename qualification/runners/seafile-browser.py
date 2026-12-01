#!/usr/bin/python3
"""Seafile's actual browser login, original library conflict, download and outsider denial.

The source native fixture is shared by identity, not re-created for each variant.
RESTORE is strictly read-only; the controller still owes post-run isolation/resume.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import importlib.util
import json
from pathlib import Path
import re
from urllib.parse import quote


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_a08 = sibling('a08_collaboration.py')
_native = sibling('seafile-native.py')


def login(page, origin, account):
    page.goto(origin + 'accounts/login/', wait_until='domcontentloaded', timeout=30000)
    _a08.require(page.url.startswith(origin), 'Seafile login left approved origin')
    _a08.require(re.fullmatch(r'[a-z]+@localhost\.invalid', account['username']) and
                 re.fullmatch(r'[a-f0-9]{64}', account['password']), 'Invalid scoped Seafile browser principal')
    page.locator('input[name="login"]').fill(account['username'], timeout=10000)
    page.locator('input[name="password"]').fill(account['password'], timeout=10000)
    page.get_by_role('button', name=re.compile(r'^(?:sign in|log in)$', re.I)).click(timeout=10000)
    page.wait_for_url(re.compile(r'^https://files\.datamancy\.net/(?!accounts/login/)'), timeout=30000)
    _a08.require(account['username'] in page.locator('body').inner_text() or
                 page.locator('[data-testid="library-list"], #library-list, #library-content').count() >= 1,
                 'Seafile login did not establish an authenticated UI library')


def source_library(page, oracle):
    library = oracle['filename'][:-4]
    page.get_by_text(library, exact=True).first.click(timeout=15000)
    page.get_by_text(oracle['filename'], exact=True).wait_for(timeout=20000)
    page.get_by_text(oracle['conflictName'], exact=True).wait_for(timeout=20000)
    # Both native source revisions must be visible. An invented local duplicate is never accepted.
    _a08.require(re.search('conflict', oracle['conflictName'], re.I) is not None,
                 'Server did not identify a genuine conflict revision')
    page.get_by_text(oracle['filename'], exact=True).click(timeout=10000)
    with page.expect_download(timeout=30000) as operation:
        page.get_by_role('button', name=re.compile(r'^download$', re.I)).click(timeout=10000)
    downloaded = operation.value
    _a08.require(downloaded.suggested_filename == oracle['filename'],
                 'Seafile browser downloaded a foreign file')
    path = downloaded.path()
    _a08.require(path is not None and path.stat().st_size == oracle['bytes'] and
                 _a08.sha(path.read_bytes()) == oracle['sha256'],
                 'Browser-downloaded original bytes changed')


def execute(request, browser_factory=None):
    _a08.require(request.get('schemaVersion') == 1, 'Unknown Seafile browser request')
    invocation = request['invocation']; phase = invocation['binding']['phase']
    _a08.require(invocation['serviceId'] == 'seafile' and invocation['surface'] == 'WEB' and
                 invocation['variant'] == 'BROWSER' and phase in ('INSTALL', 'RESTORE'),
                 'Foreign Seafile web journey')
    expected = {'browser-workflow', 'browser-authorization-denial'}
    if phase == 'RESTORE':
        expected |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    _a08.require(set(invocation['requiredAssertions']) == expected, 'Seafile browser contract changed')
    origin, context = request['url'], request['context']
    _a08.require(origin == context['origin'] == 'https://files.datamancy.net/', 'Wrong Seafile host')
    if phase == 'INSTALL':
        _a08.require(request['sourceOracle'] is None, 'Install inherited a restore source oracle')
        source_file = Path(context['sourceNativeOracleFile'])
        result_file = Path(context['sourceNativeObservationFile'])
        _a08.require(source_file.name == 'oracle.json' and
            result_file == source_file.parent / 'native-result.json' and
            _a08.sha(_a08.private(source_file)) == context['sourceNativeOracleSha256'] and
            _a08.sha(_a08.private(result_file)) == context['sourceNativeObservationSha256'],
            'Original Seafile browser source is not the protected prior native case')
        native = _a08.read_json(result_file)
        _a08.require(native['schemaVersion'] == 2 and native['serviceId'] == 'seafile' and
            native['variant'] == 'NATIVE' and native['phase'] == 'INSTALL' and
            native['generationId'] == invocation['binding']['generationId'] and
            native['artifacts']['oracle.json'] == context['sourceNativeOracleSha256'] and
            native['assertions'] and all(value is True for value in native['assertions'].values()),
            'Original Seafile native predecessor not successfully acknowledged')
        oracle = _a08.read_json(source_file)
    else:
        oracle = request['sourceOracle']
    _native.validate_oracle(oracle)
    if phase == 'RESTORE':
        receipt = _a08.startup(request, oracle, {'seafile-schema-init', 'seafile-users-init'})
        _a08.require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
                     'Seafile browser was not bound to private restore isolation')
    accounts = _a08.read_json(context['scopedAccountFile'])
    _a08.require(set(accounts) == {'owner', 'reader', 'outsider'}, 'Three distinct Seafile UI identities missing')
    executable, args = _a08.browser_args(context, origin, phase)
    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable, headless=True, args=args)
    try:
        browser = browser_factory()
        owned = browser.new_context(ignore_https_errors=False, accept_downloads=True, service_workers='block')
        page = owned.new_page(); _a08.restrict_browser(page, {'files.datamancy.net'})
        login(page, origin, accounts['owner'])
        source_library(page, oracle)
        screenshot = page.screenshot(full_page=False)
        artifact = _a08.artifact(request['artifactDirectory'], 'seafile-browser.png', screenshot)
        target = origin + 'lib/' + oracle['repository'] + '/file/' + quote(oracle['filename'], safe='')
        for role in ('reader', 'outsider'):
            foreign = browser.new_context(ignore_https_errors=False, service_workers='block')
            denied = foreign.new_page(); _a08.restrict_browser(denied, {'files.datamancy.net'})
            login(denied, origin, accounts[role])
            denied.goto(target, wait_until='domcontentloaded', timeout=30000)
            _a08.require(oracle['filename'] not in denied.locator('body').inner_text() and
                         denied.get_by_role('button', name=re.compile(r'^download$', re.I)).count() == 0,
                         'Revoked or uninvited Seafile UI opened the original file')
            denied.goto(origin + 'library/', wait_until='domcontentloaded', timeout=30000)
            _a08.require(oracle['filename'] not in denied.locator('body').inner_text() and
                         oracle['conflictName'] not in denied.locator('body').inner_text() and
                         oracle['filename'][:-4] not in denied.locator('body').inner_text(),
                         'Foreign Seafile UI can enumerate original library')
            foreign.close()
    finally:
        if browser is not None:
            browser.close()
        if playwright is not None:
            playwright.stop()
    proof = {'sourceRepositoryId': oracle['repository'], 'originalSha256': oracle['sha256'],
             'conflictSha256': oracle['conflictSha256'], 'phase': phase,
             'browserSha256': context['browserSha256']}
    evidence = _a08.artifact(request['artifactDirectory'], 'seafile-browser-proof.json', _a08.encoded(proof))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {assertion: True for assertion in sorted(expected)},
            'artifacts': {'seafile-browser.png': artifact, 'seafile-browser-proof.json': evidence}}


def execute_appliance_browser(*args):
    # Independent V4 fresh-install case; never adopts the legacy native predecessor.
    import runpy
    return runpy.run_path(str(Path(__file__).resolve().with_name('appliance_keycloak_case.py')))['execute'](*args)


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        result = execute(_a08.read_json(args.request))
        _a08.artifact(Path(args.result).parent, Path(args.result).name, _a08.encoded(result))
    except Exception:
        raise SystemExit('Seafile browser original workflow denied or uncertain; no replay') from None


if __name__ == '__main__':
    main()
