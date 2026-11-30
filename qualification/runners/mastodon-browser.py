#!/usr/bin/python3
"""Official Chromium UI reads original private Mastodon status through selected QClient.

No old Java/host nsenter, SPKI bypass, public DNS or status recreation.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before effects')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import mail_social_qualified as shared
import social_phase_client as social

NATIVE_SHA256 = '51064d74d5ae93a7cd4264590126863be16600eee23249b31993a8a783e87264'
SELF = Path(__file__).resolve()
source = SELF.with_name('mastodon-native.py')
if source.is_symlink() or hashlib.sha256(source.read_bytes()).hexdigest() != NATIVE_SHA256:
    raise SystemExit('Mastodon original native source changed')
spec = importlib.util.spec_from_file_location('social_native_original', source)
feature = importlib.util.module_from_spec(spec); spec.loader.exec_module(feature)
ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
HOST = 'social.datamancy.net'


def predecessor(context, invocation, oracle):
    prior = Path(context['sourceNativeOracleFile'])
    result = prior.parent / 'native-result.json'
    social.need(prior.name == 'oracle.json' and Path(context['sourceNativeObservationFile']) == result and
        social.sha(social.private(prior)) == context['sourceNativeOracleSha256'] and
        social.sha(social.private(result)) == context['sourceNativeObservationSha256'] and
        json.loads(social.private(prior)) == oracle, 'Original browser native predecessor bytes changed')
    native = json.loads(social.private(result))
    social.need(native['schemaVersion'] == 2 and native['serviceId'] == 'mastodon' and
        native['surface'] == 'HEADLESS' and native['variant'] == 'NATIVE' and
        native['phase'] == 'INSTALL' and native['generationId'] == invocation['binding']['generationId'] and
        native['artifacts']['oracle.json'] == context['sourceNativeOracleSha256'] and
        native['journey'] == 'workflow' and set(native['assertions']) == feature.NATIVE and
        all(value is True for value in native['assertions'].values()),
        'Original native journey not acknowledged')


def browser_binary(context):
    file = Path(context['browserExecutable'])
    social.need(file.is_absolute() and file.is_file() and not file.is_symlink() and
        file.resolve() == file and re.fullmatch('[a-f0-9]{64}', context['browserSha256']) and
        social.sha(file.read_bytes()) == context['browserSha256'], 'Unpinned QClient Chromium')
    return str(file)


def routes(page, route):
    target = urlsplit(route.request.url)
    if target.scheme == 'https' and target.hostname == HOST and target.port is None and not target.username:
        route.continue_()
    elif target.scheme in ('blob', 'data') and (target.scheme == 'data' or target.hostname == HOST):
        route.continue_()
    else:
        route.abort()


def login(browser, role, password, root, phase):
    page = browser.new_page(ignore_https_errors=False, service_workers='block')
    page.route('**/*', lambda route: routes(page, route))
    shared.save(root / ('mastodon-' + role + '-browser-login.intent.json'), {
        'phase': phase, 'role': role, 'action': 'ORIGINAL_UI_LOGIN_NO_PUBLICATION'})
    page.goto('https://' + HOST + '/auth/sign_in', wait_until='domcontentloaded', timeout=30000)
    page.locator('#user_email').fill(role + '@localhost.invalid')
    page.locator('#user_password').fill(password)
    page.locator('button[type=submit],input[type=submit]').first.click()
    page.wait_for_url(lambda url: urlsplit(str(url)).path != '/auth/sign_in', timeout=30000)
    social.need('auth/sign_in' not in urlsplit(page.url).path and
        page.locator('a[href="/@' + role + '"]').count() > 0,
        'Original signed-in Mastodon UI did not show this account profile')
    return page


def read_status(page, oracle, owner):
    social.need(all(re.fullmatch(r'[0-9]+', oracle[k]) for k in ('ownerId', 'readerId', 'statusId')) and
                oracle['ownerId'] != oracle['readerId'], 'Original distinct social actors/status required')
    target = 'https://' + HOST + '/@owner/' + oracle['statusId']
    # A SPA may return a 200 shell. In that case a generic on-screen error
    # isn't enough: observe the stock client's own read of this status, not an
    # adapter-issued API probe. Only retain status codes, never session headers.
    status_codes = set()
    if not owner:
        endpoint = 'https://' + HOST + '/api/v1/statuses/' + oracle['statusId']
        def watch(response):
            if response.url == endpoint and response.request.method == 'GET':
                status_codes.add(response.status)
        page.on('response', watch)
    response = page.goto(target, wait_until='domcontentloaded', timeout=30000)
    social.need(response and response.url == target and page.url == target and
                response.status in ((200,) if owner else (200, 403, 404)),
                'Original status navigation failed or redirected')
    # A profile link anywhere in the UI is not a session identity. Read only the
    # current account ID from the stock web client's bootstrap, never its token.
    viewer = page.locator('script#initial-state').evaluate(
        'el => JSON.parse(el.textContent).meta.me', timeout=15000)
    social.need(viewer == oracle['ownerId' if owner else 'readerId'],
                'Status view did not belong to the original signed-in account')
    if owner:
        status = page.locator('.detailed-status')
        status.locator('.status__content').get_by_text(oracle['statusText'], exact=True).wait_for(
            state='visible', timeout=15000)
        path = oracle['mediaPath']
        social.need(re.fullmatch(r'/system/[A-Za-z0-9_./-]+', path) and '..' not in path.split('/'),
                    'Original browser media escaped selected ingress')
        media = 'https://' + HOST + path
        # The visible image may be a thumbnail; the gallery link identifies its original.
        picture = status.locator(f'a:is([href="{path}"],[href="{media}"]) img, '
                                 f'img:is([src="{path}"],[src="{media}"])').first
        picture.wait_for(state='visible', timeout=15000)
        social.need(picture.evaluate('async img => { await img.decode(); return img.naturalWidth > 0; }'),
                    'Original media not rendered in status')
        actual = page.evaluate('''async u => {
          const r=await fetch(u,{credentials:'same-origin'});
          if(!r.ok)throw Error('Original media refused');
          const bytes=await r.arrayBuffer();const digest=await crypto.subtle.digest('SHA-256',bytes);
          return Array.from(new Uint8Array(digest)).map(x=>x.toString(16).padStart(2,'0')).join('');
        }''', media)
        social.need(actual == oracle['mediaSha256'], 'Original uploaded media bytes changed')
    else:
        denial = page.get_by_text(re.compile(
            r"^(?:Not found|Forbidden|This (?:post|status) (?:is unavailable|does not exist)|"
            r"The page you are looking for isn't here)[.!]?$", re.I))
        denial.wait_for(state='visible', timeout=15000)
        page.remove_listener('response', watch)
        social.need((response.status != 200 or status_codes) and status_codes <= {403, 404},
                    'No matching refusal of original status')
        social.need(oracle['statusText'] not in page.locator('body').inner_text() and
                    not page.locator('.detailed-status').count(),
                    'Denied account still sees status content')
    social.need(page.url == target, 'Status UI navigated away from original permalink')
    return page.screenshot(full_page=False)


def execute(request):
    invocation, context, phase, root = shared.case(request, 'mastodon')
    social.need(set(invocation['requiredAssertions']) == ASSERTIONS | (RESTORE if phase == 'RESTORE' else set()) and
        request['url'] == 'https://' + HOST + '/', 'Wrong Mastodon browser journey')
    original = json.loads(social.private(context['originalSocialOracleFile']))
    if phase == 'INSTALL':
        predecessor(context, invocation, original)
        social.need(original['sourceGenerationId'] == invocation['binding']['generationId'])
    else:
        from a08_collaboration import startup
        startup(social.startup_request(request), original, {'mastodon-db-init', 'mastodon-db-migrate',
            'mastodon-fresh-users', 'mastodon-rss-feature', 'mastodon-db-finalize',
            'mastodon-bridge-journal-init'})
        social.need(request['sourceOracle'] == original and
                    original['sourceGenerationId'] != invocation['binding']['generationId'])
    identity = feature.observed(invocation, context, phase)  # Actual QClient/selected r9/CA/script issuer.
    social.need(identity['originalLeafSha256'] == original['originalLeafSha256'])
    users = json.loads(social.private(context['mastodonUiUsersFile']))
    social.need(set(users) == {'owner', 'reader'} and
        all(re.fullmatch('[a-f0-9]{64}', value) for value in users.values()))
    from playwright.sync_api import sync_playwright
    artifacts = {}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, executable_path=browser_binary(context),
            args=['--no-proxy-server', '--disable-extensions', '--no-sandbox'])
        try:
            for role in ('owner', 'reader'):
                page = login(browser, role, users[role], root, phase)
                try:
                    photo = read_status(page, original, role == 'owner')
                    name = 'mastodon-original-' + (role if role == 'owner' else 'reader-denial') + '.png'
                    artifacts[name] = shared.save(root / name, photo)
                    marker = 'mastodon-' + role + '-browser-login.intent.json'
                    artifacts[marker] = social.sha(social.private(root / marker))
                finally: page.close()
        finally: browser.close()
    evidence = {'originalStatusId': original['statusId'], 'originalMediaSha256': original['mediaSha256'],
                'ownerId': original['ownerId'], 'readerId': original['readerId'],
                'ownerUi': True, 'readerDenied': True}
    artifacts['mastodon-original-browser.json'] = shared.save(root / 'mastodon-original-browser.json', evidence)
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {name: True for name in sorted(ASSERTIONS | (RESTORE if phase == 'RESTORE' else set()))},
            'artifacts': artifacts, 'oracle': original}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    shared.save(args.result, execute(json.loads(social.private(args.request))))


if __name__ == '__main__': main()
