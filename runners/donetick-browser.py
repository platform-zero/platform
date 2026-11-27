#!/usr/bin/python3
"""Official Donetick web UI original chore and outsider denial, not an HTTP API substitute.

INSTALL does one UI chore creation under a durable attempted intent. RESTORE can
log in with original subjects and inspect the original named chore, never create it.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
from urllib.parse import quote, urlsplit
from a09_business import assert_case, browser_args, decode, private, require, save, sealed_account

ORIGIN = 'https://donetick.datamancy.net/'
ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}


def oracle_check(oracle):
    require(isinstance(oracle, dict) and set(oracle) == {'owner', 'choreName', 'description', 'permalink'} and
            re.fullmatch(r'[a-z][a-z0-9_.-]{2,45}', oracle['owner']) and
            re.fullmatch(r'Original web chore [a-f0-9]{24}', oracle['choreName']) and
            re.fullmatch(r'Original private chore description [a-f0-9]{24}', oracle['description']) and
            re.fullmatch(r'https://donetick\.datamancy\.net/chores?/\d+', oracle['permalink']),
            'foreign original web chore')


def login(page, identity, issuer):
    require(identity['username'] == issuer['username'] and identity['password'] != issuer['password'],
            'official UI actor cannot reuse native password for issuer login')
    page.goto('https://keycloak-auth.datamancy.net/oauth2/start?rd=' +
              quote(ORIGIN, safe=''), wait_until='domcontentloaded', timeout=30000)
    page.wait_for_url(lambda url: urlsplit(url).hostname == 'auth.datamancy.net', timeout=30000)
    page.locator('input[name=username]').fill(issuer['username'])
    page.locator('input[name=password]').fill(issuer['password'])
    page.locator('input[type=submit]').click(timeout=15000)
    page.wait_for_url(lambda url: urlsplit(url).hostname == 'donetick.datamancy.net', timeout=30000)
    cookies = [cookie for cookie in page.context.cookies(ORIGIN) if
               cookie['name'] == '_p0v3_edge' and cookie['secure'] and cookie['httpOnly'] and
               cookie['domain'].lstrip('.') == 'datamancy.net']
    require(len(cookies) == 1, 'official UI actor did not obtain its own selected GROUP session')
    page.goto(ORIGIN, wait_until='domcontentloaded', timeout=30000)
    page.locator('input[name=username]').fill(identity['username'], timeout=15000)
    page.locator('input[name=password]').fill(identity['password'], timeout=15000)
    page.get_by_role('button', name=re.compile(r'^(log in|sign in)$', re.I)).click(timeout=15000)
    page.get_by_text(re.compile(r'^my chores$|^chores$', re.I)).first.wait_for(timeout=30000)


def execute(request, browser_factory=None):
    phase, required = assert_case(request, 'donetick', 'WEB', {'BROWSER'}, ASSERTIONS)
    require(request['url'] == ORIGIN and request['context']['origin'] == ORIGIN,
            'foreign chore browser host')
    ctx = request['context']; executable, args = browser_args(ctx, 'donetick.datamancy.net', phase)
    owner = sealed_account(ctx, 'ownerCredentialFile')
    app_nonmember = sealed_account(ctx, 'appNonMemberCredentialFile')
    gateway_outsider = sealed_account(ctx, 'outsiderCredentialFile')
    owner_sso = sealed_account(ctx, 'ownerSsoCredentialFile')
    app_sso = sealed_account(ctx, 'appNonMemberSsoCredentialFile')
    gateway_sso = sealed_account(ctx, 'gatewayOutsiderSsoCredentialFile')
    require((owner['username'], app_nonmember['username'], gateway_outsider['username']) ==
            ('owner', 'app-nonmember', 'outsider') and
            gateway_sso['username'] == gateway_outsider['username'] and
            len({owner['password'], app_nonmember['password'], gateway_outsider['password'],
                 owner_sso['password'], app_sso['password'], gateway_sso['password']}) == 6 and
            ctx['appNonMemberSubject'] == app_nonmember['username'] and
            ctx['gatewayOutsiderSubject'] == gateway_outsider['username'],
            'official app circle denial cannot substitute the separately gateway-denied actor')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle)
        require(oracle['owner'] == owner['username'], 'original chore identity replaced')
    else:
        require(request['sourceOracle'] is None, 'install inherited source chore')
        nonce = secrets.token_hex(12)
        oracle = {'owner': owner['username'], 'choreName': 'Original web chore ' + nonce,
                  'description': 'Original private chore description ' + nonce, 'permalink': ''}
    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable, headless=True, args=args)
    artifacts = Path(request['artifactDirectory'])
    try:
        browser = browser_factory()
        page = browser.new_context(ignore_https_errors=False, service_workers='block').new_page()
        def restrict(route):
            url = urlsplit(route.request.url)
            allowed = url.scheme == 'https' and url.hostname in {
                'donetick.datamancy.net', 'auth.datamancy.net', 'keycloak-auth.datamancy.net'} and url.port is None
            if phase == 'RESTORE' and route.request.method not in {'GET', 'HEAD'}:
                allowed = allowed and route.request.method == 'POST' and (
                    url.hostname in {'auth.datamancy.net', 'keycloak-auth.datamancy.net'} or
                    url.hostname == 'donetick.datamancy.net' and url.path == '/api/v1/auth/login')
            if allowed:
                route.continue_()
            else:
                route.abort()
        page.route('**/*', restrict)
        login(page, owner, owner_sso)
        if phase == 'INSTALL':
            page.get_by_role('button', name=re.compile(r'^add chore$|^new chore$', re.I)).click(timeout=15000)
            page.get_by_role('textbox', name=re.compile(r'^name$|^chore name$', re.I)).fill(oracle['choreName'])
            page.get_by_role('textbox', name=re.compile(r'^description$', re.I)).fill(oracle['description'])
            save(artifacts / 'donetick-web-create-intent.json',
                 {'originalName': oracle['choreName'], 'owner': oracle['owner']})
            page.get_by_role('button', name=re.compile(r'^save$|^create chore$', re.I)).click(timeout=15000)
        page.get_by_text(oracle['choreName'], exact=True).first.wait_for(timeout=30000)
        if phase == 'INSTALL':
            page.get_by_text(oracle['choreName'], exact=True).first.click(timeout=15000)
            oracle['permalink'] = page.url
        oracle_check(oracle)
        page.goto(oracle['permalink'], wait_until='domcontentloaded', timeout=30000)
        page.get_by_text(oracle['description'], exact=True).first.wait_for(timeout=30000)
        screenshot = page.screenshot()
        proof = save(artifacts / 'donetick-browser-proof.json',
                     {'originalName': oracle['choreName'], 'description': oracle['description'], 'phase': phase})
        # Explicit UI logout: a new browser context alone is insufficient if server session
        # cookies or shared native account state survive the target restore.
        app_page = browser.new_context(ignore_https_errors=False, service_workers='block').new_page()
        app_page.route('**/*', restrict)
        login(app_page, app_nonmember, app_sso)
        denied_response = app_page.goto(oracle['permalink'], wait_until='domcontentloaded', timeout=30000)
        require(denied_response is not None and denied_response.status in {200, 401, 403, 404},
                'Official UI did not return a bounded private-chore denial or authenticated shell')
        if denied_response.status == 200:
            # A SPA may serve the route shell with HTTP 200. Wait until the authenticated
            # list is rendered; absence of text in an unrendered shell is NOT denial.
            app_page.get_by_text(re.compile(r'^my chores$|^chores$', re.I)).first.wait_for(timeout=30000)
        require(app_page.get_by_text(oracle['choreName'], exact=True).count() == 0 and
                app_page.get_by_text(oracle['description'], exact=True).count() == 0,
                'GROUP-authorized app non-member learned original private chore via official UI')
    finally:
        if browser is not None:
            browser.close()
        if playwright is not None:
            playwright.stop()
    screen = artifacts / 'donetick-browser.png'
    fd = os.open(screen, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(screenshot)
        output.flush(); os.fsync(output.fileno())
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'donetick-browser-proof.json': proof, 'donetick-browser.png':
                          hashlib.sha256(screenshot).hexdigest()}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Original chore UI uncertain; preserve intents, no replay') from None


if __name__ == '__main__':
    main()
