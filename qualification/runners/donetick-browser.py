#!/usr/bin/python3
"""Generation browser case: original chore and app nonmember denial, not gateway denial.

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
import runpy
import sys
from urllib.parse import quote, urlsplit
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # -IB guest worker / v2 run_path: no cwd-based imports
try:
    from a09_business import assert_case, browser_args, decode, private, require, save, sealed_account
finally:
    sys.path.pop(0)

ORIGIN = 'https://donetick.datamancy.net/'
ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}
DETAIL_LINK = re.compile(r'https://donetick\.datamancy\.net/chores?/[1-9][0-9]*\Z')


def oracle_check(oracle):
    require(isinstance(oracle, dict) and set(oracle) == {'owner', 'choreName', 'description', 'permalink'} and
            re.fullmatch(r'[a-z][a-z0-9_.-]{2,45}', oracle['owner']) and
            re.fullmatch(r'Original web chore [a-f0-9]{24}', oracle['choreName']) and
            re.fullmatch(r'Original private chore description [a-f0-9]{24}', oracle['description']) and
            DETAIL_LINK.fullmatch(oracle['permalink']),
            'foreign original web chore')


def frontend_response(page, method, path):
    # Observe the UI's request; never issue a second request on the actor's behalf.
    return page.expect_response(lambda r: r.url == ORIGIN + path and r.request.method == method and
                                r.request.resource_type in {'xhr', 'fetch'} and r.frame == page.main_frame,
                                timeout=30000)


def no_private_text(page, oracle):
    require(all(page.get_by_text(oracle[key], exact=False).count() == 0
                for key in ('choreName', 'description')),
            'private chore content present in nonmember view')


def visit_detail(page, oracle, *, nonmember):
    oracle_check(oracle)
    link = oracle['permalink']
    with frontend_response(page, 'GET', 'api/v1/chores/' + link.rsplit('/', 1)[1]) as lookup:
        shell = page.goto(link, wait_until='domcontentloaded', timeout=30000)
    require(shell is not None and shell.status == 200 and shell.url == link,
            'expected the original application document, not a redirect or HTTP error page')
    detail = lookup.value
    if nonmember:
        # The reviewed app-specific not-found shape is distinguishable from a gateway
        # refusal, an expired login and an internal lookup error. Unknown shapes stop.
        require(detail.status == 404 and detail.json() == {'error': 'Chore not found'},
                'no scoped application refusal for original chore')
        page.get_by_text(re.compile(r'^(?:chore|task) not found[.!]?$', re.I)).wait_for(state='visible')
        no_private_text(page, oracle)
    else:
        require(detail.status == 200, 'original chore did not load')
        for key in ('choreName', 'description'):
            page.get_by_text(oracle[key], exact=True).first.wait_for(state='visible')
    require(page.url == link, 'original detail view was replaced')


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
    with frontend_response(page, 'GET', 'api/v1/chores/') as listing:
        with frontend_response(page, 'POST', 'api/v1/auth/login') as signed_in:
            page.get_by_role('button', name=re.compile(r'^(log in|sign in)$', re.I)).click(timeout=15000)
        require(signed_in.value.status == 200, 'native UI login failed')
    require(listing.value.status == 200 and isinstance(listing.value.json().get('res'), list),
            'authenticated chore list did not load')
    page.get_by_text(re.compile(r'^my chores$|^chores$', re.I)).first.wait_for(timeout=30000)
    return cookies[0]['value']  # compare in memory only; not an identity or a proof artifact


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
            (owner_sso['username'], app_sso['username'], gateway_sso['username']) ==
            (owner['username'], app_nonmember['username'], gateway_outsider['username']) and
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
        owner_edge = login(page, owner, owner_sso)
        if phase == 'INSTALL':
            page.get_by_role('button', name=re.compile(r'^add chore$|^new chore$', re.I)).click(timeout=15000)
            page.get_by_role('textbox', name=re.compile(r'^name$|^chore name$', re.I)).fill(oracle['choreName'])
            page.get_by_role('textbox', name=re.compile(r'^description$', re.I)).fill(oracle['description'])
            save(artifacts / 'donetick-web-create-intent.json',
                 {'originalName': oracle['choreName'], 'owner': oracle['owner']})
            page.get_by_role('button', name=re.compile(r'^save$|^create chore$', re.I)).click(timeout=15000)
        # Open the named item as a user; a list label and a separately reachable
        # URL do not prove that the list still points to the original task.
        page.get_by_text(oracle['choreName'], exact=True).click(timeout=15000)
        page.wait_for_url(DETAIL_LINK if phase == 'INSTALL' else oracle['permalink'], timeout=30000)
        if phase == 'INSTALL':
            oracle['permalink'] = page.url
        visit_detail(page, oracle, nonmember=False)
        screenshot = page.screenshot()
        # Separate empty context; repeat both logins and require this actor's own list.
        app_page = browser.new_context(ignore_https_errors=False, service_workers='block').new_page()
        app_page.route('**/*', restrict)
        require(login(app_page, app_nonmember, app_sso) != owner_edge,
                'app nonmember reused the owner gateway session')
        no_private_text(app_page, oracle)
        visit_detail(app_page, oracle, nonmember=True)
    finally:
        if browser is not None:
            browser.close()
        if playwright is not None:
            playwright.stop()
    proof = save(artifacts / 'donetick-browser-proof.json',
                 {'originalName': oracle['choreName'], 'description': oracle['description'], 'phase': phase})
    screen = artifacts / 'donetick-browser.png'
    fd = os.open(screen, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(screenshot)
        output.flush(); os.fsync(output.fileno())
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'donetick-browser-proof.json': proof, 'donetick-browser.png':
                          hashlib.sha256(screenshot).hexdigest()}}


def task_intents(root, phase):
    """For the v2 host phase lease, not a guest receipt. No resume of partial writes."""
    actions = ('request-membership', 'approve-assignee', 'create-list', 'create-task', 'assign-task', 'complete-task')
    root = Path(root)
    require(phase == 'install' and root == root.resolve() and root.is_dir() and
            root.stat().st_uid == os.getuid() and root.stat().st_mode & 0o7777 == 0o700,
            'expected a private fresh install journal')
    paths = {action: root / ('donetick-' + action + '.intent') for action in actions}
    require(not any(os.path.lexists(path) for path in paths.values()), 'uncertain original action; no replay')
    index = 0

    def spend(action):
        nonlocal index
        pos, index = index, -1  # failed order or uncertain acknowledgement poisons this handle
        require(0 <= pos < len(actions) and actions[pos] == action, 'unexpected DoneTick action')
        save(paths[action], {'action': action})  # O_EXCL + file and directory fsync before returning
        index = pos + 1
    return spend


def execute_appliance_browser(binding, row, paths, verify, save_result, check_only):
    require(binding['case'] == 'donetick--workflow--web--browser' and row['adapter'] == 'runners/donetick-browser.py',
            'foreign appliance entry')
    runpy.run_path(str(HERE/'guest_donetick_case.py'))['admit'](binding['imageSha256'], 0)
    return runpy.run_path(str(HERE/'appliance_keycloak_case.py'))['execute'](binding, row, paths, verify, save_result, check_only)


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
