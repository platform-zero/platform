#!/usr/bin/python3
"""Official Forgejo web UI: original private repository/issue and outsider denial.

The restored client authenticates original subjects but never recreates original objects. The
browser-profile resolver is scoped to the owned browser process, never global DNS.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from pathlib import Path
import re
import secrets
from urllib.parse import quote, urlsplit

ORIGIN = 'https://forgejo.datamancy.net/'
BROWSER = {'browser-workflow', 'browser-authorization-denial'}


def require(value, message):
    # Legacy helpers live on the legacy script path, not the isolated v2 import path.
    from a09_business import require as check
    check(value, message)


def execute_appliance_browser(binding, row, paths, verify, save, check_only):
    """v2 hook only; never redirect the legacy runner or synthesize guest results."""
    import runpy
    if binding['case'] != 'forgejo--workflow--web--browser' or row['adapter'] != 'runners/forgejo-browser.py':
        raise ValueError('foreign Forgejo guest case')
    verify()
    gate = runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))
    if gate['ORIGINS'].get(binding['case']) != 'https://forgejo.p0.home.arpa/':
        raise ValueError('Forgejo guest binding is not integrated')
    return gate['execute'](binding, row, paths, verify, save, check_only)


def oracle_check(value, owner):
    require(isinstance(value, dict) and set(value) == {'owner', 'repository', 'issue', 'title', 'body'} and
            value['owner'] == owner and isinstance(value['repository'], str) and
            re.fullmatch(r'p0v3-[a-f0-9]{24}', value['repository']) and
            type(value['issue']) is int and value['issue'] > 0 and
            value['title'] == 'Original browser issue ' + value['repository'][5:] and
            value['body'] == 'Original browser note ' + value['repository'][5:],
            'foreign original Forgejo browser oracle')


def document(page, url, statuses):
    response = page.goto(url, wait_until='domcontentloaded', timeout=30000)
    require(response is not None and response.url == page.url == url and
            response.request.redirected_from is None and response.status in statuses,
            'missing direct original Forgejo document')


def signed_in(page, identity):
    # A public profile link (or merely leaving /user/login) does not identify the session.
    # enrollFreshActors gives each native actor this distinct local address.
    document(page, ORIGIN + 'user/settings/account', {200})
    page.get_by_text(identity['username'] + '@localhost.invalid', exact=True).first.wait_for(state='visible')


def login(page, identity):
    document(page, ORIGIN + 'user/login', {200})
    page.locator('input[name=user_name]').fill(identity['username'], timeout=15000)
    page.locator('input[name=password]').fill(identity['password'], timeout=15000)
    page.get_by_role('button', name=re.compile(r'^sign in$', re.I)).click(timeout=15000)
    page.wait_for_url(lambda url: url.startswith(ORIGIN) and urlsplit(url).path != '/user/login', timeout=30000)
    signed_in(page, identity)


def read_original(page, base, issue_url, oracle):
    document(page, base, {200})
    document(page, base + '/settings', {200})
    require(page.locator('input[name=private]').is_checked(), 'original repository is not private')
    document(page, issue_url, {200})
    for key in ('title', 'body'):
        page.get_by_text(oracle[key], exact=True).first.wait_for(state='visible')


def check_denial(page, base, issue_url, oracle, outsider):
    for url in (base, issue_url):
        document(page, url, {403, 404})
        body = page.locator('body').inner_text()
        require(all(oracle[key] not in body for key in ('title', 'body')),
                'outsider learned original private Git issue content')
    signed_in(page, outsider)


def allowed_request(method, url, create, base):
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or parsed.netloc != urlsplit(ORIGIN).netloc:
        return False
    if method in {'GET', 'HEAD'}:
        return True
    # Site background requests are not authority for additional mutations.
    forms = {ORIGIN + 'user/login'}
    if create:
        forms.update({ORIGIN + 'repo/create', base + '/issues/new'})
    return method == 'POST' and url in forms


def execute(request, browser_factory=None):
    from a09_business import assert_case, browser_args, save, sealed_account
    invocation = request['invocation']
    phase, expected = assert_case(request, 'forgejo', 'WEB', {'BROWSER'}, BROWSER)
    require(request['url'] == ORIGIN and request['context']['origin'] == ORIGIN,
            'foreign Git browser hostname')
    ctx = request['context']
    owner = sealed_account(ctx, 'ownerCredentialFile', user_pattern='owner')
    outsider = sealed_account(ctx, 'outsiderCredentialFile', user_pattern='outsider')
    require(owner['password'] != outsider['password'], 'Git denial credential equals owner credential')
    executable, args = browser_args(ctx, 'forgejo.datamancy.net', phase)
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle, owner['username'])
    else:
        require(request['sourceOracle'] is None, 'install cannot inherit source')
        nonce = secrets.token_hex(12)
        oracle = {'owner': owner['username'], 'repository': 'p0v3-' + nonce,
                  'issue': 0, 'title': 'Original browser issue ' + nonce,
                  'body': 'Original browser note ' + nonce}
    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable, headless=True, args=args)
    artifact_dir = Path(request['artifactDirectory'])
    try:
        browser = browser_factory()
        base = ORIGIN + quote(owner['username']) + '/' + oracle['repository']

        def actor_page(*, create=False):
            def restrict(route):
                if allowed_request(route.request.method, route.request.url, create, base):
                    route.continue_()
                else:
                    route.abort()
            context = browser.new_context(ignore_https_errors=False, service_workers='block')
            context.route('**/*', restrict)
            return context.new_page()

        page = actor_page(create=phase == 'INSTALL')
        login(page, owner)
        if phase == 'INSTALL':
            document(page, ORIGIN + 'repo/create', {200})
            page.locator('input[name=repo_name]').fill(oracle['repository'])
            page.locator('input[name=private]').check()
            save(artifact_dir / 'forgejo-web-repo-intent.json',
                 {'owner': oracle['owner'], 'repo': oracle['repository']})
            page.get_by_role('button', name=re.compile(r'^create repository$', re.I)).click(timeout=20000)
            page.wait_for_url(re.compile('^' + re.escape(base) + '/?$'), timeout=30000)
            document(page, base + '/issues/new', {200})
            page.locator('input[name=title]').fill(oracle['title'])
            page.locator('textarea[name=content]').fill(oracle['body'])
            save(artifact_dir / 'forgejo-web-issue-intent.json', {'repo': oracle['repository'], 'title': oracle['title']})
            page.get_by_role('button', name=re.compile(r'^(create issue|submit new issue)$', re.I)).click(timeout=20000)
            issue_path = re.compile(re.escape(base) + r'/issues/([1-9][0-9]*)\Z')
            page.wait_for_url(issue_path, timeout=30000)
            match = issue_path.fullmatch(page.url)
            require(match is not None, 'original browser issue create acknowledgement uncertain')
            oracle['issue'] = int(match.group(1))
        oracle_check(oracle, owner['username'])
        issue_url = base + '/issues/' + str(oracle['issue'])
        read_original(page, base, issue_url, oracle)
        denied = actor_page()
        login(denied, outsider)
        check_denial(denied, base, issue_url, oracle, outsider)
        proof = save(artifact_dir / 'forgejo-browser-proof.json',
                     {'repository': oracle['repository'], 'issue': oracle['issue'], 'phase': phase})
    finally:
        if browser is not None:
            browser.close()
        if playwright is not None:
            playwright.stop()
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': {'forgejo-browser-proof.json': proof}}


def main():
    from a09_business import decode, private, save
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Git UI acknowledgement uncertain; preserve durable intents and original state') from None


if __name__ == '__main__':
    main()
