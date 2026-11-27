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
from a09_business import assert_case, browser_args, decode, private, require, save, sealed_account

ORIGIN = 'https://forgejo.datamancy.net/'
BROWSER = {'browser-workflow', 'browser-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def oracle_check(value, owner):
    require(isinstance(value, dict) and set(value) == {'owner', 'repository', 'issue', 'title', 'body'} and
            value['owner'] == owner and re.fullmatch(r'p0v3-[a-f0-9]{24}', value['repository']) and
            isinstance(value['issue'], int) and value['issue'] > 0 and
            re.fullmatch(r'Original browser issue [a-f0-9]{24}', value['title']) and
            re.fullmatch(r'Original browser note [a-f0-9]{24}', value['body']),
            'foreign original Forgejo browser oracle')


def login(page, identity):
    page.goto(ORIGIN + 'user/login', wait_until='domcontentloaded', timeout=30000)
    page.locator('input[name=user_name]').fill(identity['username'], timeout=15000)
    page.locator('input[name=password]').fill(identity['password'], timeout=15000)
    page.get_by_role('button', name=re.compile(r'^sign in$', re.I)).click(timeout=15000)
    page.get_by_role('link', name=identity['username'], exact=True).first.wait_for(timeout=30000)


def execute(request, browser_factory=None):
    invocation = request['invocation']; phase = invocation['binding']['phase']
    phase, expected = assert_case(request, 'forgejo', 'WEB', {'BROWSER'}, BROWSER)
    require(request['url'] == ORIGIN and request['context']['origin'] == ORIGIN,
            'foreign Git browser hostname')
    ctx = request['context']
    owner = sealed_account(ctx, 'ownerCredentialFile', user_pattern=r'[a-z][a-z0-9-]{2,40}')
    outsider = sealed_account(ctx, 'outsiderCredentialFile', user_pattern=r'[a-z][a-z0-9-]{2,40}')
    require(owner['username'] != outsider['username'], 'Git denial identity equals owner')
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
        auth = browser.new_context(ignore_https_errors=False, service_workers='block')
        page = auth.new_page()
        def restrict(route):
            url = urlsplit(route.request.url)
            permitted = url.scheme == 'https' and url.hostname == 'forgejo.datamancy.net' and url.port is None
            if phase == 'RESTORE' and route.request.method not in {'GET', 'HEAD'}:
                permitted = permitted and url.path == '/user/login' and route.request.method == 'POST'
            if permitted:
                route.continue_()
            else:
                route.abort()
        page.route('**/*', restrict)
        login(page, owner)
        base = ORIGIN + quote(owner['username']) + '/' + oracle['repository']
        if phase == 'INSTALL':
            page.goto(ORIGIN + 'repo/create', wait_until='domcontentloaded', timeout=30000)
            page.locator('input[name=repo_name]').fill(oracle['repository'])
            page.locator('input[name=private]').check()
            save(artifact_dir / 'forgejo-web-repo-intent.json',
                 {'owner': oracle['owner'], 'repo': oracle['repository']})
            page.get_by_role('button', name=re.compile(r'^create repository$', re.I)).click(timeout=20000)
            page.wait_for_url(re.compile('^' + re.escape(base) + '/?$'), timeout=30000)
            page.goto(base + '/issues/new', wait_until='domcontentloaded', timeout=30000)
            page.locator('input[name=title]').fill(oracle['title'])
            page.locator('textarea[name=content]').fill(oracle['body'])
            save(artifact_dir / 'forgejo-web-issue-intent.json', {'repo': oracle['repository'], 'title': oracle['title']})
            page.get_by_role('button', name=re.compile(r'^(create issue|submit new issue)$', re.I)).click(timeout=20000)
            match = re.fullmatch(re.escape(base) + r'/issues/(\d+)', page.url)
            require(match is not None, 'original browser issue create acknowledgement uncertain')
            oracle['issue'] = int(match.group(1))
        oracle_check(oracle, owner['username'])
        page.goto(base + '/issues/' + str(oracle['issue']), wait_until='domcontentloaded', timeout=30000)
        require(page.get_by_text(oracle['title'], exact=True).count() >= 1 and
                page.get_by_text(oracle['body'], exact=True).count() >= 1,
                'original browser issue/content missing')
        proof = save(artifact_dir / 'forgejo-browser-proof.json',
                     {'repository': oracle['repository'], 'issue': oracle['issue'], 'phase': phase})
        denied = browser.new_context(ignore_https_errors=False, service_workers='block').new_page()
        denied.route('**/*', restrict)
        login(denied, outsider)
        response = denied.goto(base + '/issues/' + str(oracle['issue']), wait_until='domcontentloaded', timeout=30000)
        require(response.status in (403, 404) and oracle['title'] not in denied.locator('body').inner_text(),
                'outsider accessed original private Git issue')
    finally:
        if browser is not None:
            browser.close()
        if playwright is not None:
            playwright.stop()
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': {'forgejo-browser-proof.json': proof}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Git UI acknowledgement uncertain; preserve durable intents and original state') from None


if __name__ == '__main__':
    main()
