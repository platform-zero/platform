#!/usr/bin/python3
"""Private BookStack OIDC browser: author a book/page, search and deny an outsider.

RESTORE opens the original page only. It never replays book/page authoring or OIDC
registration. Browser accepts only the two exact original hosts on the scoped bridge.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit
from a09_business import (assert_case, bookstack_browser_args, decode, private,
                          require, save, sealed_account)

ORIGIN = 'https://bookstack.datamancy.net/'
HOSTS = {'bookstack.datamancy.net', 'auth.datamancy.net'}
ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}


def oracle_check(oracle):
    require(isinstance(oracle, dict) and set(oracle) == {'owner', 'bookName', 'pageName', 'text', 'pageUrl'} and
            re.fullmatch(r'[a-z][a-z0-9_.@-]{2,65}', oracle['owner']) and
            re.fullmatch(r'Original browser book [a-f0-9]{24}', oracle['bookName']) and
            re.fullmatch(r'Original browser page [a-f0-9]{24}', oracle['pageName']) and
            re.fullmatch(r'Original browser text [a-f0-9]{24}', oracle['text']) and
            len({oracle[name].rsplit(' ', 1)[-1] for name in ('bookName', 'pageName', 'text')}) == 1 and
            isinstance(oracle['pageUrl'], str) and
            re.fullmatch(r'https://bookstack\.datamancy\.net/books/[a-z0-9-]+/page/[a-z0-9-]+', oracle['pageUrl']),
            'foreign original wiki browser oracle')


def login(page, account):
    page.goto(ORIGIN + 'login', wait_until='domcontentloaded', timeout=30000)
    # Pinned BookStack OIDC login: do not fall back to a local account form.
    page.get_by_role('link', name=re.compile('OpenID|Keycloak|Single Sign', re.I)).click(timeout=15000)
    page.wait_for_url(lambda url: urlsplit(url).hostname == 'auth.datamancy.net', timeout=30000)
    page.locator('input[name=username]').fill(account['username'])
    page.locator('input[name=password]').fill(account['password'])
    page.locator('input[type=submit]').click(timeout=15000)
    page.wait_for_url(lambda url: urlsplit(url).hostname == 'bookstack.datamancy.net' and
                      '/login' not in urlsplit(url).path, timeout=30000)


def readback(page, oracle):
    page.goto(oracle['pageUrl'], wait_until='domcontentloaded', timeout=30000)
    page.get_by_role('heading', name=oracle['pageName'], level=1).wait_for(timeout=30000)
    page.get_by_text(oracle['text'], exact=True).wait_for(timeout=30000)
    page.locator('#header-search-box-input').fill(oracle['pageName'])
    page.locator('#header-search-box-input').press('Enter')
    page.wait_for_url(lambda url: urlsplit(url).path == '/search', timeout=30000)
    page.locator('a[href="' + oracle['pageUrl'] + '"]').first.click(timeout=15000)
    page.get_by_text(oracle['text'], exact=True).wait_for(timeout=30000)


def execute(request, browser_factory=None):
    phase, required = assert_case(request, 'bookstack', 'WEB', {'BROWSER'}, ASSERTIONS)
    require(request.get('url') == ORIGIN and request['context']['origin'] == ORIGIN,
            'foreign BookStack browser origin')
    ctx = request['context']
    executable, args = bookstack_browser_args(ctx, phase)
    owner = sealed_account(ctx, 'ownerCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
    outsider = sealed_account(ctx, 'outsiderCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
    require(owner['username'] != outsider['username'], 'outsider shares wiki identity')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle)
        require(oracle['owner'] == owner['username'], 'original wiki owner changed')
    else:
        require(request['sourceOracle'] is None, 'install inherited foreign wiki state')
        nonce = secrets.token_hex(12)
        oracle = {'owner': owner['username'], 'bookName': 'Original browser book ' + nonce,
                  'pageName': 'Original browser page ' + nonce, 'text': 'Original browser text ' + nonce,
                  'pageUrl': ''}
    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable, headless=True, args=args)
    root = Path(request['artifactDirectory'])
    try:
        browser = browser_factory()
        def restrict(route):
            url = urlsplit(route.request.url)
            allowed = (url.scheme == 'https' and url.hostname in HOSTS and url.port is None and
                (phase == 'INSTALL' or route.request.method in {'GET', 'HEAD'} or
                 (url.hostname == 'auth.datamancy.net' and route.request.method == 'POST')))
            if allowed: route.continue_()
            else: route.abort()
        page = browser.new_context(ignore_https_errors=False, service_workers='block', locale='en-US').new_page()
        page.route('**/*', restrict)
        login(page, owner)
        if phase == 'INSTALL':
            page.goto(ORIGIN + 'books', wait_until='domcontentloaded', timeout=30000)
            page.get_by_role('link', name='Create New Book', exact=True).click(timeout=15000)
            page.locator('input[name=name]').fill(oracle['bookName'])
            save(root / 'bookstack-browser-book-intent.json', {'name': oracle['bookName']})
            page.get_by_role('button', name='Save Book', exact=True).click(timeout=15000)
            page.wait_for_url(lambda url: '/create' not in urlsplit(url).path, timeout=30000)
            page.get_by_role('link', name='New Page', exact=True).first.click(timeout=15000)
            page.locator('input[name=name]').fill(oracle['pageName'])
            page.frame_locator('#html-editor_ifr').locator('body[contenteditable=true]').fill(oracle['text'])
            save(root / 'bookstack-browser-page-intent.json', {'bookName': oracle['bookName'],
                'pageName': oracle['pageName'], 'content': oracle['text']})
            page.get_by_role('button', name='Save Page', exact=True).click(timeout=15000)
            page.wait_for_url(lambda url: '/page/' in urlsplit(url).path and '/draft/' not in url, timeout=30000)
            oracle['pageUrl'] = page.url
        oracle_check(oracle)
        readback(page, oracle)
        guest = browser.new_context(ignore_https_errors=False, service_workers='block').new_page()
        guest.route('**/*', restrict)
        login(guest, outsider)
        response = guest.goto(oracle['pageUrl'], wait_until='domcontentloaded', timeout=30000)
        require(response.status in (401, 403, 404) or oracle['text'] not in guest.locator('body').inner_text(),
                'outsider read original private wiki page')
        require(oracle['text'] not in guest.locator('body').inner_text(), 'outsider saw source wiki text')
        receipt = save(root / 'bookstack-browser-proof.json', {'pageUrl': oracle['pageUrl'],
            'phase': phase, 'outsiderDenied': True})
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'],
            'oracle': oracle, 'assertions': {name: True for name in sorted(required)},
            'artifacts': {'bookstack-browser-proof.json': receipt}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Original wiki browser effect uncertain; retain intents; no replay') from None


if __name__ == '__main__':
    main()
