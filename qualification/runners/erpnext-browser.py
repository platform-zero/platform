#!/usr/bin/python3
"""ERPNext Desk browser Customer lifecycle, source-ID readback and non-member denial.

The native accounting/worker case is separate. This browser never edits an existing
record on RESTORE, creates users, installs a site or replays a lost Save acknowledgement.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from pathlib import Path
import re
import secrets
from urllib.parse import quote, unquote, urlsplit
from a09_business import assert_case, browser_args, decode, private, require, save, sealed_account

ORIGIN = 'https://erp.datamancy.net/'
ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}


def oracle_check(oracle):
    require(isinstance(oracle, dict) and set(oracle) == {'owner', 'name', 'route', 'customerId'} and
            re.fullmatch(r'[a-z][a-z0-9_.@-]{2,65}', oracle['owner']) and
            re.fullmatch(r'Original ERP customer [a-f0-9]{24}', oracle['name']) and
            isinstance(oracle['customerId'], str) and
            re.fullmatch(r'[A-Za-z0-9_. -]{1,100}', oracle['customerId']) and
            oracle['route'] == ORIGIN + 'app/customer/' + quote(oracle['customerId'], safe=''),
            'foreign original ERP customer identity')


def login(page, account):
    # Selected Caddy ERP group gate returns 403 without its live OAuth2 proxy
    # session. Begin the real fixed gateway flow; never bypass /oauth2/auth.
    page.goto('https://keycloak-auth.datamancy.net/oauth2/start?rd=' +
              quote(ORIGIN + 'login', safe=''), wait_until='domcontentloaded', timeout=30000)
    page.wait_for_url(lambda url: urlsplit(url).hostname == 'auth.datamancy.net', timeout=30000)
    page.locator('input[name=username]').fill(account['username'])
    page.locator('input[name=password]').fill(account['password'])
    page.locator('input[type=submit]').click(timeout=15000)
    page.wait_for_url(lambda url: urlsplit(url).hostname == 'erp.datamancy.net', timeout=30000)
    if '/login' not in urlsplit(page.url).path: return
    page.locator('input[name=usr]').fill(account['username'])
    page.locator('input[name=pwd]').fill(account['password'])
    page.get_by_role('button', name=re.compile('Log ?in', re.I)).click(timeout=15000)
    page.wait_for_url(lambda url: '/login' not in urlsplit(url).path, timeout=30000)


def readback(page, oracle):
    response = page.goto(oracle['route'], wait_until='domcontentloaded', timeout=30000)
    require(response is not None and response.status == 200 and
            urlsplit(page.url).path == urlsplit(oracle['route']).path,
            'original ERP Desk record route changed')
    page.locator('[data-fieldname="customer_name"] input').first.wait_for(timeout=30000)
    require(page.locator('[data-fieldname="customer_name"] input').first.input_value() == oracle['name'],
            'original ERP customer form changed')
    # Real Frappe resource readback binds primary key and permitted owner session,
    # not merely an attractive Desk heading or an echoed navigation URL.
    result = page.evaluate('''async name => { const r=await fetch('/api/resource/Customer/'+encodeURIComponent(name),
        {credentials:'same-origin',headers:{Accept:'application/json'}});
        return {status:r.status,body:r.status===200?(await r.json()).data:null}; }''', oracle['customerId'])
    require(result['status'] == 200 and isinstance(result['body'], dict) and
            result['body']['name'] == oracle['customerId'] and
            result['body']['customer_name'] == oracle['name'] and
            result['body']['customer_type'] == 'Individual',
            'original ERP native Customer record unavailable')


def execute(request, browser_factory=None):
    phase, required = assert_case(request, 'erpnext', 'WEB', {'BROWSER'}, ASSERTIONS)
    require(request.get('url') == ORIGIN and request['context']['origin'] == ORIGIN,
            'foreign ERP Desk origin')
    ctx = request['context']; executable, args = browser_args(ctx, 'erp.datamancy.net', phase)
    owner = sealed_account(ctx, 'ownerCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
    outsider = sealed_account(ctx, 'outsiderCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
    require(owner['username'] != outsider['username'], 'ERP outsider equals original owner')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle)
        require(oracle['owner'] == owner['username'], 'original ERP actor changed')
    else:
        require(request['sourceOracle'] is None, 'new ERP journey inherited a customer')
        nonce = secrets.token_hex(12)
        oracle = {'owner': owner['username'], 'name': 'Original ERP customer ' + nonce,
                  'customerId': '', 'route': ''}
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
            allowed = url.scheme == 'https' and url.hostname in {
                'erp.datamancy.net', 'auth.datamancy.net', 'keycloak-auth.datamancy.net'} and url.port is None
            if phase == 'RESTORE' and route.request.method not in ('GET', 'HEAD'):
                allowed = allowed and route.request.method == 'POST' and (
                    url.hostname in {'auth.datamancy.net', 'keycloak-auth.datamancy.net'} or url.path in {
                    '/api/method/login', '/api/method/frappe.desk.form.load.getdoc',
                    '/api/method/frappe.desk.search.search_link'})
            if allowed: route.continue_()
            else: route.abort()
        page = browser.new_context(ignore_https_errors=False, service_workers='block', locale='en-US').new_page()
        page.route('**/*', restrict)
        login(page, owner)
        if phase == 'INSTALL':
            page.goto(ORIGIN + 'app/customer/new-customer-1', wait_until='domcontentloaded', timeout=30000)
            page.locator('[data-fieldname="customer_name"] input').first.fill(oracle['name'])
            page.locator('[data-fieldname="customer_type"] select').first.select_option(label='Individual')
            page.locator('[data-fieldname="customer_group"] input').first.fill('All Customer Groups')
            page.locator('[data-fieldname="territory"] input').first.fill('All Territories')
            require(page.locator('[data-fieldname="customer_name"] input').first.input_value() == oracle['name'],
                    'native ERP customer form changed before submission')
            save(root / 'erp-browser-customer-intent.json', {'name': oracle['name'], 'actor': oracle['owner']})
            page.get_by_role('button', name='Save', exact=True).first.click(timeout=15000)
            page.wait_for_url(lambda url: '/app/customer/' in urlsplit(url).path and
                              '/new-customer-' not in urlsplit(url).path, timeout=30000)
            oracle['customerId'] = unquote(urlsplit(page.url).path.removeprefix('/app/customer/'))
            oracle['route'] = ORIGIN + 'app/customer/' + quote(oracle['customerId'], safe='')
        oracle_check(oracle)
        readback(page, oracle)
        denied = browser.new_context(ignore_https_errors=False, service_workers='block', locale='en-US').new_page()
        denied.route('**/*', restrict)
        login(denied, outsider)
        response = denied.goto(oracle['route'], wait_until='domcontentloaded', timeout=30000)
        native = denied.evaluate('''async name => {const r=await fetch('/api/resource/Customer/'+encodeURIComponent(name),
            {credentials:'same-origin',headers:{Accept:'application/json'}}); return r.status;}''', oracle['customerId'])
        require(native in (401, 403, 404) and oracle['name'] not in denied.locator('body').inner_text(),
                'non-member ERP user read source business record')
        receipt = save(root / 'erp-browser-proof.json', {'route': oracle['route'],
            'outsiderStatus': native, 'phase': phase})
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'erp-browser-proof.json': receipt}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('ERP Desk effect uncertain; retain original intents, no replay') from None


if __name__ == '__main__':
    main()
