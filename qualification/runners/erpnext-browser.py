#!/usr/bin/python3
"""Historical exact-host ERP Desk case. No site setup, enrollment or Save on recovery."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from hashlib import sha256
from pathlib import Path
import re
import secrets
from urllib.parse import quote, urlsplit

ORIGIN = 'https://erp.datamancy.net/'
ISSUER = 'https://auth.datamancy.net/'
GATEWAY = 'https://keycloak-auth.datamancy.net/'
ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}
LEDGER_ROLE = 'P0v3 Ledger Operator'
EMAIL = re.compile(r'[a-z0-9][a-z0-9._+%-]*@[a-z0-9.-]+')
LOGIN = r'[a-z][a-z0-9_.@-]{2,65}'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def document_id(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,99}', value)


def oracle_check(o):
    require(isinstance(o, dict) and set(o) == {'owner', 'outsider', 'ownerSso', 'outsiderSso', 'company', 'name', 'route', 'customerId'} and
            all(isinstance(o[k], str) and re.fullmatch(LOGIN, o[k]) for k in ('ownerSso', 'outsiderSso')) and
            o['ownerSso'] != o['outsiderSso'] and
            all(isinstance(o[k], str) and EMAIL.fullmatch(o[k]) for k in ('owner', 'outsider')) and
            o['owner'] != o['outsider'] and document_id(o['company']) and document_id(o['customerId']) and
            re.fullmatch(r'Original ERP customer [a-f0-9]{24}', o['name']) and
            o['route'] == ORIGIN + 'app/customer/' + quote(o['customerId'], safe=''),
            'foreign original ERP actor, company or Customer')


def actors(ctx):
    # Never submit a site-local secret to the issuer. These separate, byte-pinned
    # SSO inputs must come from the controller; old two-file contexts fail closed.
    from a09_business import decode, private, sealed_account
    result = {}
    for role in ('owner', 'outsider'):
        key = role + 'SsoCredentialFile'
        require(key in ctx and re.fullmatch(r'[0-9a-f]{64}', ctx.get(role + 'SsoCredentialSha256', '')),
                'missing separate original ERP gateway grant')
        raw = private(ctx[key])
        require(sha256(raw).hexdigest() == ctx[role + 'SsoCredentialSha256'],
                'original ERP gateway grant changed')
        sso = decode(raw)
        require(isinstance(sso, dict) and set(sso) == {'username', 'password'} and
                re.fullmatch(LOGIN, sso['username']) and re.fullmatch(r'[0-9a-f]{64}', sso['password']),
                'invalid ERP gateway grant')
        app = sealed_account(ctx, role + 'CredentialFile', user_pattern=LOGIN)
        # Frappe User.name is email, even if a login uses the original short alias.
        user = app['username']
        native_id = f'p0v3-erp-{role}@localhost.invalid' if user == role else user
        require(EMAIL.fullmatch(native_id) and sso['username'] not in ('guest', 'administrator'),
                'unbound ERP principal')
        result[role] = (sso, app, native_id)
    owner, outsider = result['owner'], result['outsider']
    require(owner[2] != outsider[2] and owner[0]['username'] != outsider[0]['username'] and
            len({a['password'] for actor in (owner, outsider) for a in actor[:2]}) == 4,
            'ERP identity or secret reused across boundaries')
    return owner, outsider


def who(page, native_id):
    require(page.url.startswith(ORIGIN) and page.evaluate('''async () => {
        const r = await fetch('/api/method/frappe.auth.get_logged_user', {redirect:'error'});
        return r.ok ? (await r.json()).message : null;
    }''') == native_id, 'wrong or unsigned Frappe session')


def login(page, actor):
    sso, app, native_id = actor
    # Start at the historical gateway; the fixed return still traverses the ERP GROUP route.
    page.goto(GATEWAY + 'oauth2/start?rd=' + quote(ORIGIN + 'login', safe=''),
              wait_until='domcontentloaded', timeout=30000)
    page.wait_for_url(lambda url: url.startswith(ISSUER), timeout=30000)
    page.locator('input[name=username]').fill(sso['username'])
    page.locator('input[name=password]').fill(sso['password'])
    page.locator('input[type=submit]').click(timeout=15000)
    page.wait_for_url(lambda url: url.startswith(ORIGIN) and urlsplit(url).path == '/login', timeout=30000)
    page.locator('#login_email').fill(app['username'])
    page.locator('#login_password').fill(app['password'])
    page.locator('.btn-login:visible').click(timeout=15000)
    page.wait_for_url(lambda url: url.startswith(ORIGIN) and urlsplit(url).path != '/login', timeout=30000)
    who(page, native_id)


def company_name(page):
    # Customer is a site master, not a company-owned transaction. Establish the
    # single permitted original Company independently; never run setup_complete.
    rows = page.evaluate('''async () => {
        const r = await fetch('/api/resource/Company?limit_page_length=2', {redirect:'error'});
        return r.ok ? (await r.json()).data : null;
    }''')
    require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict) and
            document_id(rows[0].get('name')), 'original Company missing or ambiguous')
    return rows[0]['name']


def open_form(page, doctype, key):
    require(doctype in ('Company', 'Customer') and document_id(key), 'invalid Desk form')
    route = ORIGIN + 'app/' + doctype.lower() + '/' + quote(key, safe='')
    response = page.goto(route, wait_until='domcontentloaded', timeout=30000)
    require(response is not None and response.status == 200 and page.url == route, 'original Desk route changed')
    page.wait_for_function('([dt,id]) => window.cur_frm?.doc?.doctype === dt && cur_frm.doc.name === id && !cur_frm.doc.__islocal',
                           arg=[doctype, key], timeout=30000)


def field_text(page, field):
    # The Ledger Operator may read a saved form but cannot write Customer or
    # Company. Do not wait for a hidden editable input or trust cur_frm alone.
    field = page.locator(f'.form-layout:visible .frappe-control[data-fieldname="{field}"]:visible')
    value = field.locator('input:visible, .control-value:visible')
    value.wait_for(timeout=30000)
    return value.evaluate("el => el.matches('input') ? el.value : el.innerText.trim()")


def create_customer(page, oracle, root):
    from a09_business import save
    page.goto(ORIGIN + 'app/customer', wait_until='domcontentloaded', timeout=30000)
    page.get_by_role('button', name='Add Customer', exact=True).click()
    dialog = page.locator('.modal:visible')
    dialog.locator('input[data-fieldname=customer_name]').fill(oracle['name'])
    dialog.get_by_role('button', name='Edit Full Form', exact=True).click()
    dialog.wait_for(state='hidden')
    form = page.locator('.form-layout:visible')
    form.locator('[data-fieldname=customer_type] select:visible').select_option(label='Individual')
    for field, text in [('customer_group', 'All Customer Groups'), ('territory', 'All Territories')]:
        link = form.locator(f'input[data-fieldname={field}]:visible'); link.fill(text); link.press('Tab')
    require(field_text(page, 'customer_name') == oracle['name'], 'original Customer intent changed')
    save(root / 'erp-browser-customer-intent.json', dict(oracle))
    page.locator('.page-head .primary-action:visible').filter(has_text=re.compile(r'^\s*Save\s*$')).click(timeout=15000)
    page.wait_for_function("() => window.cur_frm?.doc?.doctype === 'Customer' && !cur_frm.doc.__islocal && cur_frm.doc.name", timeout=30000)
    key = page.evaluate('cur_frm.doc.name'); require(document_id(key), 'missing saved Customer key')
    oracle.update(customerId=key, route=ORIGIN + 'app/customer/' + quote(key, safe=''))


def readback(page, oracle):
    open_form(page, 'Customer', oracle['customerId'])
    require(field_text(page, 'customer_name') == oracle['name'], 'original rendered Customer changed')
    doc = page.evaluate('''async id => {
        const r = await fetch('/api/resource/Customer/'+encodeURIComponent(id), {redirect:'error'});
        return r.ok ? (await r.json()).data : null;
    }''', oracle['customerId'])
    require(isinstance(doc, dict) and doc.get('name') == oracle['customerId'] and
            doc.get('customer_name') == oracle['name'] and doc.get('customer_type') == 'Individual' and
            doc.get('owner') == oracle['owner'], 'original native Customer or author changed')


def verify_denial(page, oracle):
    response = page.goto(oracle['route'], wait_until='domcontentloaded', timeout=30000)
    require(response is not None and response.url == oracle['route'] and response.status in (200, 403),
            'original Desk denial route missing')
    # A blank shell/absent text alone is not a rendered refusal. A Website User
    # redirected to login is not evidence of this signed-in record boundary.
    page.get_by_text(re.compile(r'^(Not Permitted|Permission Denied|Not Permitted to access this resource)\.?$', re.I)).first.wait_for()
    who(page, oracle['outsider'])
    require(oracle['name'] not in page.locator('body').inner_text(), 'Customer disclosed on denial page')
    verdict = page.evaluate('''async id => {
        const r = await fetch('/api/resource/Customer/'+encodeURIComponent(id), {redirect:'error'});
        const body = await r.json();
        return [r.status, body.exc_type, !('data' in body)];
    }''', oracle['customerId'])
    require(verdict == [403, 'PermissionError', True], 'no authenticated Frappe Customer permission refusal')


def execute(request, browser_factory=None):
    from a09_business import assert_case, browser_args, save
    phase, required = assert_case(request, 'erpnext', 'WEB', {'BROWSER'}, ASSERTIONS)
    ctx = request['context']
    require(request.get('url') == ORIGIN and ctx['origin'] == ORIGIN, 'foreign ERP Desk origin')
    require(document_id(ctx.get('originalCompany')), 'approved original ERP Company not bound')
    executable, args = browser_args(ctx, 'erp.datamancy.net', phase)
    owner, outsider = actors(ctx)
    principals = {'owner': owner[2], 'outsider': outsider[2],
                  'ownerSso': owner[0]['username'], 'outsiderSso': outsider[0]['username']}
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle)
        require(all(oracle[k] == v for k, v in principals.items()), 'original ERP actors changed')
        require(all(re.fullmatch('[a-f0-9]{64}', ctx.get(k, '')) for k in
                    ('sourceIdentityLeafSha256', 'sourceGatewayLeafSha256')), 'original ERP SSO bridges missing')
    else:
        require(request['sourceOracle'] is None, 'new ERP journey inherited a Customer')
        oracle = {**principals, 'name': 'Original ERP customer ' + secrets.token_hex(12)}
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
            allowed = route.request.url.startswith((ORIGIN, ISSUER, GATEWAY))
            if phase == 'RESTORE' and route.request.method not in ('GET', 'HEAD'):
                allowed = allowed and route.request.method == 'POST' and (
                    route.request.url.startswith((ISSUER, GATEWAY)) or url.path in {
                    '/api/method/login', '/api/method/frappe.desk.form.load.getdoc',
                    '/api/method/frappe.desk.search.search_link'})
            if allowed: route.continue_()
            else: route.abort()
        def new_page():
            context = browser.new_context(ignore_https_errors=False, accept_downloads=False,
                                          service_workers='block', locale='en-US')
            context.route('**/*', restrict)
            return context.new_page()
        page = new_page(); login(page, owner)
        page.wait_for_function('() => Array.isArray(window.frappe?.user_roles)', timeout=30000)
        roles = page.evaluate('frappe.user_roles')
        require(isinstance(roles, list) and LEDGER_ROLE in roles and
                not {'System Manager', 'Accounts Manager', 'Administrator'}.intersection(roles),
                'ordinary ERP ledger role missing or elevated')
        company = company_name(page)
        require(company == ctx['originalCompany'] and (phase == 'INSTALL' or company == oracle['company']),
                'original ERP Company changed')
        if phase == 'INSTALL': oracle['company'] = company
        open_form(page, 'Company', company)
        require(field_text(page, 'company_name') == company, 'original Company not rendered')
        denied = new_page(); login(denied, outsider)
        if phase == 'INSTALL': create_customer(page, oracle, root)
        oracle_check(oracle)
        readback(page, oracle)
        verify_denial(denied, oracle)
        receipt = save(root / 'erp-browser-proof.json', {'route': oracle['route'], 'company': company,
            'outsiderStatus': 403, 'phase': phase})
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'erp-browser-proof.json': receipt}}


def execute_appliance_browser(*args):
    # The v2 lifecycle (not this module) owns selection, operator setup handoff,
    # trust, phase intents and stopped-source fencing. No C1/guest fallback.
    import runpy
    require(args[0]['case'] == 'erpnext--workflow--web--browser', 'foreign ERP appliance case')
    return runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](*args)


def main():
    import sys
    if sys.argv[1:2] == ['--guest-phase']:
        import runpy
        try:
            runpy.run_path(str(Path(__file__).with_name('guest_erpnext_host.py')))['worker'](sys.argv[2:],sys.stdin.buffer)
        except (Exception, KeyboardInterrupt):
            raise SystemExit('ERP phase refused; retain attempt without replay') from None
        return
    from a09_business import decode, private, save
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('ERP Desk effect uncertain; retain original intents, no replay') from None


if __name__ == '__main__':
    main()
