#!/usr/bin/python3
"""Legacy controller Firefly III browser expense/account lifecycle (not appliance SSO).

No registration, database fixture, API-only creation or original re-post on RESTORE.
Native owner/outsider provisioning and app-scoped original-state credentials are separate
control actions. Source identifiers come from genuine acknowledged UI links.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit
import runpy
import sys
# The existing v2 launcher uses isolated Python (-I); resolve only the
# manifest-pinned sibling helpers, not the invoking working directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from a09_business import assert_case, browser_args, decode, private, require, save, sealed_account
finally:
    sys.path.pop(0)


def execute_appliance_browser(*args):
    if args[0]['case'] != 'firefly-iii--workflow--web--browser':
        raise ValueError('foreign Firefly browser case')
    return runpy.run_path(str(Path(__file__).parent / 'appliance_keycloak_case.py'))['execute'](*args)

ORIGIN = 'https://firefly.datamancy.net/'
ASSERTIONS = {'browser-workflow', 'browser-authorization-denial'}


def oracle_check(oracle):
    require(isinstance(oracle, dict) and set(oracle) == {'owner', 'accountUrl', 'transactionUrl',
            'accountName', 'expenseName', 'merchantName', 'amount', 'balance',
            'firstUseOwnerUrl', 'firstUseOutsiderUrl', 'firstUseOwnerName', 'firstUseOutsiderName'} and
            oracle['owner'] == 'owner@localhost.invalid' and
            re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', oracle['accountUrl']) and
            re.fullmatch(r'https://firefly\.datamancy\.net/transactions/show/[1-9]\d*', oracle['transactionUrl']) and
            re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', oracle['firstUseOwnerUrl']) and
            re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', oracle['firstUseOutsiderUrl']) and
            len({oracle['accountUrl'], oracle['firstUseOwnerUrl'], oracle['firstUseOutsiderUrl']}) == 3 and
            re.fullmatch(r'Original onboarding owner [a-f0-9]{24}', oracle['firstUseOwnerName']) and
            re.fullmatch(r'Original onboarding outsider [a-f0-9]{24}', oracle['firstUseOutsiderName']) and
            re.fullmatch(r'Original wallet [a-f0-9]{24}', oracle['accountName']) and
            re.fullmatch(r'Original expense [a-f0-9]{24}', oracle['expenseName']) and
            re.fullmatch(r'Original merchant [a-f0-9]{24}', oracle['merchantName']) and
            oracle['accountName'].rsplit(' ', 1)[-1] == oracle['expenseName'].rsplit(' ', 1)[-1] ==
            oracle['merchantName'].rsplit(' ', 1)[-1] and
            oracle['firstUseOwnerName'].rsplit(' ', 1)[-1] == oracle['firstUseOutsiderName'].rsplit(' ', 1)[-1] and
            oracle['amount'] == '12.34' and oracle['balance'] == '87.66',
            'foreign original Firefly financial oracle')


def login(page, credentials):
    # The v1 inputs are app-local credentials, not a grant at the realm issuer.
    response = page.goto(ORIGIN + 'login', wait_until='domcontentloaded', timeout=30000)
    require(response is not None and response.status == 200 and page.url == ORIGIN + 'login' and
            page.locator('input[name=password_confirmation]').count() == 0,
            'expected legacy app login; never reuse app credentials for SSO or registration')
    page.locator('input[name=email]').fill(credentials['username'])
    page.locator('input[name=password]').fill(credentials['password'])
    page.locator('button[type=submit]').click(timeout=15000)
    page.wait_for_url(lambda url: '/login' not in url and '/register' not in url, timeout=30000)


def native_first_use(page, name, artifacts, principal, phase, original_url=None):
    """Read the original native predecessor account; never perform first use, even on INSTALL."""
    require(phase in {'INSTALL', 'RESTORE'} and '/new-user' not in page.url and
            re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', original_url or ''),
            'original native account unavailable; first-use replay prohibited')
    page.goto(original_url, wait_until='domcontentloaded', timeout=30000)
    page.get_by_text(name, exact=True).first.wait_for(timeout=30000)
    account_id = original_url.rsplit('/', 1)[-1]
    details = page.evaluate('''async id => {const h={Accept:'application/json',
        'X-CSRF-TOKEN':document.querySelector('meta[name=csrf-token]').content,
        'X-Requested-With':'XMLHttpRequest'};
        const r=await fetch('/api/v1/accounts/'+id,{headers:h});
        return r.status===200 ? (await r.json()).data.attributes : null; }''', account_id)
    require(isinstance(details, dict) and details['name'] == name and
            str(details['currency_code']) == 'EUR' and
            Decimal(str(details['current_balance'])) == Decimal('1000.00'),
            'original native first-use account/currency/balance changed')
    return original_url


def original_page(page, url):
    response = page.goto(url, wait_until='domcontentloaded', timeout=30000)
    require(response is not None and response.status == 200 and page.url == response.url == url and
            response.request.redirected_from is None and
            (response.header_value('content-type') or '').partition(';')[0].strip().lower() == 'text/html',
            'expected exact original Firefly HTML detail page')


def outsider_denials(page, oracle):
    # Caller has just read this principal's *own* first-use account. Require a
    # signed-in Firefly page on each original detail URL, not merely absent text.
    for url in (oracle['transactionUrl'], oracle['accountUrl']):
        response = page.goto(url, wait_until='domcontentloaded', timeout=30000)
        require(response is not None and response.status in (403, 404) and
                response.url == page.url == url and response.request.redirected_from is None,
                'expected direct signed-in Firefly refusal')
        body = page.locator('body').inner_text()
        require('Firefly III' in body and all(oracle[key] not in body for key in
                ('accountName', 'expenseName', 'merchantName', 'balance', 'amount')),
                'unrecognized denial or original financial data visible')
        page.locator('a[href="/accounts/asset"], a[href="' + ORIGIN + 'accounts/asset"]').first.wait_for(
            state='visible', timeout=15000)
    original_page(page, oracle['firstUseOutsiderUrl'])
    page.get_by_text(oracle['firstUseOutsiderName'], exact=True).first.wait_for(timeout=15000)


def visible_readback(page, oracle):
    """Original Core detail pages only. An API representation is not a page witness."""
    account = oracle['accountUrl']; transaction = oracle['transactionUrl']
    require(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', account) and
            re.fullmatch(r'https://firefly\.datamancy\.net/transactions/show/[1-9]\d*', transaction),
            'expected Core UI detail URLs')
    original_page(page, transaction)
    page.get_by_text(oracle['expenseName'], exact=True).first.wait_for(timeout=30000)
    page.get_by_text('-€' + oracle['amount'], exact=True).first.wait_for(timeout=30000)
    original_page(page, account)
    page.get_by_text(oracle['accountName'], exact=True).first.wait_for(timeout=30000)
    page.get_by_text('€' + oracle['balance'], exact=True).first.wait_for(timeout=30000)
    page.get_by_text(oracle['expenseName'], exact=True).first.wait_for(timeout=30000)


def legacy_api_crosscheck(page, oracle):
    """Adapter-issued reads, not requests made by the stock forms or autocomplete."""
    source_id = oracle['accountUrl'].rsplit('/', 1)[-1]
    transaction_id = oracle['transactionUrl'].rsplit('/', 1)[-1]
    details = page.evaluate('''async ({source,transaction}) => {
        const headers={Accept:'application/json','X-CSRF-TOKEN':document.querySelector('meta[name=csrf-token]').content,
            'X-Requested-With':'XMLHttpRequest'};
        const t=await fetch('/api/v1/transactions/'+transaction,{headers});
        const a=await fetch('/api/v1/accounts/'+source,{headers});
        if(t.status!==200 || a.status!==200) return null;
        return {transaction:(await t.json()).data,account:(await a.json()).data};
    }''', {'source': source_id, 'transaction': transaction_id})
    require(isinstance(details, dict) and str(details['account']['id']) == source_id and
            str(details['transaction']['id']) == transaction_id, 'original Firefly resource IDs changed')
    lines = details['transaction']['attributes']['transactions']
    wallet = details['account']['attributes']
    require(len(lines) == 1 and str(lines[0]['source_id']) == source_id and
            lines[0]['source_name'] == wallet['name'] == oracle['accountName'] and
            lines[0]['destination_name'] == oracle['merchantName'] and
            lines[0]['description'] == oracle['expenseName'] and lines[0]['type'] == 'withdrawal' and
            lines[0]['currency_code'] == wallet['currency_code'] == 'EUR' and
            Decimal(str(lines[0]['amount'])) == Decimal(oracle['amount']) and
            Decimal(str(wallet['current_balance'])) == Decimal(oracle['balance']),
            'original Firefly withdrawal or calculated balance changed')


def readback(page, oracle):
    visible_readback(page, oracle)
    # Additional mandatory check for the legacy lane only. Its success or refusal
    # says nothing about the underlying requests made by a stock Core UI submit.
    legacy_api_crosscheck(page, oracle)


def execute(request, browser_factory=None):
    phase, expected = assert_case(request, 'firefly-iii', 'WEB', {'BROWSER'}, ASSERTIONS)
    require(request['url'] == ORIGIN and request['context']['origin'] == ORIGIN,
            'foreign Firefly original hostname')
    ctx = request['context']; executable, args = browser_args(ctx, 'firefly.datamancy.net', phase)
    owner = sealed_account(ctx, 'ownerCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
    outsider = sealed_account(ctx, 'outsiderCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
    require(owner['username'] == 'owner@localhost.invalid' and
            outsider['username'] == 'outsider@localhost.invalid',
            'Firefly native original human UUIDs do not bind two exact app-local users')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle)
        require(oracle['owner'] == owner['username'], 'original financial owner changed')
    else:
        require(request['sourceOracle'] is None, 'new finance journey inherited source account')
        nonce = secrets.token_hex(12)
        source = decode(private(ctx['sourceNativeOracleFile']))
        require(isinstance(source, dict) and source.get('owner') == owner['username'] and
                re.fullmatch(r'Original onboarding owner [a-f0-9]{24}', source.get('firstUseOwnerName', '')) and
                re.fullmatch(r'Original onboarding outsider [a-f0-9]{24}', source.get('firstUseOutsiderName', '')) and
                source['firstUseOwnerName'].rsplit(' ', 1)[-1] ==
                    source['firstUseOutsiderName'].rsplit(' ', 1)[-1] and
                all(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', source.get(key, ''))
                    for key in ('firstUseOwnerUrl', 'firstUseOutsiderUrl')) and
                source['firstUseOwnerUrl'] != source['firstUseOutsiderUrl'],
                'original completed native first-use predecessor absent')
        oracle = {'owner': owner['username'], 'accountName': 'Original wallet ' + nonce,
                  'expenseName': 'Original expense ' + nonce, 'merchantName': 'Original merchant ' + nonce,
                  'amount': '12.34', 'balance': '87.66', 'accountUrl': '', 'transactionUrl': '',
                  'firstUseOwnerName': source['firstUseOwnerName'],
                  'firstUseOutsiderName': source['firstUseOutsiderName'],
                  'firstUseOwnerUrl': source['firstUseOwnerUrl'],
                  'firstUseOutsiderUrl': source['firstUseOutsiderUrl']}
    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable, headless=True, args=args)
    artifacts = Path(request['artifactDirectory'])
    try:
        browser = browser_factory()
        page = browser.new_context(ignore_https_errors=False, service_workers='block',
                                   timezone_id='UTC', locale='en-US').new_page()
        def restrict(route):
            url = urlsplit(route.request.url)
            allowed = url.scheme == 'https' and url.hostname == 'firefly.datamancy.net' and url.port is None
            if phase == 'RESTORE' and route.request.method not in {'GET', 'HEAD'}:
                allowed = allowed and url.path == '/login' and route.request.method == 'POST'
            if allowed: route.continue_()
            else: route.abort()
        page.route('**/*', restrict)
        page.add_locator_handler(page.locator('.shepherd-element.shepherd-enabled'),
            lambda overlay: overlay.get_by_role('button', name='Close Tour', exact=True).click())
        guidance = page.locator('.modal.show:has(#revisitCheckbox)')
        page.add_locator_handler(guidance, lambda overlay: (
            overlay.locator('#revisitCheckbox').uncheck(),
            overlay.get_by_role('button', name='Close', exact=True).last.click()))
        login(page, owner)
        oracle['firstUseOwnerUrl'] = native_first_use(page, oracle['firstUseOwnerName'],
            artifacts, 'owner', phase, oracle['firstUseOwnerUrl'])
        # Refuse before creating financial records if the second actor cannot
        # independently read its own predecessor account in a clean session.
        other = browser.new_context(ignore_https_errors=False, service_workers='block',
                                    timezone_id='UTC', locale='en-US').new_page()
        other.route('**/*', restrict)
        login(other, outsider)
        native_first_use(other, oracle['firstUseOutsiderName'], artifacts, 'outsider', phase,
                         oracle['firstUseOutsiderUrl'])
        if phase == 'INSTALL':
            page.goto(ORIGIN + 'accounts/create/asset', wait_until='domcontentloaded', timeout=30000)
            page.locator('input[name=name]').fill(oracle['accountName'])
            page.locator('input[name=opening_balance]').fill('100.00')
            opening_date = (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()
            page.locator('input[name=opening_balance_date]').fill(opening_date)
            if page.locator('input[name=create_another]').is_checked():
                page.locator('input[name=create_another]').uncheck()
            require(page.locator('input[name=name]').input_value() == oracle['accountName'] and
                    page.locator('input[name=opening_balance]').input_value() == '100.00' and
                    page.locator('input[name=opening_balance_date]').input_value() == opening_date,
                    'genuine account form values did not settle')
            save(artifacts / 'firefly-web-account-intent.json',
                 {'sourceOwner': oracle['owner'], 'name': oracle['accountName'], 'openingAmount': '100.00'})
            page.get_by_role('button', name='Store new asset account', exact=True).click(timeout=15000)
            page.wait_for_url(lambda url: '/accounts/create/' not in url, timeout=30000)
            page.goto(ORIGIN + 'accounts/asset', wait_until='domcontentloaded', timeout=30000)
            page.get_by_role('link', name=oracle['accountName'], exact=True).first.click(timeout=15000)
            require(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', page.url),
                    'original account creation acknowledgement uncertain')
            oracle['accountUrl'] = page.url
            page.goto(ORIGIN + 'transactions/create/withdrawal', wait_until='domcontentloaded', timeout=30000)
            page.locator('#source_0[role=combobox]').wait_for(timeout=30000)
            page.locator('#dest_0[role=combobox]').wait_for(timeout=30000)
            page.locator('#description_0').fill(oracle['expenseName'])
            page.locator('#source_0').fill('')
            page.locator('#source_0').press_sequentially(oracle['accountName'])
            menu = page.locator('#source_0').get_attribute('aria-controls')
            require(re.fullmatch(r'ac-menu-\d+', menu or ''), 'native source account chooser absent')
            page.locator('#' + menu).get_by_text(oracle['accountName'], exact=True).first.click()
            page.locator('#dest_0').press_sequentially(oracle['merchantName'])
            page.locator('#amount_0').fill(oracle['amount'])
            page.locator('#date_0').fill(datetime.now(timezone.utc).date().isoformat() + 'T12:00')
            for field in ('returnButton', 'resetButton', 'rulesButton', 'webhooksButton'):
                if page.locator('#' + field).is_checked(): page.locator('#' + field).uncheck()
            require(page.locator('#description_0').input_value() == oracle['expenseName'] and
                    page.locator('#source_0').input_value() == oracle['accountName'] and
                    page.locator('#dest_0').input_value() == oracle['merchantName'] and
                    page.locator('#amount_0').input_value() == oracle['amount'],
                    'original withdrawal form values changed before submission')
            save(artifacts / 'firefly-web-expense-intent.json',
                 {'sourceAccount': oracle['accountUrl'], 'description': oracle['expenseName'], 'amount': oracle['amount']})
            page.get_by_role('button', name='Submit', exact=True).click(timeout=15000)
            page.wait_for_url(re.compile(r'^https://firefly\.datamancy\.net/transactions/show/[1-9]\d*$'),
                              timeout=30000)
            oracle['transactionUrl'] = page.url
        oracle_check(oracle)
        readback(page, oracle)
        outsider_denials(other, oracle)
        receipt = save(artifacts / 'firefly-browser-proof.json',
            {'originalAccount': oracle['accountUrl'], 'originalTransaction': oracle['transactionUrl'],
             'firstUseOwner': oracle['firstUseOwnerUrl'], 'firstUseOutsider': oracle['firstUseOutsiderUrl'],
             'calculatedBalance': oracle['balance'], 'phase': phase})
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': {'firefly-browser-proof.json': receipt}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Original financial UI effect uncertain; retain intents, no replay') from None


if __name__ == '__main__':
    main()
