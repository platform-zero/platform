#!/usr/bin/python3
"""Firefly III official browser expense/account lifecycle and original balance readback.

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
from a09_business import assert_case, browser_args, decode, private, require, save, sealed_account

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
            oracle['firstUseOwnerUrl'] != oracle['firstUseOutsiderUrl'] and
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
    page.goto(ORIGIN + 'login', wait_until='domcontentloaded', timeout=30000)
    if urlsplit(page.url).hostname == 'auth.datamancy.net':
        page.locator('input[name=username]').fill(credentials['username'])
        page.locator('input[name=password]').fill(credentials['password'])
        page.locator('input[type=submit]').click(timeout=15000)
        page.wait_for_url(lambda url: urlsplit(url).hostname == 'firefly.datamancy.net', timeout=30000)
        if '/login' not in urlsplit(page.url).path: return
    page.locator('input[name=email]').fill(credentials['username'])
    page.locator('input[name=password]').fill(credentials['password'])
    require(page.locator('input[name=password_confirmation]').count() == 0,
            'restored app demanded fresh owner registration; never re-create identity')
    page.locator('button[type=submit]').click(timeout=15000)
    page.wait_for_url(lambda url: '/login' not in url and '/register' not in url, timeout=30000)


def native_first_use(page, name, artifacts, principal, phase, original_url=None):
    """Real Firefly v6.7.9 NewUserController UI creates original accounts/currency.

    This does NOT register any user: two native numeric-ID app accounts already exist.
    RESTORE reads their exact original account URLs without invoking /new-user.
    """
    if phase == 'INSTALL':
        require('/new-user' in page.url, 'original native finance user unexpectedly pre-enrolled')
        page.locator('input[name=bank_name]').fill(name)
        page.locator('input[name=bank_balance]').fill('1000.00')
        currency = page.locator('select[name=amount_currency_id_bank_balance]')
        if currency.count():
            euro = [option.get_attribute('value') for option in currency.locator('option').all()
                    if re.search(r'\bEUR\b', option.inner_text())]
            require(len(euro) == 1 and euro[0], 'pinned Firefly original Euro option unavailable')
            currency.select_option(euro[0])
        page.locator('select[name=language]').select_option('en_US')
        require(page.locator('input[name=bank_name]').input_value() == name and
                page.locator('input[name=bank_balance]').input_value() == '1000.00',
                'original first-use native finance values not settled')
        save(artifacts / ('firefly-' + principal + '-first-use-intent.json'),
             {'name': name, 'firstUseAmount': '1000.00', 'principal': principal})
        page.locator('input[type=submit][name=submit]').click(timeout=15000)
        page.wait_for_url(lambda url: '/new-user' not in url, timeout=30000)
        page.goto(ORIGIN + 'accounts/asset', wait_until='domcontentloaded', timeout=30000)
        page.get_by_role('link', name=name, exact=True).first.click(timeout=15000)
        require(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', page.url),
                'native first-use original account acknowledgement uncertain')
        original_url = page.url
    else:
        require('/new-user' not in page.url and original_url is not None,
                'restored native owner needs prohibited first-use replay')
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


def readback(page, oracle):
    account = oracle['accountUrl']; transaction = oracle['transactionUrl']
    page.goto(transaction, wait_until='domcontentloaded', timeout=30000)
    page.get_by_text(oracle['expenseName'], exact=True).first.wait_for(timeout=30000)
    page.get_by_text('-€' + oracle['amount'], exact=True).first.wait_for(timeout=30000)
    source_id = account.rsplit('/', 1)[-1]; transaction_id = transaction.rsplit('/', 1)[-1]
    # Browser UI remains the primary oracle; authenticated read-only native Firefly API
    # additionally binds exact account/transaction IDs, user and calculated balance.
    details = page.evaluate('''async ({source,transaction}) => {
        const headers={Accept:'application/json','X-CSRF-TOKEN':document.querySelector('meta[name=csrf-token]').content,
            'X-Requested-With':'XMLHttpRequest'};
        const t=await fetch('/api/v1/transactions/'+transaction,{headers});
        const a=await fetch('/api/v1/accounts/'+source,{headers});
        if(t.status!==200 || a.status!==200) return null;
        return {transaction:(await t.json()).data.attributes.transactions[0],
                account:(await a.json()).data.attributes};
    }''', {'source': source_id, 'transaction': transaction_id})
    require(isinstance(details, dict) and
            str(details['transaction']['source_id']) == source_id and
            details['transaction']['source_name'] == oracle['accountName'] and
            details['transaction']['destination_name'] == oracle['merchantName'] and
            details['transaction']['type'] == 'withdrawal' and
            Decimal(str(details['transaction']['amount'])) == Decimal(oracle['amount']) and
            details['account']['currency_code'] == 'EUR' and
            Decimal(str(details['account']['current_balance'])) == Decimal(oracle['balance']),
            'original Firefly transaction/owner calculated balance changed')
    page.goto(account, wait_until='domcontentloaded', timeout=30000)
    page.get_by_text('€' + oracle['balance'], exact=True).first.wait_for(timeout=30000)
    page.get_by_text(oracle['expenseName'], exact=True).first.wait_for(timeout=30000)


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
            allowed = url.scheme == 'https' and url.hostname in {'firefly.datamancy.net', 'auth.datamancy.net'} and url.port is None
            if phase == 'RESTORE' and route.request.method not in {'GET', 'HEAD'}:
                allowed = allowed and (url.path == '/login' or url.hostname == 'auth.datamancy.net') and route.request.method == 'POST'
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
            artifacts, 'owner', 'RESTORE', oracle['firstUseOwnerUrl'])
        if phase == 'INSTALL':
            page.goto(ORIGIN + 'accounts/create/asset', wait_until='domcontentloaded', timeout=30000)
            page.locator('input[name=name]').fill(oracle['accountName'])
            page.locator('input[name=opening_balance]').fill('100.00')
            page.locator('input[name=opening_balance_date]').fill(
                (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat())
            if page.locator('input[name=create_another]').is_checked():
                page.locator('input[name=create_another]').uncheck()
            require(page.locator('input[name=name]').input_value() == oracle['accountName'] and
                    page.locator('input[name=opening_balance]').input_value() == '100.00',
                    'genuine account form values did not settle')
            save(artifacts / 'firefly-web-account-intent.json',
                 {'sourceOwner': oracle['owner'], 'name': oracle['accountName'], 'openingAmount': '100.00'})
            page.get_by_role('button', name='Store new asset account', exact=True).click(timeout=15000)
            page.goto(ORIGIN + 'accounts/asset', wait_until='domcontentloaded', timeout=30000)
            page.get_by_role('link', name=oracle['accountName'], exact=True).first.click(timeout=15000)
            require(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', page.url),
                    'original account creation acknowledgement uncertain')
            oracle['accountUrl'] = page.url
            page.goto(ORIGIN + 'transactions/create/withdrawal', wait_until='domcontentloaded', timeout=30000)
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
            require(page.locator('#source_0').input_value() == oracle['accountName'] and
                    page.locator('#dest_0').input_value() == oracle['merchantName'] and
                    page.locator('#amount_0').input_value() == oracle['amount'],
                    'original withdrawal form values changed before submission')
            save(artifacts / 'firefly-web-expense-intent.json',
                 {'sourceAccount': oracle['accountUrl'], 'description': oracle['expenseName'], 'amount': oracle['amount']})
            page.get_by_role('button', name='Submit', exact=True).click(timeout=15000)
            require(re.fullmatch(r'https://firefly\.datamancy\.net/transactions/show/[1-9]\d*', page.url),
                    'original withdrawal acknowledgement uncertain')
            oracle['transactionUrl'] = page.url
        other = browser.new_context(ignore_https_errors=False, service_workers='block',
                                    timezone_id='UTC', locale='en-US').new_page()
        other.route('**/*', restrict)
        login(other, outsider)
        oracle['firstUseOutsiderUrl'] = native_first_use(other, oracle['firstUseOutsiderName'],
            artifacts, 'outsider', 'RESTORE', oracle['firstUseOutsiderUrl'])
        oracle_check(oracle)
        readback(page, oracle)
        response = other.goto(oracle['transactionUrl'], wait_until='domcontentloaded', timeout=30000)
        require(response.status in (401, 403, 404) or
                oracle['expenseName'] not in other.locator('body').inner_text(),
                'outsider read original private Firefly transaction')
        require(oracle['expenseName'] not in other.locator('body').inner_text(),
                'outsider observed original financial content despite denial status')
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
