#!/usr/bin/python3
"""Firefly III native API + actual manual-file Data Importer journey.

Only the fresh INSTALL uploads a CSV through the pinned importer web UI. RESTORE
reads the exact original native account/transaction IDs; it never re-uploads,
registers an identity or creates a replacement account. Unknown importer UI fails.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
from pathlib import Path
import re
import secrets
import socket
import ssl
from urllib.parse import urlsplit
from a09_business import (assert_case, browser_args, decode,
                          private, require, save, sealed_account)

ORIGIN = 'https://firefly.datamancy.net/'
IMPORTER = 'https://firefly-importer.datamancy.net/'
ASSERTIONS = {'authorization-denial', 'calculated-balances', 'financial-records', 'synthetic-import'}


def oracle_check(value):
    require(isinstance(value, dict) and set(value) == {'owner', 'accountId', 'transactionId',
        'accountName', 'expenseName', 'merchantName', 'amount', 'balance', 'importJobUrl',
        'sourceCsvSha256', 'firstUseOwnerUrl', 'firstUseOutsiderUrl',
        'firstUseOwnerName', 'firstUseOutsiderName'} and value['owner'] == 'owner@localhost.invalid' and
        all(type(value[key]) is int and value[key] > 0 for key in ('accountId', 'transactionId')) and
        all(re.fullmatch(r'Original (?:native wallet|native import|native merchant) [a-f0-9]{24}',
            value[key]) for key in ('accountName', 'expenseName', 'merchantName')) and
        len({value[key].rsplit(' ', 1)[-1] for key in ('accountName', 'expenseName', 'merchantName')}) == 1 and
        value['amount'] == '12.34' and value['balance'] == '87.66' and
        re.fullmatch(r'Original onboarding owner [a-f0-9]{24}', value['firstUseOwnerName']) and
        re.fullmatch(r'Original onboarding outsider [a-f0-9]{24}', value['firstUseOutsiderName']) and
        value['firstUseOwnerName'].rsplit(' ', 1)[-1] == value['firstUseOutsiderName'].rsplit(' ', 1)[-1] ==
            value['accountName'].rsplit(' ', 1)[-1] and
        all(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', value[key])
            for key in ('firstUseOwnerUrl', 'firstUseOutsiderUrl')) and
        value['firstUseOwnerUrl'] != value['firstUseOutsiderUrl'] and
        re.fullmatch(r'https://firefly-importer\.datamancy\.net/submit-data/[A-Za-z0-9-]{12,100}',
            value['importJobUrl']) and
        re.fullmatch(r'[a-f0-9]{64}', value['sourceCsvSha256']),
        'foreign original Firefly importer oracle')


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
            'Firefly native test must never register another user')
    page.locator('button[type=submit]').click(timeout=15000)
    page.wait_for_url(lambda url: '/login' not in url and '/register' not in url, timeout=30000)


def native_api(page, method, path, *, body=None):
    require(method in {'GET', 'POST'} and re.fullmatch(r'/api/v1/(?:accounts(?:/[1-9]\d*)?|transactions(?:/[1-9]\d*)?)', path),
            'unreviewed Firefly API action')
    # The original app session supplies CSRF; no fake bearer, DB access or token
    # copied from the Data Importer. The API response is parsed on the same page.
    result = page.evaluate('''async ({method,path,body}) => {
      const csrf=document.querySelector('meta[name=csrf-token]')?.content;
      if (!csrf) return {status:0};
      const headers={Accept:'application/json','X-CSRF-TOKEN':csrf,'X-Requested-With':'XMLHttpRequest'};
      if (body !== null) headers['Content-Type']='application/json';
      const r=await fetch(path,{method,headers,credentials:'same-origin',
            body:body===null?undefined:JSON.stringify(body),redirect:'manual'});
      return {status:r.status,contentType:r.headers.get('content-type'),
              data:r.headers.get('content-type')?.includes('json')?await r.json():null};
    }''', {'method': method, 'path': path, 'body': body})
    require(result['status'] in ({200, 201} if method == 'POST' else {200}) and
            result['contentType'] and 'json' in result['contentType'] and isinstance(result['data'], dict),
            'original Firefly native API acknowledgement unavailable')
    return result['data']['data']


def readback(page, value):
    account = native_api(page, 'GET', '/api/v1/accounts/' + str(value['accountId']))
    txn = native_api(page, 'GET', '/api/v1/transactions/' + str(value['transactionId']))
    require(str(account['id']) == str(value['accountId']) and
            account['attributes']['name'] == value['accountName'] and
            account['attributes']['currency_code'] == 'EUR' and
            Decimal(str(account['attributes']['current_balance'])) == Decimal(value['balance']) and
            str(txn['id']) == str(value['transactionId']),
            'original imported financial record/account balance changed')
    lines = txn['attributes']['transactions']
    require(len(lines) == 1 and str(lines[0]['source_id']) == str(value['accountId']) and
            lines[0]['source_name'] == value['accountName'] and
            lines[0]['destination_name'] == value['merchantName'] and
            lines[0]['description'] == value['expenseName'] and
            lines[0]['type'] == 'withdrawal' and
            Decimal(str(lines[0]['amount'])) == Decimal(value['amount']),
            'original imported financial transaction unavailable')


def importer_tls(context):
    require(context['importerOrigin'] == IMPORTER and
            re.fullmatch(r'[a-f0-9]{64}', context['sourceImporterLeafSha256']),
            'foreign importer original certificate')
    trust = ssl.create_default_context(cadata=private(context['caFile']).decode())
    with socket.create_connection(('firefly-importer.datamancy.net', 443), timeout=20) as sock:
        with trust.wrap_socket(sock, server_hostname='firefly-importer.datamancy.net') as tls:
            require(hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() ==
                    context['sourceImporterLeafSha256'], 'native importer source TLS leaf changed')


def execute(request, browser_factory=None):
    phase, required = assert_case(request, 'firefly-iii', 'HEADLESS', {'NATIVE'}, ASSERTIONS)
    ctx = request['context']; require(ctx['origin'] == ORIGIN, 'foreign Firefly native origin')
    executable, args = browser_args(ctx, 'firefly.datamancy.net', phase)
    owner = sealed_account(ctx, 'ownerCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
    outsider = sealed_account(ctx, 'outsiderCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
    require(owner['username'] == 'owner@localhost.invalid' and outsider['username'] == 'outsider@localhost.invalid',
            'original Firefly identities missing')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle)
    else:
        require(request['sourceOracle'] is None, 'new financial import inherited source')
        nonce = secrets.token_hex(12)
        oracle = {'owner': owner['username'], 'accountName': 'Original native wallet ' + nonce,
                  'expenseName': 'Original native import ' + nonce,
                  'merchantName': 'Original native merchant ' + nonce, 'amount': '12.34',
                  'balance': '87.66', 'firstUseOwnerName': 'Original onboarding owner ' + nonce,
                  'firstUseOutsiderName': 'Original onboarding outsider ' + nonce,
                  'firstUseOwnerUrl': '', 'firstUseOutsiderUrl': ''}
        # The selected importer is a distinct original public host. Verify its real
        # certificate leaf and original CA before opening its browser OAuth flow.
        require(re.fullmatch(r'[a-f0-9]{64}', ctx.get('sourceImporterLeafSha256', '')) and
                isinstance(ctx.get('importerOrigin'), str) and ctx['importerOrigin'] == IMPORTER,
                'native importer source leaf/origin not bound')
    importer_tls(ctx)
    playwright = None; browser = None
    if browser_factory is None:
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        browser_factory = lambda: playwright.chromium.launch(executable_path=executable, headless=True, args=args)
    root = Path(request['artifactDirectory'])
    try:
        browser = browser_factory()
        page = browser.new_context(ignore_https_errors=False, service_workers='block',
                                   timezone_id='UTC', locale='en-US').new_page()
        def restrict(route):
            url = urlsplit(route.request.url)
            host = {'firefly.datamancy.net', 'firefly-importer.datamancy.net', 'auth.datamancy.net'}
            permitted = url.scheme == 'https' and url.hostname in host and url.port is None
            if phase == 'RESTORE' and route.request.method not in {'GET', 'HEAD'}:
                permitted = permitted and (url.path == '/login' or url.hostname == 'auth.datamancy.net') and route.request.method == 'POST'
            if permitted: route.continue_()
            else: route.abort()
        page.route('**/*', restrict)
        login(page, owner)
        if phase == 'INSTALL':
            require('/new-user' in page.url, 'original Firefly first-use state not fresh')
            page.locator('input[name=bank_name]').fill(oracle['firstUseOwnerName'])
            page.locator('input[name=bank_balance]').fill('1000.00')
            currency = page.locator('select[name=amount_currency_id_bank_balance]')
            require(currency.count() == 1, 'pinned first-use Firefly currency selector absent')
            euro = [option.get_attribute('value') for option in currency.locator('option').all()
                    if re.search(r'\bEUR\b', option.inner_text())]
            require(len(euro) == 1 and euro[0], 'pinned native Euro currency unavailable')
            currency.select_option(euro[0])
            page.locator('select[name=language]').select_option('en_US')
            save(root / 'firefly-native-first-use-intent.json', {'owner': owner['username'],
                'name': oracle['firstUseOwnerName']})
            page.locator('input[type=submit][name=submit]').click(timeout=15000)
            page.wait_for_url(lambda url: '/new-user' not in url, timeout=30000)
            page.goto(ORIGIN + 'accounts/asset', wait_until='domcontentloaded', timeout=30000)
            page.get_by_role('link', name=oracle['firstUseOwnerName'], exact=True).first.click(timeout=15000)
            require(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', page.url),
                    'native owner first-use account ACK missing')
            oracle['firstUseOwnerUrl'] = page.url
            page.goto(ORIGIN + 'accounts/create/asset', wait_until='domcontentloaded', timeout=30000)
            page.locator('input[name=name]').fill(oracle['accountName'])
            page.locator('input[name=opening_balance]').fill('100.00')
            page.locator('input[name=opening_balance_date]').fill(datetime.now(timezone.utc).date().isoformat())
            save(root / 'firefly-native-account-intent.json', {'owner': owner['username'], 'name': oracle['accountName']})
            page.get_by_role('button', name='Store new asset account', exact=True).click(timeout=15000)
            page.goto(ORIGIN + 'accounts/asset', wait_until='domcontentloaded', timeout=30000)
            page.get_by_role('link', name=oracle['accountName'], exact=True).first.click(timeout=15000)
            require(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', page.url),
                    'original native account was not acknowledged')
            oracle['accountId'] = int(page.url.rsplit('/', 1)[-1])
            csv = ('date,description,amount,source,destination\n' +
                   datetime.now(timezone.utc).date().isoformat() + ',' + oracle['expenseName'] +
                   ',-12.34,' + oracle['accountName'] + ',' + oracle['merchantName'] + '\n').encode()
            oracle['sourceCsvSha256'] = hashlib.sha256(csv).hexdigest()
            save(root / 'firefly-native-import-intent.json', {'csvSha256': oracle['sourceCsvSha256'],
                'originalAccountId': oracle['accountId'], 'description': oracle['expenseName']})
            # Official Data Importer manual-file flow: a real upload, mapping and
            # completed job. Never write a Firefly transaction via API and call it an import.
            # Pinned v2.3.5 routes: upload, configure, roles, mapping, conversion,
            # submit. Never infer completion from an upload or a removed route.
            page.goto(IMPORTER + 'new-import/file', wait_until='domcontentloaded', timeout=30000)
            require(page.url == IMPORTER + 'new-import/file' and
                    page.locator('form#store input#importable_file').count() == 1,
                    'pinned importer file flow/OAuth not ready')
            page.locator('form#store input#importable_file').set_input_files({
                'name': 'original.csv', 'mimeType': 'text/csv', 'buffer': csv})
            page.locator('form#store button[type=submit]').click(timeout=15000)
            require(re.fullmatch(r'https://firefly-importer\.datamancy\.net/configure-import/[A-Za-z0-9-]{12,100}',
                    page.url), 'original importer upload acknowledgement missing')
            page.locator('input#headers').check()
            page.locator('select#delimiter').select_option('comma')
            page.locator('input[name=date]').fill('Y-m-d')
            page.locator('form#store button[type=submit]').click(timeout=15000)
            require(re.fullmatch(r'https://firefly-importer\.datamancy\.net/configure-roles/[A-Za-z0-9-]{12,100}',
                    page.url), 'original importer CSV configuration not acknowledged')
            roles = ('date_transaction', 'description', 'amount', 'account-name', 'opposing-name')
            for index, role in enumerate(roles):
                field = page.locator(f'select[name="roles[{index}]"]')
                require(field.count() == 1 and field.locator(f'option[value="{role}"]').count() == 1,
                        'selected importer CSV role absent')
                field.select_option(role)
            # Bind the asset-account CSV value to the exact real new Firefly ID;
            # let importer create the new opposing expense account by its name.
            page.locator('input[name="do_mapping[3]"]').check()
            require(page.locator('input[name="do_mapping[4]"]').count() == 1 and
                    not page.locator('input[name="do_mapping[4]"]').is_checked(),
                    'original merchant must be new, not mapped to another account')
            save(root / 'firefly-native-roles-intent.json', {'roles': list(roles),
                'sourceAccountId': oracle['accountId'], 'sourceCsvSha256': oracle['sourceCsvSha256']})
            page.locator('form[action*="/configure-roles/"] button[type=submit]').click(timeout=15000)
            require(re.fullmatch(r'https://firefly-importer\.datamancy\.net/data-mapping/[A-Za-z0-9-]{12,100}',
                    page.url), 'selected importer original mapping form missing')
            source_value = page.locator('input[name="values[3][0]"]')
            mapped = page.locator('select[name="mapping[3][0]"]')
            require(source_value.count() == 1 and source_value.input_value() == oracle['accountName'] and
                    mapped.count() == 1 and mapped.locator(
                        f'option[value="{oracle["accountId"]}"]').count() == 1,
                    'selected importer source asset account does not match its original Firefly ID')
            mapped.select_option(str(oracle['accountId']))
            save(root / 'firefly-native-mapping-intent.json', {'source': oracle['accountName'],
                'sourceAccountId': oracle['accountId'], 'newMerchant': oracle['merchantName']})
            page.locator('form[action*="/data-mapping/"] button[type=submit]').click(timeout=15000)
            job_id = page.url.rsplit('/', 1)[-1]
            require(re.fullmatch(r'https://firefly-importer\.datamancy\.net/data-conversion/[A-Za-z0-9-]{12,100}',
                    page.url), 'original conversion job URL missing')
            page.get_by_role('button', name=re.compile(r'^Start job')).click(timeout=15000)
            page.wait_for_url(IMPORTER + 'submit-data/' + job_id, timeout=180000)
            save(root / 'firefly-native-submit-intent.json', {'jobId': job_id,
                'sourceAccountId': oracle['accountId'], 'sourceCsvSha256': oracle['sourceCsvSha256']})
            page.get_by_role('button', name=re.compile(r'^Start job')).click(timeout=15000)
            page.wait_for_function('''async id => {const r=await fetch('/submit-data/'+id+'/status',
                {credentials:'same-origin',headers:{Accept:'application/json'}});
                if (!r.ok) return false; const v=await r.json();
                return v.status==='submission_done' &&
                    Object.values(v.errors || {}).length===0 &&
                    v.totalTransactions===1 && v.currentTransaction===1;
            }''', arg=job_id, timeout=180000, polling=1000)
            oracle['importJobUrl'] = page.url
            require(re.fullmatch(r'https://firefly-importer\.datamancy\.net/submit-data/[A-Za-z0-9-]{12,100}',
                    oracle['importJobUrl']), 'selected importer original submission URL missing')
            page.goto(ORIGIN + 'transactions', wait_until='domcontentloaded', timeout=30000)
            page.get_by_role('link', name=oracle['expenseName'], exact=True).first.click(timeout=30000)
            require(re.fullmatch(r'https://firefly\.datamancy\.net/transactions/show/[1-9]\d*', page.url),
                    'original importer transaction did not receive native ID')
            oracle['transactionId'] = int(page.url.rsplit('/', 1)[-1])
        if phase == 'RESTORE':
            require('/new-user' not in page.url, 'restored owner would need prohibited first-use replay')
            page.goto(ORIGIN + 'accounts/show/' + str(oracle['accountId']), wait_until='domcontentloaded', timeout=30000)
        readback(page, oracle)
        # Read the *same* original importer job via its selected HTTPS host in
        # both phases; a Firefly transaction alone is not a job receipt.
        page.goto(oracle['importJobUrl'] + '/status', wait_until='domcontentloaded', timeout=30000)
        job = decode(page.locator('body').inner_text().encode())
        require(isinstance(job, dict) and job.get('status') == 'submission_done' and
                not job.get('errors') and job.get('currentTransaction') == 1 and
                job.get('totalTransactions') == 1,
                'original importer job terminal readback or restored job state missing')
        other = browser.new_context(ignore_https_errors=False, service_workers='block', locale='en-US').new_page()
        other.route('**/*', restrict)
        login(other, outsider)
        if phase == 'INSTALL':
            # A separate native first-use wallet is genuinely required for the
            # outsider; this is not an alternate owner registration or fixture DB.
            require('/new-user' in other.url, 'outsider first-use state not fresh')
            other.locator('input[name=bank_name]').fill(oracle['firstUseOutsiderName'])
            other.locator('input[name=bank_balance]').fill('1000.00')
            currency = other.locator('select[name=amount_currency_id_bank_balance]')
            require(currency.count() == 1, 'outsider first-use currency selector absent')
            euro = [option.get_attribute('value') for option in currency.locator('option').all()
                    if re.search(r'\bEUR\b', option.inner_text())]
            require(len(euro) == 1 and euro[0], 'outsider Euro currency unavailable')
            currency.select_option(euro[0])
            other.locator('select[name=language]').select_option('en_US')
            save(root / 'firefly-native-outsider-first-use-intent.json', {'owner': outsider['username']})
            other.locator('input[type=submit][name=submit]').click(timeout=15000)
            other.wait_for_url(lambda url: '/new-user' not in url, timeout=30000)
            other.goto(ORIGIN + 'accounts/asset', wait_until='domcontentloaded', timeout=30000)
            other.get_by_role('link', name=oracle['firstUseOutsiderName'], exact=True).first.click(timeout=15000)
            require(re.fullmatch(r'https://firefly\.datamancy\.net/accounts/show/[1-9]\d*', other.url),
                    'native outsider first-use account ACK missing')
            oracle['firstUseOutsiderUrl'] = other.url
        else: require('/new-user' not in other.url, 'restored outsider would need prohibited reenrollment')
        oracle_check(oracle)
        other.goto(ORIGIN + 'transactions/show/' + str(oracle['transactionId']),
                   wait_until='domcontentloaded', timeout=30000)
        denied = other.evaluate('''async id => {const r=await fetch('/api/v1/transactions/'+id,
          {headers:{Accept:'application/json'},credentials:'same-origin',redirect:'manual'}); return r.status;}''',
          str(oracle['transactionId']))
        require(denied in (401, 403, 404) and oracle['expenseName'] not in other.locator('body').inner_text(),
                'outsider read original imported financial transaction')
        receipt = save(root / 'firefly-native-proof.json', {'accountId': oracle['accountId'],
            'transactionId': oracle['transactionId'], 'importJob': oracle['importJobUrl'],
            'csvSha256': oracle['sourceCsvSha256'], 'phase': phase})
    finally:
        if browser is not None: browser.close()
        if playwright is not None: playwright.stop()
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'firefly-native-proof.json': receipt}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try: save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Original importer effect uncertain; retain intents, never replay') from None


if __name__ == '__main__':
    main()
