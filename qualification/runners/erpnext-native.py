#!/usr/bin/python3
"""Native ERPNext v15 Customer + balanced submitted Journal Entry and GL readback.

Uses the freshly enrolled site, no SQL or installer identity. Never enqueues an
arbitrary Python method, retries an uncertain POST, or re-submits a restored doc.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import re
import secrets
from urllib.parse import quote, urlsplit
from a09_business import PrivateHostSession, assert_case, browser_args, decode, private, require, save, sealed_account

ORIGIN = 'https://erp.datamancy.net/'
ASSERTIONS = {'authorization-denial', 'business-records', 'posted-synthetic-accounting',
              'role-denial', 'scoped-jobs'}
NAME = re.compile(r'[A-Za-z0-9_. -]{1,100}\Z')


def resource(doctype, name=None, query=None):
    require(doctype in {'Customer', 'Journal Entry', 'GL Entry', 'Company', 'Account', 'Scheduled Job Log'} and
            (name is None or isinstance(name, str) and NAME.fullmatch(name)) and
            (query is None or isinstance(query, dict)), 'unreviewed ERP resource')
    path = '/api/resource/' + quote(doctype, safe='')
    if name is not None: path += '/' + quote(name, safe='')
    if query:
        # The server owns filters; never interpolate free-form query text from a caller.
        path += '?' + '&'.join(quote(k, safe='') + '=' + quote(json.dumps(v, separators=(',', ':')), safe='')
                                 for k, v in sorted(query.items()))
    return path


def oracle_check(value):
    require(isinstance(value, dict) and set(value) == {'owner', 'customer', 'customerId',
        'journalId', 'company', 'debitAccount', 'creditAccount', 'amount', 'memo', 'glNames',
        'scheduledJobLog'} and
        re.fullmatch(r'[a-z][a-z0-9_.@-]{2,65}', value['owner']) and
        re.fullmatch(r'Original ERP customer [a-f0-9]{24}', value['customer']) and
        re.fullmatch(r'Original ERP journal [a-f0-9]{24}', value['memo']) and
        value['customer'].rsplit(' ', 1)[-1] == value['memo'].rsplit(' ', 1)[-1] and
        all(isinstance(value[k], str) and NAME.fullmatch(value[k]) for k in
            ('customerId', 'journalId', 'company', 'debitAccount', 'creditAccount', 'scheduledJobLog')) and
        value['debitAccount'] != value['creditAccount'] and value['amount'] == '12.34' and
        isinstance(value['glNames'], list) and len(value['glNames']) == 2 and
        len(set(value['glNames'])) == 2 and all(isinstance(i, str) and NAME.fullmatch(i) for i in value['glNames']),
        'foreign or incomplete original ERP business/accounting oracle')


class ErpNextNative:
    def __init__(self, context, phase):
        self.phase = phase
        self.transport = PrivateHostSession(context, 'erp.datamancy.net', phase)
        self.owner = sealed_account(context, 'ownerCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
        self.outsider = sealed_account(context, 'outsiderCredentialFile', user_pattern=r'[a-z][a-z0-9_.@-]{2,65}')
        require(self.owner['username'] != self.outsider['username'], 'ERP identities collide')
        self.sessions = {}
        self.context = context

    def gateway_session(self, account):
        # Obtain the exact live group-gateway cookie through the same official
        # TLS-verified client network. ERP writes remain native HTTP requests.
        from playwright.sync_api import sync_playwright
        executable, args = browser_args(self.context, 'erp.datamancy.net', self.phase)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=executable, headless=True, args=args)
            try:
                context = browser.new_context(ignore_https_errors=False, service_workers='block')
                page = context.new_page()
                def restrict(route):
                    uri = urlsplit(route.request.url)
                    allowed = uri.scheme == 'https' and uri.port is None and uri.hostname in {
                        'erp.datamancy.net', 'auth.datamancy.net', 'keycloak-auth.datamancy.net'}
                    if self.phase == 'RESTORE' and route.request.method not in ('GET', 'HEAD'):
                        allowed = allowed and route.request.method == 'POST' and uri.hostname in {
                            'auth.datamancy.net', 'keycloak-auth.datamancy.net'}
                    if allowed: route.continue_()
                    else: route.abort()
                page.route('**/*', restrict)
                page.goto('https://keycloak-auth.datamancy.net/oauth2/start?rd=' +
                          quote(ORIGIN + 'login', safe=''), wait_until='domcontentloaded', timeout=30000)
                page.wait_for_url(lambda url: urlsplit(url).hostname == 'auth.datamancy.net', timeout=30000)
                page.locator('input[name=username]').fill(account['username'])
                page.locator('input[name=password]').fill(account['password'])
                page.locator('input[type=submit]').click(timeout=15000)
                page.wait_for_url(lambda url: urlsplit(url).hostname == 'erp.datamancy.net', timeout=30000)
                found = [c for c in context.cookies(ORIGIN) if c['name'] == '_p0v3_edge' and c['secure']]
                require(len(found) == 1 and re.fullmatch(r'[A-Za-z0-9._~-]{24,512}', found[0]['value']),
                        'native ERP original SSO cookie not issued on selected APP host')
                return '_p0v3_edge=' + found[0]['value']
            finally: browser.close()

    def login(self, principal):
        require(principal in ('owner', 'outsider'), 'unknown ERP principal')
        account = self.owner if principal == 'owner' else self.outsider
        gateway = self.gateway_session(account)
        result, cookie = self.transport.request('POST', '/api/method/login',
            headers={'Content-Type': 'application/json', 'Cookie': gateway}, body=json.dumps({
                'usr': account['username'], 'pwd': account['password']},
                separators=(',', ':')).encode(), erpLogin=True)
        require(isinstance(result, dict) and result.get('message') == 'Logged In',
                'native ERP login not acknowledged')
        self.sessions[principal] = gateway + '; ' + cookie

    def request(self, method, path, *, principal='owner', payload=None, expected=(200,)):
        require(principal in self.sessions and path.startswith('/api/') and
                (method == 'GET' or method == 'POST' and self.phase == 'INSTALL' and principal == 'owner') and
                (path.startswith('/api/resource/') or path == '/api/method/frappe.client.submit'),
                'unreviewed ERP native request or restored write')
        body = None if payload is None else json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()
        headers = {'Cookie': self.sessions[principal]}
        if body is not None: headers['Content-Type'] = 'application/json'
        return self.transport.request(method, path, headers=headers, body=body, expected=expected)


def list_records(native, doctype, filters, fields, *, principal='owner', limit=100):
    require(type(limit) is int and 1 <= limit <= 100 and all(
            isinstance(field, str) and re.fullmatch(r'[A-Za-z_]{2,32}', field)
            for field in fields), 'unreviewed ERP field projection')
    result = native.request('GET', resource(doctype, query={'fields': fields, 'filters': filters,
        'limit_page_length': limit}), principal=principal)
    require(isinstance(result.get('data'), list) and len(result['data']) <= limit,
            'native ERP list readback missing or truncated')
    return result['data']


def exactly_one(records, field):
    require(len(records) == 1 and isinstance(records[0].get(field), str) and NAME.fullmatch(records[0][field]),
            'native ERP principal scope is ambiguous')
    return records[0][field]


def accounting(native, oracle):
    customer = native.request('GET', resource('Customer', oracle['customerId']))['data']
    journal = native.request('GET', resource('Journal Entry', oracle['journalId']))['data']
    require(customer.get('name') == oracle['customerId'] and customer.get('customer_name') == oracle['customer'] and
            journal.get('name') == oracle['journalId'] and journal.get('company') == oracle['company'] and
            journal.get('user_remark') == oracle['memo'] and journal.get('docstatus') == 1,
            'original ERP records unposted or changed')
    rows = list_records(native, 'GL Entry', [['voucher_type', '=', 'Journal Entry'],
        ['voucher_no', '=', oracle['journalId']]], ['name', 'account', 'debit', 'credit', 'is_cancelled'])
    require(len(rows) == 2 and {r['name'] for r in rows} == set(oracle['glNames']) and
            all(r.get('is_cancelled') in (0, False, None) for r in rows) and
            {r['account'] for r in rows} == {oracle['debitAccount'], oracle['creditAccount']} and
            sum((Decimal(str(r['debit'])) for r in rows), Decimal('0')) == Decimal(oracle['amount']) and
            sum((Decimal(str(r['credit'])) for r in rows), Decimal('0')) == Decimal(oracle['amount']) and
            all(Decimal(str(r['debit'])) * Decimal(str(r['credit'])) == 0 for r in rows),
            'original posted balanced ERP GL entries not found')
    # A real scheduled job log must belong to this site, be a successful native
    # scheduler record and remain present after cold recovery. No arbitrary method
    # is executed merely to manufacture a job acknowledgement.
    job = native.request('GET', resource('Scheduled Job Log', oracle['scheduledJobLog']))['data']
    require(job.get('name') == oracle['scheduledJobLog'] and job.get('status') == 'Complete' and
            isinstance(job.get('scheduled_job_type'), str) and job['scheduled_job_type'].startswith('frappe.'),
            'scheduled ERP job not evidenced on original private site')


def execute(request, backend_factory=ErpNextNative):
    phase, required = assert_case(request, 'erpnext', 'HEADLESS', {'NATIVE'}, ASSERTIONS)
    require(request['context']['origin'] == ORIGIN, 'foreign ERP site')
    native = backend_factory(request['context'], phase)
    owner = native.owner
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle)
        require(oracle['owner'] == owner['username'], 'source ERP owner changed')
    else:
        require(request['sourceOracle'] is None, 'ERP install inherited source state')
        nonce = secrets.token_hex(12)
        oracle = {'owner': owner['username'], 'customer': 'Original ERP customer ' + nonce,
                  'memo': 'Original ERP journal ' + nonce, 'amount': '12.34'}
    native.login('owner'); native.login('outsider')
    root = Path(request['artifactDirectory'])
    if phase == 'INSTALL':
        companies = list_records(native, 'Company', [], ['name'], limit=10)
        oracle['company'] = exactly_one(companies, 'name')
        # Select exactly one real leaf account of each root type; never invent a GL account.
        assets = list_records(native, 'Account', [['company', '=', oracle['company']], ['root_type', '=', 'Asset'],
            ['is_group', '=', 0]], ['name'], limit=10)
        liabilities = list_records(native, 'Account', [['company', '=', oracle['company']], ['root_type', '=', 'Liability'],
            ['is_group', '=', 0]], ['name'], limit=10)
        oracle['debitAccount'] = exactly_one(assets, 'name')
        oracle['creditAccount'] = exactly_one(liabilities, 'name')
        save(root / 'erp-native-customer-intent.json', {'name': oracle['customer'], 'owner': oracle['owner']})
        created = native.request('POST', resource('Customer'), payload={'customer_name': oracle['customer'],
            'customer_type': 'Individual', 'customer_group': 'All Customer Groups',
            'territory': 'All Territories'}, expected=(200, 201))
        oracle['customerId'] = created['data']['name']
        require(NAME.fullmatch(oracle['customerId']) and created['data']['customer_name'] == oracle['customer'],
                'original ERP Customer ACK missing')
        doc = {'doctype': 'Journal Entry', 'voucher_type': 'Journal Entry', 'company': oracle['company'],
               'posting_date': datetime.now(timezone.utc).date().isoformat(), 'user_remark': oracle['memo'],
               'accounts': [{'account': oracle['debitAccount'], 'debit_in_account_currency': 12.34},
                            {'account': oracle['creditAccount'], 'credit_in_account_currency': 12.34}]}
        save(root / 'erp-native-journal-intent.json', {'company': oracle['company'], 'memo': oracle['memo'],
            'debit': oracle['debitAccount'], 'credit': oracle['creditAccount'], 'amount': oracle['amount']})
        created = native.request('POST', resource('Journal Entry'), payload=doc, expected=(200, 201))
        oracle['journalId'] = created['data']['name']
        require(NAME.fullmatch(oracle['journalId']) and created['data']['docstatus'] == 0,
                'original ERP Journal draft ACK missing')
        draft = native.request('GET', resource('Journal Entry', oracle['journalId']))['data']
        require(draft['name'] == oracle['journalId'] and draft['docstatus'] == 0 and
                draft['user_remark'] == oracle['memo'], 'source ERP draft changed before submit')
        save(root / 'erp-native-post-intent.json', {'journalId': oracle['journalId'],
            'sourceDraftModified': draft.get('modified')})
        posted = native.request('POST', '/api/method/frappe.client.submit',
            payload={'doc': draft})
        require(posted.get('message', {}).get('docstatus') == 1 and
                posted['message']['name'] == oracle['journalId'], 'original posting ACK uncertain')
        rows = list_records(native, 'GL Entry', [['voucher_type', '=', 'Journal Entry'],
            ['voucher_no', '=', oracle['journalId']]], ['name', 'account', 'debit', 'credit', 'is_cancelled'])
        oracle['glNames'] = [row['name'] for row in rows]
        # Native scheduler should have generated a successful, bounded log after the
        # original accounting intent. If not, fail instead of claiming a scoped job.
        jobs = list_records(native, 'Scheduled Job Log', [['status', '=', 'Complete']],
            ['name', 'status', 'scheduled_job_type', 'creation'], limit=100)
        eligible = [job for job in jobs if isinstance(job.get('scheduled_job_type'), str) and
            job['scheduled_job_type'].startswith('frappe.') and
            isinstance(job.get('creation'), str) and job['creation'] >= datetime.now(timezone.utc).date().isoformat()]
        require(len(eligible) == 1, 'native scoped scheduler job absent or ambiguous')
        oracle['scheduledJobLog'] = eligible[0]['name']
    oracle_check(oracle)
    accounting(native, oracle)
    denied = native.request('GET', resource('Journal Entry', oracle['journalId']),
                            principal='outsider', expected=(401, 403, 404))
    require(not denied.get('data'), 'non-member ERP principal read private accounting')
    denied_customer = native.request('GET', resource('Customer', oracle['customerId']),
                                     principal='outsider', expected=(401, 403, 404))
    require(not denied_customer.get('data'), 'non-member ERP principal read business record')
    receipt = save(root / 'erp-native-proof.json', {'customerId': oracle['customerId'],
        'journalId': oracle['journalId'], 'glNames': oracle['glNames'], 'jobLog': oracle['scheduledJobLog'],
        'phase': phase, 'outsiderDenied': True})
    return {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'],
            'oracle': oracle, 'assertions': {name: True for name in sorted(required)},
            'artifacts': {'erp-native-proof.json': receipt}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try: save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Original ERP native effect uncertain; retain intents; no replay') from None


if __name__ == '__main__':
    main()
