"""Offline controls for the Firefly adapter. No browser, site inputs, or receipts."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


web = load('firefly_web', HERE / 'firefly-iii-browser.py')
O = dict(accountUrl=web.ORIGIN + 'accounts/show/7', transactionUrl=web.ORIGIN + 'transactions/show/8',
         firstUseOutsiderUrl=web.ORIGIN + 'accounts/show/2', firstUseOutsiderName='Original outsider',
         accountName='Original wallet', expenseName='Original expense', merchantName='Original merchant',
         amount='12.34', balance='87.66')


class Page:
    def __init__(self, *, status, final=None, body='', navigation=False, mime='text/html; charset=UTF-8'):
        self.status, self.final, self.body, self.navigation = status, final, body, navigation
        self.mime = mime
        self.visible = {O['transactionUrl']: {O['expenseName'], '-€12.34'},
                        O['accountUrl']: {O['accountName'], '€87.66', O['expenseName']},
                        O['firstUseOutsiderUrl']: {O['firstUseOutsiderName']}}
        self.urls, self.texts = [], []

    def goto(self, url, **kwargs):
        self.urls.append(url)
        self.url = self.final or url
        return SimpleNamespace(url=self.url, status=200 if url == O['firstUseOutsiderUrl'] else self.status,
                               request=SimpleNamespace(redirected_from=None),
                               header_value={'content-type': self.mime}.get)

    def locator(self, selector):
        if selector == 'body':
            return SimpleNamespace(inner_text=lambda: self.body)
        if selector.startswith('a[href="/accounts/asset"]') and self.navigation:
            return Mock()
        raise LookupError('no such locator')

    def get_by_text(self, text, *, exact):
        if not exact:
            raise AssertionError('non-exact financial locator')
        self.texts.append((self.url, text))

        def wait_for(*, timeout, state='visible'):
            if state != 'visible' or text not in self.visible.get(self.url, set()):
                raise LookupError('missing visible financial detail')
        return SimpleNamespace(first=SimpleNamespace(wait_for=wait_for))


class FireflyControls(unittest.TestCase):
    def test_denial_of_both_original_urls_then_same_principal_still_has_own_account(self):
        page = Page(status=404, body='Firefly III — Not found', navigation=True)
        web.outsider_denials(page, O)
        self.assertEqual(page.urls, [O['transactionUrl'], O['accountUrl'], O['firstUseOutsiderUrl']])
        self.assertEqual(page.texts, [(O['firstUseOutsiderUrl'], O['firstUseOutsiderName'])])

    def test_absence_of_expense_alone_is_not_signed_in_denial(self):
        for delta in ({'status': 200}, {'status': 401}, {'status': 503},
                      {'final': web.ORIGIN + 'login'}, {'body': 'Forbidden'},
                      {'navigation': False}, {'body': 'Firefly III — Original wallet: €87.66'}):
            with self.subTest(delta=delta), self.assertRaises((ValueError, LookupError)):
                web.outsider_denials(Page(**(dict(status=403, body='Firefly III', navigation=True) | delta)), O)

    def test_app_local_login_does_not_fill_issuer_or_denied_form(self):
        for status, final in [(200, 'https://auth.datamancy.net/'), (403, web.ORIGIN + 'login')]:
            # No credential values required: refuse before reading either field.
            with self.subTest(status=status), self.assertRaises(ValueError):
                web.login(Page(status=status, final=final), {})

    def test_visible_witness_does_not_request_api_or_accept_api_urls(self):
        page = Page(status=200)  # No evaluate, request client or fabricated API responses.
        web.visible_readback(page, O)
        self.assertEqual(page.urls, [O['transactionUrl'], O['accountUrl']])
        for field, path in [('transactionUrl', 'api/v1/transactions/8'), ('accountUrl', 'api/v1/accounts/7')]:
            page = Page(status=200)
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'Core UI detail URLs'):
                web.visible_readback(page, O | {field: web.ORIGIN + path})
            self.assertEqual(page.urls, [])

    def test_detail_readback_requires_exact_ids_single_expense_and_visible_balance(self):
        for bad in (None, 'wrong_id', 'split', 'wrong_wallet', 'wrong_balance', 'wrong_description',
                    'api_only_balance', 'api_only_expense', 'json_document'):
            with self.subTest(bad=bad):
                page = Page(status=200)
                line = dict(source_id='7', source_name=O['accountName'], destination_name=O['merchantName'],
                            description='other' if bad == 'wrong_description' else O['expenseName'],
                            type='withdrawal', currency_code='EUR', amount='12.3400')
                page.evaluate = Mock(return_value={
                    'transaction': {'id': '9' if bad == 'wrong_id' else '8',
                                    'attributes': {'transactions': [line] * (2 if bad == 'split' else 1)}},
                    'account': {'id': '7', 'attributes': {'name': 'other' if bad == 'wrong_wallet' else O['accountName'],
                                'currency_code': 'EUR', 'current_balance': '100' if bad == 'wrong_balance' else '87.660'}}})
                if bad in ('api_only_balance', 'api_only_expense', 'json_document'):
                    # The mock native reply above has every correct field. It must
                    # never rescue a missing visible detail or a JSON document.
                    if bad == 'json_document':
                        page.mime = 'application/json'
                    elif bad == 'api_only_balance':
                        page.visible[O['accountUrl']].remove('€87.66')
                    else:
                        page.visible[O['transactionUrl']].remove(O['expenseName'])
                    with self.assertRaises((LookupError, ValueError)):
                        web.readback(page, O)
                    page.evaluate.assert_not_called()
                elif bad:
                    with self.assertRaises(ValueError):
                        web.readback(page, O)
                else:
                    web.readback(page, O)
                    self.assertEqual(page.urls, [O['transactionUrl'], O['accountUrl']])
                    self.assertEqual(page.texts, [(O['transactionUrl'], O['expenseName']),
                        (O['transactionUrl'], '-€12.34'), (O['accountUrl'], O['accountName']),
                        (O['accountUrl'], '€87.66'), (O['accountUrl'], O['expenseName'])])

    def test_unadmitted_appliance_key_is_rejected_before_any_site_input(self):
        launcher = load('firefly_launcher_control', HERE.parent / 'scripts' / 'qualified-runner.py')
        args = ['--check-appliance-browser', 'firefly-iii--workflow--web--browser', *(['unused'] * 9), '--no-effects']
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('unexpected read')), \
                self.assertRaisesRegex(ValueError, 'Unsupported case'):
            launcher.appliance_browser(args)


if __name__ == '__main__':
    unittest.main()
