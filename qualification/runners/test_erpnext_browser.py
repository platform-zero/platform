#!/usr/bin/python3
"""Offline ERP adapter predicates; no browser, network, case data or observation files."""
from hashlib import sha256
import importlib.util
import a09_business as shared
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('erp_browser', HERE / 'erpnext-browser.py')
erp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(erp)


class DeskTest(unittest.TestCase):
    def setUp(self):
        self.o = {'owner': 'owner@example.test', 'outsider': 'website@example.test',
                  'ownerSso': 'owner', 'outsiderSso': 'website', 'company': 'Example Company',
                  'name': 'Original ERP customer ' + 'a' * 24, 'customerId': 'Cust 1',
                  'route': erp.ORIGIN + 'app/customer/Cust%201'}

    def test_original_keys_and_route(self):
        erp.oracle_check(self.o)
        for changes in ({'company': '..'}, {'customerId': '.'}, {'route': erp.ORIGIN + 'app/customer/Cust%202'},
                        {'owner': 'Administrator'}, {'outsider': self.o['owner']}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                erp.oracle_check({**self.o, **changes})

    def test_company_is_unambiguous_not_a_bootstrap_fallback(self):
        page = Mock()
        row = {'name': self.o['company']}
        page.evaluate.return_value = [row]
        self.assertEqual(erp.company_name(page), self.o['company'])
        for bad in ([], None, [row, {'name': 'Another Company'}]):
            page.evaluate.return_value = bad
            with self.assertRaises(ValueError):
                erp.company_name(page)

    def test_requires_independent_gateway_inputs_before_reading_native_secret(self):
        with patch.object(shared, 'private') as private, patch.object(shared, 'sealed_account') as app:
            with self.assertRaisesRegex(ValueError, 'separate original ERP gateway grant'):
                erp.actors({'ownerCredentialFile': 'unused', 'outsiderCredentialFile': 'unused'})
            private.assert_not_called(); app.assert_not_called()

    def test_separated_principals_and_secret_reuse(self):
        ctx = {}; files = {}; apps = {}
        for i, role in enumerate(('owner', 'outsider')):
            raw = json.dumps({'username': role, 'password': str(i)*64}).encode()
            ctx[role+'SsoCredentialFile'] = role
            ctx[role+'SsoCredentialSha256'] = sha256(raw).hexdigest()
            files[role] = raw
            apps[role+'CredentialFile'] = {'username': self.o[role], 'password': str(i+2)*64}
        with patch.object(shared, 'private', side_effect=files.__getitem__), patch.object(
                shared, 'sealed_account', side_effect=lambda _, key, **kw: apps[key]):
            owner, outsider = erp.actors(ctx)
            self.assertEqual((owner[2], outsider[2]), (self.o['owner'], self.o['outsider']))
            apps['ownerCredentialFile']['password'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'secret reused'):
                erp.actors(ctx)
            ctx['outsiderSsoCredentialSha256'] = 'a'*64
            with self.assertRaisesRegex(ValueError, 'grant changed'):
                erp.actors(ctx)

    def test_native_match_without_rendered_value_or_matching_author_fails(self):
        page = Mock(); o = self.o
        page.evaluate.return_value = {'owner': o['owner'], 'customer_type': 'Individual',
                                      'name': o['customerId'], 'customer_name': o['name']}
        with patch.object(erp, 'open_form') as form, patch.object(erp, 'field_text', return_value=o['name']) as text:
            erp.readback(page, o)
            form.assert_called_once_with(page, 'Customer', o['customerId'])
            text.return_value = ''
            with self.assertRaisesRegex(ValueError, 'rendered Customer changed'):
                erp.readback(page, o)
            text.return_value = o['name']; page.evaluate.return_value['owner'] = 'Administrator'
            with self.assertRaisesRegex(ValueError, 'author changed'):
                erp.readback(page, o)

    def test_denial_requires_same_record_visible_refusal_identity_and_app_error(self):
        o = self.o
        def attempt(*, route=None, identity=None, verdict=None, screen='Not Permitted', visible=True):
            page = Mock(url=o['route'])
            page.goto.return_value = Mock(url=route or o['route'], status=200)
            page.evaluate.side_effect = [identity or o['outsider'], verdict or [403, 'PermissionError', True]]
            page.locator.return_value.inner_text.return_value = screen
            if not visible:
                page.get_by_text.return_value.first.wait_for.side_effect = TimeoutError('no refusal')
            erp.verify_denial(page, o)
        attempt()
        for change in ({'route': erp.ORIGIN+'login'}, {'identity': 'Guest'}, {'identity': o['owner']},
                       {'verdict': [404, 'DoesNotExistError', True]}, {'verdict': [403, None, True]},
                       {'verdict': [403, 'PermissionError', False]}, {'screen': o['name']}, {'visible': False}):
            with self.subTest(change=change), self.assertRaises((ValueError, TimeoutError)):
                attempt(**change)

    def test_restore_fails_closed_before_save_for_wrong_role_company_or_denial(self):
        o = self.o; host = 'erp.datamancy.net'
        ctx = {'origin': erp.ORIGIN, 'originalCompany': o['company'],
               'sourceIdentityLeafSha256': 'a'*64, 'sourceGatewayLeafSha256': 'b'*64}
        req = {'schemaVersion': 1, 'url': erp.ORIGIN, 'context': ctx, 'sourceOracle': o,
               'artifactDirectory': 'unused', 'invocation': {'binding': {'phase': 'RESTORE'},
                   'serviceId': 'erpnext', 'variant': 'BROWSER', 'surface': 'WEB', 'requiredAssertions':
                   sorted(erp.ASSERTIONS | {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})}}
        principals = [({'username': o[k+'Sso']}, {}, o[k]) for k in ('owner', 'outsider')]
        for roles, company, reason in [([erp.LEDGER_ROLE, 'System Manager'], o['company'], 'elevated'),
                ([erp.LEDGER_ROLE], 'Replacement Company', 'Company changed'),
                ([erp.LEDGER_ROLE], o['company'], 'denial not established')]:
            browser = Mock(); page = browser.new_context.return_value.new_page.return_value
            page.evaluate.return_value = roles
            with self.subTest(reason=reason), patch.object(erp, 'actors', return_value=principals), \
                    patch.object(shared, 'browser_args', return_value=('unused', [])) as args, \
                    patch.object(erp, 'login'), patch.object(erp, 'company_name', return_value=company), \
                    patch.object(erp, 'open_form'), patch.object(erp, 'field_text', return_value=company), \
                    patch.object(erp, 'readback') as read, patch.object(erp, 'verify_denial',
                        side_effect=ValueError('denial not established')), patch.object(shared, 'save') as save, \
                    patch.object(erp, 'create_customer') as create:
                with self.assertRaisesRegex(ValueError, reason):
                    erp.execute(req, browser_factory=lambda: browser)
                args.assert_called_once_with(ctx, host, 'RESTORE')
                if reason == 'denial not established':
                    read.assert_called_once_with(page, o)
                else:
                    read.assert_not_called()
                create.assert_not_called(); save.assert_not_called(); browser.close.assert_called_once()

    def test_live_appliance_selector_is_still_closed(self):
        # ERP1 permits check-only review. An execute request must still stop
        # before reading the manifest, an image or any private input.
        gate = runpy.run_path(str(HERE.parent / 'scripts/qualified-runner.py'))['appliance_browser']
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('unexpected admission')), \
                self.assertRaisesRegex(ValueError, 'Scoped browser live admission held'):
            gate(['--execute-appliance-browser', 'erpnext--workflow--web--browser', *['unused']*9, '--accept-disposable-qbt-notice'])


if __name__ == '__main__':
    unittest.main()
