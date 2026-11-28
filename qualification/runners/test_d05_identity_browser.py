"""Unexecuted browser regression: private input, fixed entrypoint, restored oracle and MFA."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlencode
from unittest.mock import Mock, patch


def load(name, module_name):
    spec = importlib.util.spec_from_file_location(module_name, Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


keeper = load('keykeeper-browser.py', 'd05_keeper_browser')
identity = load('keycloak-browser.py', 'd05_keycloak_browser')


class IdentityBrowserTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.root.chmod(0o700)
        self.browser = self.file('chromium', b'fixture-executable-not-executed')
        self.password = self.file('password', b'initial-password-synthetic')
        self.bundle = self.file('bundle', b'{"request":{"id":"q-111111111111"}}')
        self.proofs = self.root / 'owner-proofs'; self.proofs.mkdir(mode=0o700)
        self.custody = self.proofs / 'identity-original-owner.json'
        self.inherited_password = self.proofs / 'identity-operator-password.txt'
        self.original_totp = self.proofs / 'identity-browser-totp.json'

    def file(self, name, raw):
        path = self.root / name
        path.write_bytes(raw); path.chmod(0o600)
        return path

    def request(self, service='keykeeper', phase='INSTALL'):
        browser = 'https://keykeeper.datamancy.net/' if service == 'keykeeper' else (
            'https://auth.datamancy.net/' if service == 'keycloak' else 'https://onboarding.datamancy.net/')
        assertions = {'browser-workflow', 'browser-authorization-denial'}
        if phase == 'RESTORE': assertions |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
        first_use = service == 'keycloak' and phase == 'INSTALL'
        actor = {'subject': '11111111-1111-4111-8111-111111111111', 'username': 'owner'}
        if first_use: actor['temporaryPassword'] = 'f' * 64
        self.custody.write_text(json.dumps(actor)); self.custody.chmod(0o600)
        if not first_use:
            self.inherited_password.write_text('e' * 64); self.inherited_password.chmod(0o600)
            self.original_totp.write_text(json.dumps({'seed': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
                                                        'algorithm': 'sha256'})); self.original_totp.chmod(0o600)
        context = {'browserExecutable': str(self.browser), 'browserSha256': keeper.sha(self.browser.read_bytes()),
                   'origin': browser, 'identityOrigin': 'https://auth.datamancy.net/',
                   'username': 'original-user', 'passwordFile': str(self.password),
                   'sourceBundleFile': str(self.bundle), 'sourceBundleSha256': keeper.sha(self.bundle.read_bytes()),
                   'originalSourceBundleSha256': keeper.sha(self.bundle.read_bytes()),
                   'originalOnboardingCustodyFile': str(self.custody),
                   'originalOnboardingCustodySha256': keeper.sha(self.custody.read_bytes()),
                   'originalSubjectFirstUse': first_use, 'newPasswordFile': str(self.inherited_password)}
        if first_use: context['custodyDirectory'] = str(self.proofs)
        else: context['originalTotpFile'] = str(self.original_totp)
        return {'invocation': {'serviceId': service, 'surface': 'WEB', 'variant': 'BROWSER', 'journey': 'workflow',
                               'requiredAssertions': sorted(assertions), 'invocationId': 'browser-invocation',
                               'binding': {'phase': phase, 'generationId':
                                           'q-111111111111' if phase == 'INSTALL' else 'q-222222222222'}},
                'context': context, 'url': browser, 'artifactDirectory': str(self.root), 'sourceOracle': None}

    def operator(self):
        owner = self.file('owner', json.dumps({'subject': '11111111-1111-4111-8111-111111111111',
                                               'username': 'owner'}).encode())
        otp = self.file('owner-otp', json.dumps({'seed': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
                                                'algorithm': 'sha256'}).encode())
        context = {'browserExecutable': str(self.browser), 'browserSha256': keeper.sha(self.browser.read_bytes()),
                   'originalOwnerCustodyFile': str(owner), 'operatorPasswordFile': str(self.password),
                   'operatorTotpFile': str(otp)}
        params = {'client_id': 'identity-controller',
                  'redirect_uri': 'https://start.datamancy.net/identity/operator/callback',
                  'response_type': 'code', 'scope': 'openid', 'state': 'S' * 43,
                  'code_challenge': 'C' * 43, 'code_challenge_method': 'S256'}
        return context, 'https://auth.datamancy.net/realms/p0v3/protocol/openid-connect/auth?' + urlencode(params)

    def test_operator_ui_refuses_foreign_pkce_and_recovers_original_one_use_callback(self):
        context, authorization = self.operator()
        launched = []
        with self.assertRaises(RuntimeError):
            identity.operator_authorize(context, authorization.replace('identity-controller', 'rogue-client'),
                                        browser_factory=lambda: launched.append(True))
        self.assertEqual([], launched)
        callback = 'https://start.datamancy.net/identity/operator/callback?code=actual-browser-code-private&state=' + 'S' * 43
        fills = {}
        class Locator:
            def __init__(self, selector): self.selector = selector
            def fill(self, value): fills[self.selector] = value
            def click(self): pass
            def wait_for(self, timeout): pass
            @property
            def first(self): return self
        class Page:
            url = authorization
            def route(self, *args): pass
            def goto(self, url, wait_until): self.url = url
            def locator(self, selector): return Locator(selector)
            def wait_for_url(self, pattern, timeout): self.url = callback
        class Context:
            def new_page(self): return Page()
        class Browser:
            def new_context(self, **kwargs): return Context()
            def close(self): launched.append('closed')
        self.assertEqual(callback, identity.operator_authorize(context, authorization,
            browser_factory=lambda: launched.append('launched') or Browser()))
        self.assertEqual(['launched', 'closed'], launched)
        self.assertEqual('owner', fills['input[name=username]'])
        self.assertEqual(self.password.read_text(), fills['input[name=password]'])
        self.assertRegex(fills['input[name=otp]'], r'^[0-9]{6}$')
        self.assertNotIn(self.password.read_text(), callback)
        self.assertNotIn('GEZDGNBVGY3TQOJQ', callback)

    def test_stock_account_pkce_is_checked_before_credentials(self):
        auth = 'https://auth.datamancy.net/realms/p0v3/protocol/openid-connect/auth?'
        q = dict(client_id='account-console', redirect_uri=identity.ACCOUNT, response_type='code',
                 code_challenge='a' * 43, code_challenge_method='S256')
        identity.check_account_authorization(auth + urlencode(q), keeper)
        for key in q:
            with self.subTest(key=key):
                with self.assertRaises(RuntimeError):
                    identity.check_account_authorization(auth + urlencode(dict(q, **{key: 'wrong'})), keeper)
                with self.assertRaises(RuntimeError):
                    identity.check_account_authorization(auth + urlencode(q) + '&' + urlencode({key: q[key]}), keeper)

    def test_required_forms_use_visible_manual_key_and_spend_each_action_only_once(self):
        passwd, totp = 'kc-passwd-update-form', 'kc-totp-settings-form'
        actions = {passwd: 'UPDATE_PASSWORD', totp: 'CONFIGURE_TOTP'}
        seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
        from itertools import permutations
        for order in [*permutations(actions), (totp, totp), (passwd, passwd)]:
            for mode in ('normal', 'foreign-form', 'lost-ack'):
                with self.subTest(order=order, mode=mode), tempfile.TemporaryDirectory(dir=self.root) as name:
                    directory = Path(name); secret = directory / 'identity-operator-password.txt'
                    page, form, button, key, link, qr = (Mock() for _ in range(6))
                    clicks, stored = [], {}
                    def uri():
                        return identity.REQUIRED + '?' + urlencode(dict(client_id='account-console', tab_id='one',
                                                                        execution=actions[order[len(clicks)]]))
                    page.url = identity.REQUIRED
                    def visit(url, **kwargs): page.url = url
                    page.goto.side_effect = visit
                    def find(selector):
                        if selector == 'a#mode-manual': return link
                        if selector == '#kc-totp-secret-key': return key
                        if selector == '#kc-totp-secret-qr-code': return qr
                        self.assertIn('#kc-totp-settings-form', selector)
                        return form
                    page.locator.side_effect = find
                    link.get_attribute.side_effect = lambda _: uri() + '&mode=manual'
                    key.inner_text.return_value = seed[:16] + ' ' + seed[16:]
                    qr.is_visible.return_value = True
                    form.get_attribute.side_effect = lambda _: order[len(clicks)]
                    form.evaluate.side_effect = lambda _: [uri() if mode != 'foreign-form' else 'https://wrong.invalid/', 'post']
                    button.evaluate.return_value = True
                    def control(selector):
                        if 'type=submit' in selector: return button
                        field = Mock(); field.fill.side_effect = lambda value: stored.update({selector: value})
                        return field
                    form.locator.side_effect = control
                    def submit():
                        action = order[len(clicks)]
                        if action == passwd:
                            self.assertEqual(stored['input[name=password-new]'], secret.read_text())
                            self.assertEqual(stored['input[name=password-confirm]'], secret.read_text())
                        else:
                            self.assertEqual(json.loads((directory / 'identity-browser-totp.json').read_bytes()),
                                             {'seed': seed, 'algorithm': 'sha256'})
                            self.assertRegex(stored['input[name=totp]'], r'^\d{6}$')
                        clicks.append(action)
                        if mode == 'lost-ack': raise TimeoutError('synthetic lost acknowledgement')
                    button.click.side_effect = submit
                    def run(): identity.native_required_actions(page, directory, secret, 'a' * 64, keeper)
                    if mode == 'foreign-form' or mode == 'normal' and order[0] == order[1]:
                        with self.assertRaises(RuntimeError): run()
                    elif mode == 'lost-ack':
                        with self.assertRaises(TimeoutError): run()
                    else: run()
                    expected = () if mode == 'foreign-form' else order[:1] if mode == 'lost-ack' or order[0] == order[1] else order
                    self.assertEqual(tuple(clicks), expected)

    def test_private_custody_denies_links_world_read_and_duplicate_intents(self):
        self.assertEqual(self.password.read_bytes(), keeper.private(self.password))
        self.password.chmod(0o644)
        with self.assertRaises(RuntimeError): keeper.private(self.password)
        self.password.chmod(0o600)
        link = self.root / 'link'; link.symlink_to(self.password)
        with self.assertRaises(RuntimeError): keeper.private(link)
        self.assertRegex(keeper.save(self.root / 'durable-intent', {'attempted': True}), '^[a-f0-9]{64}$')
        with self.assertRaises(FileExistsError): keeper.save(self.root / 'durable-intent', {'attempted': True})
        custody = self.root / 'private-custody'
        custody.mkdir(mode=0o700)
        keeper.save_custody(custody, 'identity-browser-totp.json', {'seed': 'PRIVATE-NEVER-IN-ORACLE'})
        self.assertNotIn('PRIVATE-NEVER-IN-ORACLE', (self.root / 'durable-intent').read_text())
        self.assertEqual(0o600, (custody / 'identity-browser-totp.json').stat().st_mode & 0o777)
        with self.assertRaises(RuntimeError): keeper.save_custody(custody, 'foreign.json', {'seed': 'forbidden'})

    def test_rfc_totp_not_in_source_oracle_and_no_clock_reset(self):
        with patch.object(keeper.time, 'time', return_value=59):
            # RFC 6238 SHA1 eight-digit vector 94287082; the six-digit Keycloak value is its suffix.
            self.assertEqual('287082', keeper.totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'sha1'))
        with self.assertRaises(RuntimeError): keeper.totp('private secret!', 'sha256')
        with self.assertRaises(RuntimeError): keeper.totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'md5')

    def test_keykeeper_restore_refuses_reprovisioned_id_before_browser_launch(self):
        request = self.request(phase='RESTORE')
        request['sourceOracle'] = {'schemaVersion': 1, 'generationId': 'q-111111111111',
                                   'sourceBundleSha256': request['context']['originalSourceBundleSha256'],
                                   'id': 'reprovisioned', 'valueSha256': 'a' * 64}
        launches = []
        with self.assertRaises(RuntimeError):
            keeper.execute(request, browser_factory=lambda: launches.append(1), restore_check=lambda *_: {})
        self.assertEqual([], launches)

    def test_onboarding_uses_exact_selected_site_and_original_identity_before_launch(self):
        request = self.request('identity-onboarding', 'RESTORE')
        request['sourceOracle'] = {'schemaVersion': 1, 'generationId': 'q-111111111111',
                                   'sourceBundleSha256': request['context']['originalSourceBundleSha256'],
                                   'subject': 'foreign', 'username': 'owner'}
        launches = []
        with self.assertRaises(RuntimeError):
            identity.execute(request, browser_factory=lambda: launches.append(1), restore_check=lambda *_: {})
        self.assertEqual([], launches)
        request['url'] = 'https://unrelated.datamancy.net/'
        with self.assertRaises(RuntimeError):
            identity.execute(request, browser_factory=lambda: launches.append(1), restore_check=lambda *_: {})
        self.assertEqual([], launches)


if __name__ == '__main__':
    unittest.main()
