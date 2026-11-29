"""Source boundary tests; core alone runs these, not a native/browser qualification."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest

RUNNERS = Path(__file__).resolve().parent
ROOT = RUNNERS.parents[1]


class SelectedIdentityRoutes(unittest.TestCase):
    def test_onboarding_is_a_real_selected_gateway_route_not_the_operator_callback(self):
        # Verify the compiled historical host policy rather than Kotlin string interpolation.
        config = json.loads((ROOT / 'graph/resources/fragments/v3/canonical/r10/generated-caddy.json').read_bytes())
        routes = next(iter(config['apps']['http']['servers'].values()))['routes']
        route, = [r for r in routes if r.get('match') == [{'host': ['onboarding.datamancy.net']}]]
        self.assertIn('https://keycloak-auth.datamancy.net/oauth2/start?rd=https%3A%2F%2Fonboarding.datamancy.net%2Fstatus',
                      json.dumps(route))
        browser = (RUNNERS / 'keycloak-browser.py').read_text()
        self.assertIn("url = 'https://auth.datamancy.net/' if target == 'keycloak' else 'https://onboarding.datamancy.net/'", browser)
        self.assertIn("page.wait_for_url(re.compile(r'^https://onboarding\\.datamancy\\.net/status$')", browser)
        self.assertIn("'https://start.datamancy.net/identity/operator/callback'", browser)
        self.assertLess(browser.index("h.save(attempt / 'identity-operator-attempted.json'"),
                        browser.index("page.goto(authorization_url, wait_until='domcontentloaded')"))
        self.assertLess(browser.index("h.save(root / 'identity-browser-intent.json'"),
                        browser.index('assertions, oracle, proof = execute(request,'))
        self.assertLess(browser.index('fd = os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL'),
                        browser.index("form.locator('input[name=password-new]').fill(password)"))
        self.assertNotIn("input[name=totpSecret]", browser)
        self.assertNotIn('.screenshot(', browser)
        self.assertNotIn('.png', browser)
        self.assertIn("flag == (target == 'keycloak' and phase == 'INSTALL')", browser)
        self.assertIn("if first_use:\n            # The original owner UI", browser)
        self.assertLess(browser.index("h.save_custody(directory, 'identity-browser-totp.json'"),
                        browser.index("form.locator('input[name=totp]').fill(h.totp(seed, 'sha256'))"))
        self.assertIn("else:\n            enrolled = json.loads(h.private(context['originalTotpFile']))", browser)
        self.assertIn("page.locator('input[name=otp]').fill(h.totp(otp['seed'], otp['algorithm']))", browser)
        wrapper = (RUNNERS / 'identity-onboarding-browser.py').read_text()
        pin = re.search(r"IDENTITY_BROWSER_SHA256 = '([a-f0-9]{64})'", wrapper)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.group(1), hashlib.sha256(browser.encode()).hexdigest())

    def test_phase_explicit_owner_source_rejects_seed_or_reset_on_inherited_browser(self):
        spec = importlib.util.spec_from_file_location('owned_keycloak_browser', RUNNERS / 'keycloak-browser.py')
        adapter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(adapter)
        h = adapter.helper(RUNNERS / 'keykeeper-browser.py')
        def private_file(path, content):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try: os.write(fd, content)
            finally: os.close(fd)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); proofs = root / 'owner-proofs'
            proofs.mkdir(mode=0o700)
            owner_path = proofs / 'identity-original-owner.json'
            seed = {'subject': '11111111-1111-4111-8111-111111111111', 'username': 'owner',
                    'temporaryPassword': 'a' * 64}
            raw = json.dumps(seed).encode()
            private_file(owner_path, raw)
            context = {'originalSubjectFirstUse': True, 'originalOnboardingCustodyFile': str(owner_path),
                       'originalOnboardingCustodySha256': hashlib.sha256(raw).hexdigest(),
                       'newPasswordFile': str(proofs / 'identity-operator-password.txt'),
                       'custodyDirectory': str(proofs)}
            self.assertEqual(adapter.owner_browser_credentials(context, 'keycloak', 'INSTALL', root, h),
                             (seed, 'a' * 64, True))
            for service, phase in [('keycloak', 'RESTORE'), ('identity-onboarding', 'INSTALL'),
                                   ('identity-onboarding', 'RESTORE')]:
                with self.assertRaises(RuntimeError):
                    adapter.owner_browser_credentials({**context, 'originalSubjectFirstUse': False}, service, phase, root, h)
            owner_path.unlink()
            inherited = {key: value for key, value in seed.items() if key != 'temporaryPassword'}
            raw = json.dumps(inherited).encode(); private_file(owner_path, raw)
            private_file(proofs / 'identity-operator-password.txt', b'b' * 64)
            private_file(proofs / 'identity-browser-totp.json',
                         json.dumps({'seed': 'A' * 32, 'algorithm': 'sha256'}).encode())
            context = {**context, 'originalSubjectFirstUse': False,
                       'originalOnboardingCustodySha256': hashlib.sha256(raw).hexdigest(),
                       'originalTotpFile': str(proofs / 'identity-browser-totp.json')}
            del context['custodyDirectory']
            for service, phase in [('keycloak', 'RESTORE'), ('identity-onboarding', 'INSTALL'),
                                   ('identity-onboarding', 'RESTORE')]:
                self.assertEqual(adapter.owner_browser_credentials(context, service, phase, root, h),
                                 (inherited, 'b' * 64, False))
            for invalid in [{**context, 'originalSubjectFirstUse': True},
                            {**context, 'originalSubjectFirstUse': None},
                            {**context, 'originalSubjectFirstUse': 0},
                            {**context, 'originalTotpFile': str(root / 'foreign.json')}]:
                with self.assertRaises(RuntimeError):
                    adapter.owner_browser_credentials(invalid, 'identity-onboarding', 'INSTALL', root, h)
            with self.assertRaises(RuntimeError):
                adapter.owner_browser_credentials(context, 'keycloak', 'INSTALL', root, h)

    def test_onboarding_native_adopts_completed_browser_subject_not_second_issuer_effect(self):
        native = (RUNNERS / 'keycloak-native.py').read_text()
        browser = (RUNNERS / 'keycloak-browser.py').read_text()
        self.assertIn("if target == 'keycloak':\n            # Browser-first original owner", native)
        self.assertNotIn('lifecycle.onboard(', native)
        self.assertIn("oracle = json.loads(private(context['keycloakNativeOracleFile']))", native)
        self.assertIn("journal.execute('retire-source-' + generation[2:]", native)
        self.assertLess(native.index('module.private_create(client_path, module.canonical('),
                        native.index("api.request('POST', '/admin/realms/p0v3/clients'"))
        self.assertLess(native.index("api.request('POST', '/realms/p0v3/protocol/openid-connect/token'"),
                        native.index('lifecycle.retire(context[\'retirementOperation\']'))
        self.assertIn("retired['enabled'] is False", native)
        self.assertIn("expected=(400,401,403)", native)
        self.assertIn("sha(custody_bytes) == oracle['retirementClientCustodySha256']", native)
        self.assertIn("sourceRetirementClientCustodyFile", native)
        self.assertNotIn("oracle['access_token']", native)
        self.assertIn("browser = json.loads(private(context['browserSourceOracleFile']))", native)
        self.assertLess(native.index("if phase == 'INSTALL':"),
                        native.index("if target == 'keycloak':\n            # Browser-first original owner"))
        self.assertIn("custody['temporaryPassword']", browser)
        self.assertIn("flag == (target == 'keycloak' and phase == 'INSTALL')", browser)
        wrapper = (RUNNERS / 'identity-onboarding-native.py').read_text()
        pin = re.search(r"IDENTITY_NATIVE_SHA256 = '([a-f0-9]{64})'", wrapper)
        self.assertIsNotNone(pin)
        self.assertEqual(pin.group(1), hashlib.sha256(native.encode()).hexdigest())

    def test_planka_browser_journals_before_ui_and_uses_selected_only(self):
        browser = (RUNNERS / 'planka-browser.py').read_text()
        runtime = (ROOT / 'src/main/kotlin/net/datamancy/platform/PlankaRuntime.kt').read_text()
        self.assertIn('https://planka.datamancy.net', runtime)
        self.assertNotIn('boards.datamancy.net', runtime)
        self.assertNotIn('boards.datamancy.net', browser)
        self.assertLess(browser.index("save(root / 'planka-browser-create.intent.json'"),
                        browser.index("create_in_ui(page, name, 'Synthetic invocation-bound browser restore fixture')"))
        self.assertIn("if phase == 'INSTALL':\n            for name in ('planka-browser-create.intent.json'", browser)


if __name__ == '__main__':
    unittest.main()
