"""Offline host unit regressions only; no guest/Chromium/application pass evidence.

python3 -IB -m unittest discover \
  -s qualification/runners -p test_guest_keycloak_browser.py -v
"""
import json
import os
from pathlib import Path
import ssl
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import guest_keycloak_browser as runner


FAKE_CA = b'-----BEGIN CERTIFICATE-----\nZmljdHVyZQ==\n-----END CERTIFICATE-----\n'
SUBJECT = 'a1a2a3a4-a5a6-47a8-9819-aabbccddeeff'
SITE = {'schemaVersion': 1, 'disposable': True, 'ownerLogin': runner.LOGIN, 'ownerEmail': runner.EMAIL,
        'subject': SUBJECT, 'caSha256': runner.sha(FAKE_CA)}
INITIAL = 'a' * 64
REPLACEMENT = 'b' * 64
DUMMY_SEED = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA'


class HostOnlyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get('P0_BROWSER_UNIT_SCRATCH'), prefix='keycloak-unit-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.put('site.json', SITE, 0o400)
        self.put('identity-ca.pem', FAKE_CA)
        self.put('initial.txt', f'login=labowner\ninitial-password={INITIAL}\n', 0o400)
        self.put('replacement.txt', REPLACEMENT + '\n')

    def put(self, name, content, mode=0o600):
        dest = self.root / name
        if isinstance(content, dict):
            content = json.dumps(content)
        if isinstance(content, str):
            content = content.encode()
        if dest.exists():
            dest.chmod(0o600)
        dest.write_bytes(content)
        dest.chmod(mode)
        return dest

    def test_private_modes_links_and_concurrent_lock(self):
        with runner.fixture(self.root) as fd:
            self.assertEqual(runner.site_inputs(fd), (SITE, FAKE_CA))
            with self.assertRaises(BlockingIOError), runner.fixture(self.root):
                self.fail('exclusive fixture lock was bypassed')
            self.put('porous', b'dummy', 0o644)
            os.link(self.root / 'identity-ca.pem', self.root / 'hardlink')
            (self.root / 'symlink').symlink_to('replacement.txt')
            os.mkfifo(self.root / 'fifo', 0o600)
            for name in ('porous', 'identity-ca.pem', 'hardlink', 'symlink', 'fifo'):
                with self.subTest(name=name), self.assertRaises((OSError, RuntimeError)):
                    runner.private(fd, name)
        self.root.chmod(0o750)
        with self.assertRaises(RuntimeError), runner.fixture(self.root):
            self.fail('fixture permissions were not enforced')

    def test_only_disposable_projection_and_matching_single_ca(self):
        with runner.fixture(self.root) as fd:
            for field, value in (('ownerLogin', 'owner'), ('ownerEmail', 'not-the-fixture@p0.invalid'),
                                 ('disposable', 1), ('disposable', False), ('subject', 'wrong'),
                                 ('caSha256', '0' * 64), ('url', 'https://unused.invalid/')):
                self.put('site.json', {**SITE, field: value})
                with self.subTest(field=field), self.assertRaises(RuntimeError):
                    runner.site_inputs(fd)
            self.put('identity-ca.pem', FAKE_CA * 2)
            self.put('site.json', {**SITE, 'caSha256': runner.sha(FAKE_CA * 2)})
            with self.assertRaises(RuntimeError):
                runner.site_inputs(fd)

    def test_initial_credentials_are_phase_local_and_exact(self):
        with runner.fixture(self.root) as fd:
            self.assertEqual(runner.credentials(fd, SITE, 'first-use'), (INITIAL, REPLACEMENT, None))
            self.put('initial.txt', f'login=labowner\ninitial-password={REPLACEMENT}\n')
            with self.assertRaises(RuntimeError):
                runner.credentials(fd, SITE, 'first-use')
            self.put('initial.txt', f'login=owner\ninitial-password={INITIAL}\n')
            with self.assertRaises(RuntimeError):
                runner.credentials(fd, SITE, 'first-use')

    def test_first_intent_is_durable_gate_even_when_first_network_effect_fails(self):
        fake_browser = self.put('binary', b'\x7fELF fixture, never launched', mode=0o700)
        check = Mock(side_effect=RuntimeError('dummy preflight failure'))
        stage = ['']
        with runner.fixture(self.root) as fd, patch.object(runner, 'browser_pipe') as driver, \
                patch.object(runner, 'bind_namespace'), patch.object(runner, 'trust_context'), \
                patch.object(runner, 'local_command'), patch.object(runner, 'issuer_discovery', check), \
                patch.object(runner.os, 'fsync', wraps=os.fsync) as sync:
            args = (self.root, fd, 'first-use', fake_browser, runner.sha(fake_browser.read_bytes()), self.root, stage)
            with self.assertRaisesRegex(RuntimeError, 'dummy preflight failure'):
                runner.execute(*args)
            self.assertEqual(stage, ['private issuer discovery'])
            self.assertGreaterEqual(sync.call_count, 2)  # intent file and fixture directory
            intent_path = self.root / 'first-use.intent.json'
            before = intent_path.read_bytes()
            self.assertEqual(stat.S_IMODE(intent_path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(before), runner.intent_for(SITE, 'first-use'))
            with self.assertRaisesRegex(RuntimeError, 'already exists'):
                runner.execute(*args)
            self.assertEqual(intent_path.read_bytes(), before)
            self.assertFalse((self.root / 'first-use.result.json').exists())
            self.assertFalse((self.root / 'enrolled-totp.json').exists())
            self.assertEqual(check.call_count, 1)
            driver.assert_not_called()

    def test_repeat_credential_admission_requires_completed_original_fixture(self):
        (self.root / 'initial.txt').unlink()  # cannot accidentally load it
        intent = runner.intent_for(SITE, 'first-use')
        raw = self.put('first-use.intent.json', intent).read_bytes()
        self.put('enrolled-totp.json', {'seed': DUMMY_SEED, 'firstUseIntentSha256': runner.sha(raw)})
        with runner.fixture(self.root) as fd:
            with self.assertRaises(FileNotFoundError):
                runner.credentials(fd, SITE, 'reboot')
            # Synthetic predecessor fixture for admission checks only.
            self.put('first-use.result.json', runner.result_for(intent, runner.sha(raw)))
            for phase in ('reboot', 'restore'):
                self.assertEqual(runner.credentials(fd, SITE, phase), (REPLACEMENT, None, DUMMY_SEED))
            with self.assertRaises(RuntimeError):
                runner.credentials(fd, {**SITE, 'caSha256': '1' * 64}, 'restore')
            self.put('enrolled-totp.json', {'seed': DUMMY_SEED, 'firstUseIntentSha256': '0' * 64})
            with self.assertRaises(RuntimeError):
                runner.credentials(fd, SITE, 'reboot')

    def test_loopback_only_namespace(self):
        lo = {'ifname': 'lo', 'flags': ['LOOPBACK', 'UP']}
        self.assertTrue(runner.loopback_only([lo]))
        self.assertFalse(runner.loopback_only([lo, {'ifname': 'eth0', 'flags': []}]))
        self.assertFalse(runner.loopback_only([{'ifname': 'lo', 'flags': ['LOOPBACK']}]))

    def test_chromium_sandbox_and_clean_environment_options(self):
        subprocess.run(['/usr/bin/node', '--check'], input=runner.BROWSER_DRIVER.encode(), check=True, timeout=10)
        self.assertIn('chromiumSandbox: true', runner.BROWSER_DRIVER)
        self.assertIn('ignoreHTTPSErrors: false', runner.BROWSER_DRIVER)
        self.assertNotIn('--no-sandbox', runner.BROWSER_DRIVER)
        self.assertNotIn('--ignore-certificate', runner.BROWSER_DRIVER)
        with patch.dict(os.environ, {'DEBUG': 'pw:api', 'HTTPS_PROXY': 'unused.invalid',
                                     'NODE_EXTRA_CA_CERTS': '/wrong-ca.pem'}):
            with runner.isolated_environment(self.root) as paths:
                self.assertTrue(all(path.is_relative_to(self.root) for path in paths))
                self.assertFalse({'DEBUG', 'HTTPS_PROXY', 'NODE_EXTRA_CA_CERTS'} & os.environ.keys())
            self.assertEqual(os.environ['DEBUG'], 'pw:api')

    def test_account_login_requires_single_s256_challenge_and_exact_redirect(self):
        guard = runner.ACCOUNT_QUERY_GUARD + r'''
const account = 'https://example.invalid/realm/account/';
const base = {client_id:'account-console', response_type:'code', redirect_uri:account,
    code_challenge_method:'S256', code_challenge:'a'.repeat(43)};
if (!accountQuery(new URLSearchParams(base), account)) process.exit(1);
for (const [name, invalid] of Object.entries({...base, redirect_uri:account + 'other',
        code_challenge_method:'plain', code_challenge:'incomplete'})) {
    for (const mutation of ['absent', 'duplicate', 'wrong']) {
        const q = new URLSearchParams(base);
        if (mutation === 'absent') q.delete(name);
        if (mutation === 'duplicate') q.append(name, base[name]);
        if (mutation === 'wrong') q.set(name, invalid === base[name] ? 'wrong' : invalid);
        if (accountQuery(q, account)) process.exit(1);
    }
}
'''
        subprocess.run(['/usr/bin/node', '-e', guard], check=True, timeout=10)

    def test_stock_dom_predicates_reject_shell_wrong_values_and_hidden_controls(self):
        script = runner.ACCOUNT_DOM + r'''
const assert = require('node:assert/strict');
const dom = {account: 'https://fixture.invalid/account/', username: 'original', email: 'owner@fixture.invalid'};
const field = (value, hidden = false) => ({value, getBoundingClientRect: () => ({width: 10, height: hidden ? 0 : 10})});
const login = field(dom.username), mail = field(dom.email);
let fields = {'input[name="username"]:not([type="hidden"])': [login],
              'input[name="email"]:not([type="hidden"])': [mail]};
global.location = {href: dom.account};
global.getComputedStyle = () => ({visibility: 'visible'});
global.document = {forms: [], body: {innerText: 'Sign in'}, querySelector: () => ({}), querySelectorAll: () => []};
assert.equal(ownerProfile(dom), false);
document.forms = [{querySelectorAll: selector => fields[selector]}];
assert.equal(ownerProfile(dom), true);
location.href += 'elsewhere';
assert.equal(ownerProfile(dom), false);
location.href = dom.account;
fields['input[name="username"]:not([type="hidden"])'] = [field('another')];
assert.equal(ownerProfile(dom), false);
fields['input[name="username"]:not([type="hidden"])'] = [field(dom.username, true)];
assert.equal(ownerProfile(dom), false);
fields['input[name="username"]:not([type="hidden"])'] = [login, login];
assert.equal(ownerProfile(dom), false);
assert.equal(anonymousDisclosure(dom), false);
document.querySelectorAll = () => [mail];
assert.equal(anonymousDisclosure(dom), true);
document.querySelectorAll = () => [];
document.body.innerText = dom.username.toUpperCase();
assert.equal(anonymousDisclosure(dom), true);
'''
        subprocess.run(['/usr/bin/node', '-e', script], check=True, timeout=10)

    def test_dom_mode_requires_exact_predecessor_and_both_dom_predicates(self):
        intent = runner.intent_for(SITE, 'first-use', True)
        raw = self.put('first-use.intent.json', intent).read_bytes()
        self.put('first-use.result.json', runner.result_for(intent, runner.sha(raw)))
        self.put('enrolled-totp.json', {'seed': DUMMY_SEED, 'firstUseIntentSha256': runner.sha(raw)})
        (self.root / 'initial.txt').unlink()
        with runner.fixture(self.root) as fd:
            self.assertEqual(runner.credentials(fd, SITE, 'reboot', True), (REPLACEMENT, None, DUMMY_SEED))
            with self.assertRaises(RuntimeError):
                runner.credentials(fd, SITE, 'reboot')
        for owner in runner.ACCOUNT_UI_OUTCOMES:
            for anonymous in ('denied', 'disclosed'):
                packet = {'ownerUi': owner, 'anonymousUi': anonymous}
                if owner == 'rendered' and anonymous == 'denied':
                    runner.require_account_ui(packet, [''])
                else:
                    with self.subTest(packet=packet), self.assertRaises(RuntimeError):
                        runner.require_account_ui(packet, [''])

    def test_opt_in_refusal_runs_native_readback_but_does_not_commit_result(self):
        from contextlib import nullcontext

        binary = self.put('binary', b'\x7fELF offline test only', mode=0o700)
        stage = ['']
        packet = {'bearer': 'offline-only', 'ownerUi': 'profile-401', 'anonymousUi': 'denied'}
        with runner.fixture(self.root) as fd, \
                patch.object(runner, 'bind_namespace'), patch.object(runner, 'trust_context'), \
                patch.object(runner, 'local_command'), patch.object(runner, 'issuer_discovery'), \
                patch.object(runner, 'empty_nss'), patch.object(runner, 'install_ca'), \
                patch.object(runner, 'browser_pipe', return_value=nullcontext(Mock(**{'receive.return_value': {'untrusted': True}}))), \
                patch.object(runner, 'browser_journey', return_value=packet) as browser, \
                patch.object(runner, 'readback') as readback:
            with self.assertRaises(RuntimeError):
                runner.execute(self.root, fd, 'first-use', binary, runner.sha(binary.read_bytes()), self.root, stage, True)
            self.assertIs(browser.call_args.args[-1], True)
            self.assertEqual(readback.call_args.args[1:3], (SITE, 'offline-only'))
            self.assertEqual(stage, ['native account profile API unauthorized'])
            self.assertTrue((self.root / 'first-use.intent.json').exists())
            self.assertFalse((self.root / 'first-use.result.json').exists())

    def test_real_offline_ca_trust_preparation_without_connections(self):
        ca = self.root / 'isolated-ca.pem'
        key = self.root / 'ephemeral-key.pem'
        subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-days', '1', '-subj', '/CN=offline-unit-only', '-addext',
                        'basicConstraints=critical,CA:TRUE', '-keyout', key, '-out', ca],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        trust = runner.trust_context(ca)
        self.assertTrue(trust.check_hostname)
        self.assertEqual(trust.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(trust.cert_store_stats(), {'x509': 1, 'crl': 0, 'x509_ca': 1})
        with runner.isolated_environment(self.root) as dbs:
            runner.empty_nss(dbs)
            runner.install_ca(dbs, ca)
            for db in dbs:
                certs = runner.local_command('/usr/bin/certutil', '-L', '-d', f'sql:{db}')
                self.assertEqual([line.split() for line in certs.splitlines() if b'C,,' in line],
                                 [[b'disposable-p0-site', b'C,,']])

    def test_browser_enrollment_cannot_submit_without_persisted_custody(self):
        from contextlib import nullcontext

        pipe = Mock()
        pipe.receive.return_value = {'seed': DUMMY_SEED}
        preserve = Mock(side_effect=OSError('dummy custody write failure'))
        helper = Mock()
        with patch.object(runner, 'browser_pipe', return_value=nullcontext(pipe)), self.assertRaises(OSError):
            runner.browser_journey('module-not-loaded', 'browser-not-launched', helper, INITIAL, REPLACEMENT,
                                   None, preserve, [''])
        preserve.assert_called_once_with(DUMMY_SEED)
        helper.totp.assert_not_called()
        pipe.send.assert_called_once_with({'username': runner.LOGIN, 'password': INITIAL, 'replacement': REPLACEMENT})

    def test_token_post_reports_only_closed_http_and_oauth_categories(self):
        label = runner.failure_label
        f = 'fallback'
        self.assertEqual(label({'tokenStatus': 400, 'oauthError': 'invalid_grant'}, f),
                         'native account-console token response 400 invalid_grant')
        for bad in ({'tokenStatus': 200, 'oauthError': 'other'}, {'tokenStatus': 400, 'oauthError': 'untrusted'},
                    {'tokenStatus': 400, 'oauthError': 'other', 'extra': 'sensitive'}):
            self.assertEqual(label(bad, f), f)

    def test_post_handoff_failures_record_only_allowlisted_local_stage(self):
        from contextlib import nullcontext

        fallback = 'native TOTP and anonymous browser denial'
        for packet, expected in (
            ({'failureStage': 'remaining-action'}, 'native required action after TOTP enrollment submit'),
            ({'failureStage': 'token-exchange'}, 'native account-console token response wait'),
            ({'failureStage': 'token-status'}, 'native account-console token response status'),
            ({'failureStage': 'account-return'}, 'native account-console return URL'),
            ({'failureStage': 'anonymous-login'}, 'untouched account-console login required'),
            ({'failureStage': 'dummy untrusted child text'}, fallback),
            ({'failureStage': ['token-exchange']}, fallback),
            ({'failureStage': 'token-exchange', 'bearer': 'dummy'}, fallback),
        ):
            with self.subTest(packet=packet):
                stage = ['']
                pipe = Mock()
                pipe.receive.side_effect = [{'seed': DUMMY_SEED}, packet]
                preserve = Mock()
                helper = Mock()
                helper.totp.return_value = '123456'
                with patch.object(runner, 'browser_pipe', return_value=nullcontext(pipe)):
                    with self.assertRaisesRegex(RuntimeError, '^guest Keycloak contract refused$'):
                        runner.browser_journey('unused', 'unused', helper, INITIAL, REPLACEMENT, None, preserve, stage)
                self.assertEqual(stage, [expected])
                preserve.assert_called_once_with(DUMMY_SEED)
                helper.totp.assert_called_once_with(DUMMY_SEED, 'sha256')
                self.assertEqual(pipe.send.call_count, 2)  # credentials and one OTP; no retry

    def test_browser_pipe_framing_offline(self):
        with subprocess.Popen(['/usr/bin/node', '-e', 'process.stdin.once("data", () => '
                               'process.stdout.write("{\\\"unit\\\":1}\\n{\\\"unit\\\":2}\\n"))'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
            pipe = runner.BrowserPipe(child)
            pipe.send({'unitOnly': True})
            child.stdin.close()
            self.assertEqual(pipe.receive(3), {'unit': 1})
            self.assertEqual(pipe.receive(3), {'unit': 2})
            self.assertEqual(child.wait(timeout=3), 0)

    def test_readback_rejects_lookalike_principal_and_anonymous_leak(self):
        original = {'sub': SUBJECT, 'preferred_username': runner.LOGIN, 'email': runner.EMAIL}
        bearer = 'test-memory-only-bearer'
        trust = object()
        for accepted, identified, denial in ((True, original, (401, b'{}')),
                                             (False, {**original, 'sub': 'new-subject'}, (401, b'{}')),
                                             (False, {**original, 'email': 'other@p0.invalid'}, (401, b'{}')),
                                             (False, original, (302, b'')),
                                             (False, original, (200, b'{}')),
                                             (False, original, (403, json.dumps(original).encode()))):
            with patch.object(runner, 'native_get', side_effect=[(200, json.dumps(identified).encode()), denial]) as get:
                if accepted:
                    runner.readback(trust, SITE, bearer)
                    self.assertEqual([call.args for call in get.call_args_list],
                                     [(trust, runner.USERINFO, bearer), (trust, runner.USERINFO)])
                else:
                    with self.assertRaises(RuntimeError):
                        runner.readback(trust, SITE, bearer)

    def test_userinfo_failure_stage_never_contains_server_text_or_claims(self):
        expected = {'sub': SUBJECT, 'preferred_username': runner.LOGIN, 'email': runner.EMAIL}
        for responses, label in (
            ([(403, b'untrusted response')], 'owner UserInfo HTTP 403'),
            ([(200, b'{}')], 'owner UserInfo subject absent'),
            ([(200, json.dumps({**expected, 'sub': 'untrusted subject'}).encode())], 'owner UserInfo subject mismatch'),
            ([(200, json.dumps({'sub': SUBJECT}).encode())], 'owner UserInfo username absent'),
            ([(200, json.dumps({**expected, 'email': 'untrusted email'}).encode())], 'owner UserInfo email mismatch'),
            ([(200, json.dumps(expected).encode()), (200, b'untrusted')], 'anonymous UserInfo denial status'),
            ([(200, json.dumps(expected).encode()), (403, SUBJECT.encode())], 'anonymous UserInfo identity disclosure'),
        ):
            stage = ['']
            with self.subTest(label=label), patch.object(runner, 'native_get', side_effect=responses) as get:
                with self.assertRaises(RuntimeError):
                    runner.readback(object(), SITE, 'unit-bearer', stage)
                self.assertEqual(get.call_count, len(responses))
                self.assertEqual(stage, [label])

    def test_reviewed_helper_totp_known_sha256_vector(self):
        helper = runner.browser_helper()
        with patch.object(helper.time, 'time', return_value=59):
            self.assertEqual(helper.totp(DUMMY_SEED, 'sha256'), '119246')


if __name__ == '__main__':
    unittest.main()
