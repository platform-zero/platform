"""Apply the Firefly proposal to disposable source copies only. Never run commissioning."""
import base64
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import guest_firefly_mail

ROOT = Path(__file__).resolve().parents[2]
PATCHES = sorted((ROOT / 'qualification/coordination/browser-audit/proposals').glob('firefly-iii-*.patch'))
FINANCE = ('P0-COMMISSION-FINANCE-V1\nowner-login=steward\nowner-email=steward@p0.invalid\n'
           'qbittorrent=not-accepted\nowner-mail=private-delivery\nfinance-holder=alice\n'
           'finance-outsider=bruce\nLocal notice, not acceptance.\n')


class FinanceProposal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        for proposal in PATCHES:
            for row in proposal.read_text().splitlines():
                if row.startswith('--- a/'):
                    rel = row.removeprefix('--- a/')
                    dest = cls.root / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    if not dest.exists(): shutil.copyfile(ROOT / rel, dest)
            subprocess.run(['patch', '--silent', '--batch', '--fuzz=0', '-p1', '-i', str(proposal)], cwd=cls.root, check=True)

    def test_proposed_shell_sources_parse(self):
        for script in sorted((self.root / 'image').rglob('*.sh')):
            subprocess.run(['bash', '-n', str(script)], check=True)

    def test_versioned_opt_in_and_old_policy(self):
        # Isolate the actual public parser function, not the privileged entrypoint.
        src = (self.root / 'image/guest/site-commission.sh').read_text()
        validator = src[src.index('validate() {'):src.index('has_site_history() {')]
        script = ('set -eu; export LC_ALL=C; declare -A people; fail(){ exit 1; };\n' + validator +
                  '\nvalidate "$1"; printf "%s:%s:%s" "$finance_roster" "${people[finance-holder]-}" "${people[finance-outsider]-}"')
        for text, expected in [(FINANCE, 'enrolled:alice:bruce'),
                               (FINANCE.replace('FINANCE-V1', 'V2'), 'off::'),
                               (FINANCE.replace('FINANCE-V1','FINANCE-V2'), None),
                               (FINANCE+'wiki-member-a=alice\n', None),
                               (FINANCE.replace('=bruce', '=alice'), None),
                               (FINANCE.replace('=alice', '=steward'), None),
                               (FINANCE.replace('=alice', '=administrator'), None),
                               (FINANCE.replace('private-delivery', 'off'), None)]:
            test_input = self.root / 'synthetic-policy'
            test_input.write_text(text)
            with self.subTest(expected=expected):
                got = subprocess.run(['bash', '-c', script, 'control', str(test_input)], capture_output=True, text=True)
                self.assertEqual((got.returncode, got.stdout), (0, expected) if expected else (1, ''))

    def test_mail_alias_uses_only_its_role_and_original_sso_client_once(self):
        helper = SimpleNamespace(**runpy.run_path(str(self.root / 'qualification/runners/guest_owner_mail.py')))
        def person(i, login):
            return dict(subject='10000000-0000-4000-a000-' + str(i)*12, login=login, user=i, administration=i)
        p = {'operator': person(1, 'steward'), 'people': {'holder': person(2, 'alice'), 'outsider': person(3, 'bruce')}}
        a = p['people']['holder']
        recipient = 'alice@p0.home.arpa'
        # Parser routing only. This synthetic header/payload/signature is not an
        # authenticated token. There is no IMAP, delivery or verification action.
        payload = {'iss': helper.ISSUER, 'sub': a['subject'], 'typ': 'verify-email', 'eml': recipient}
        encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b'=').decode()
        link = f'{helper.ISSUER}/login-actions/action-token?client_id=firefly-sso&key=synthetic.{encoded}.invalid'
        msg = f'From: {helper.SENDER}\nTo: {recipient}\n\n{link}\n'.encode()
        with patch.object(guest_firefly_mail, 'mail', helper), patch.object(helper, '_inbox', return_value=nullcontext(object())) as opened, \
                patch.object(helper, '_await_link', side_effect=lambda _, seconds, parse: parse(msg)):
            args = (p, b'ca', hashlib.sha256(b'ca').hexdigest(), b'pin', b'unused')
            with guest_firefly_mail.verification_inbox('install', 'holder', *args) as redeem:
                opened.assert_called_once_with(b'ca', b'pin', b'unused', recipient)
                self.assertTrue(redeem() == link)
                with self.assertRaises(ValueError): redeem()
            with guest_firefly_mail.verification_inbox('install', 'outsider', *args) as foreign:
                with self.assertRaises(ValueError): foreign()
            for phase in ['reboot', 'restore']:
                with self.assertRaises(ValueError), guest_firefly_mail.verification_inbox(phase, 'holder', *args): pass
            with self.assertRaises(ValueError): helper._verification_link(msg, a['subject'], recipient, 'wikijs')

    def test_alternates_are_only_core_sso_and_bootstrap_not_importer_or_native_api(self):
        src = (self.root / 'compiler/compat/kotlin/net/datamancy/platform/GuestFireflyRoster.kt').read_text()
        self.assertIn('guestRosterTemplates(delivery, "firefly-sso", roles, "finance-web")', src)
        self.assertIn('"firefly-onboarding.env" to files.getValue', src)
        self.assertNotIn('firefly-importer-sso.env', src)
        self.assertNotIn('native-api', src)
        render = (self.root / 'image/guest/site-render.sh').read_text()
        self.assertIn('off:off:enrolled) alternate=$bundle/site-firefly-templates; alternate_names+=(firefly-onboarding.env firefly-sso.env)', render)
        for path in ['image/build-debian13.sh', 'image/guest/site-commission.sh']:
            self.assertIn('site-firefly-templates', (self.root / path).read_text())


if __name__ == '__main__':
    unittest.main()
