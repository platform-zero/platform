"""Offline owner-side case protocol regressions; never open an appliance or real identity."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

RUNNERS = Path(__file__).resolve().parent
q = runpy.run_path(str(RUNNERS.parent / 'scripts/qualified-runner.py'))
guest = runpy.run_path(str(RUNNERS / 'appliance_keycloak_case.py'))
Case = guest['Case']
sha = lambda b: hashlib.sha256(b).hexdigest()


class ApplianceBrowser(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'case'
        self.row, = [r for r in json.loads((RUNNERS.parent/'cases/manifest.json').read_text())['cases']
                     if r['serviceId'] == 'keycloak' and r['variant'] == 'BROWSER']
        self.binding = {'case': 'keycloak--workflow--web--browser', 'imageSha256': '1'*64}
        self.cold = runpy.run_path(str(RUNNERS.parents[1] / 'image/cold-site.py'))
        self.case = Case(self.root, self.binding, self.row, lambda: None, q['save'], self.cold)
        self.case.claim()
        self.vm = self.root / 'vm'; self.vm.mkdir()
        self.site = self.vm / 'site-custody.json'; self.site.write_bytes(b'fixture'); self.pin = sha(b'fixture')

    def begin_install(self):
        self.case.begin('first-use')
        self.case.completed('first-use', self.pin, '2'*64, None)

    def before_restore(self):
        self.begin_install(); self.case.begin('reboot')
        self.case.completed('reboot', self.pin, '3'*64, None); self.case.begin('restore')

    def test_no_resume_duplicate_phase_or_restore_without_original(self):
        with self.assertRaises(FileExistsError): self.case.claim()
        with self.assertRaises(ValueError): self.case.begin('restore')
        self.case.begin('first-use')
        with self.assertRaises(ValueError): self.case.begin('first-use')
        self.assertFalse((self.root / 'install-result.json').exists())

    def test_changed_original_site_refused_before_next_boot(self):
        self.begin_install(); self.site.write_bytes(b'changed')
        with self.assertRaises(ValueError): self.case.begin('reboot')
        self.assertFalse((self.root / 'reboot-intent.json').exists())

    def test_changed_install_receipt_and_replayed_ui_result_refused(self):
        self.begin_install(); self.case.begin('reboot')
        with self.assertRaises(ValueError): self.case.completed('reboot', self.pin, '2'*64, None)
        (self.root/'install-result.json').write_text('{}')
        with self.assertRaises(ValueError): self.case.completed('reboot', self.pin, '3'*64, None)

    def test_restore_requires_actual_exclusive_source_lease(self):
        self.before_restore()
        source = self.vm / 'site.raw'; source.write_bytes(b'original')
        # Test the actual exclusive lease (not the ext4 envelope check on these fixture bytes).
        self.cold['check_site'] = lambda _: None
        with self.assertRaises(ValueError): self.case.completed('restore', self.pin, '4'*64, '5'*64)
        with source.open('rb'), self.assertRaises(self.cold['Refused']):
            with self.case.source_fence(source): self.fail('source already open')
        with self.assertRaises(RuntimeError):
            with self.case.source_fence(source): raise RuntimeError('failed restore')
        self.assertFalse(self.case.fenced)
        with self.case.source_fence(source): pass
        with self.assertRaises(ValueError): self.case.completed('restore', sha(b'other site'), '4'*64, '5'*64)
        self.case.completed('restore', self.pin, '4'*64, '5'*64)
        install, restore = (q['load'](self.root / (p+'-result.json')) for p in ('install','restore'))
        self.assertEqual(set(restore['assertions']), set(self.row['restoreAssertions']))
        self.assertEqual(install['siteOracleSha256'], restore['siteOracleSha256'])
        self.assertEqual(restore['sourceInstallSha256'], q['file_digest'](self.root/'install-result.json'))

    def test_shared_runner_rejects_foreign_key_definition_closure_and_ambient_route(self):
        args = ['--check-appliance-browser', self.binding['case'], q['file_digest'](RUNNERS.parent/'cases/manifest.json'),
                'broken', '/image','0'*64,'/new','/chromium','1'*64,'/pw','/notice','--no-effects']
        for changes, msg in (({1:'other'},'Unsupported case'), ({2:'broken'},'Manifest changed'), ({},'closure changed')):
            words = list(args)
            for i, value in changes.items(): words[i] = value
            with self.assertRaisesRegex(ValueError, msg): q['appliance_browser'](words)
        with patch.dict(os.environ, {'P0V3_CASE_URL':'https://other.invalid'}), self.assertRaisesRegex(ValueError,'Mixed'):
            q['appliance_browser'](args)

    def test_failure_reason_is_a_fixed_enum_never_the_private_stage_string(self):
        label = guest['failure_kind']
        self.assertEqual(label(self.root, 'first-use', lambda _: b'native account profile API unauthorized\n'),
                         'profile-401')
        self.assertEqual(label(self.root, 'first-use', lambda _: b'native account profile API unauthorized\nSECRET'),
                         'browser-incomplete')
        self.assertEqual(label(self.root, 'first-use', lambda p: p.read_bytes()), 'lifecycle-incomplete')

    def test_search_does_not_accept_identity_alone_or_a_different_search_oracle(self):
        search_row, = [r for r in json.loads((RUNNERS.parent/'cases/manifest.json').read_bytes())['cases']
                       if r['serviceId'] == 'searxng' and r['variant'] == 'BROWSER']
        c = Case(self.root.parent/'search', {**self.binding, 'case':guest['SEARXNG'], 'privateOwnerDelivery':True}, search_row,
                 lambda: None, q['save'], self.cold)
        c.claim(); c.begin('first-use')
        self.assertEqual(q['load'](c.root/'case-intent.json')['origin'], 'https://websearch.p0.home.arpa/')
        with self.assertRaises(ValueError): c.completed('first-use', self.pin, '2'*64, None)
        self.assertFalse((c.root/'install-result.json').exists())
        with self.assertRaises(ValueError): c.completed('first-use', self.pin, '2'*64, None, search=('3'*64,'4'*64))
        c.completed('first-use', self.pin, '2'*64, None, search=('3'*64,'4'*64), delivery='8'*64)
        (c.root/'vm').mkdir(); (c.root/'vm/site-custody.json').write_bytes(b'fixture'); c.begin('reboot')
        for changed in [('3'*64, '4'*64), ('5'*64, '6'*64), ('7'*64, '4'*64)]:
            with self.assertRaises(ValueError): c.completed('reboot', self.pin, '7'*64, None, search=changed)
        self.assertFalse((c.root/'reboot-check.json').exists())
        with self.assertRaises(ValueError): c.completed('reboot', self.pin, '7'*64, None, search=('5'*64,'4'*64), delivery='9'*64)
        c.completed('reboot', self.pin, '7'*64, None, search=('5'*64, '4'*64), delivery='8'*64)
        self.assertEqual(q['load'](c.root/'reboot-check.json')['originalPrivateDeliverySha256'], '8'*64)
        self.assertEqual(q['load'](c.root/'reboot-check.json')['originalSearchOracleSha256'], '4'*64)

    def test_seafile_only_admits_the_pinned_read_only_v4_media(self):
        image = self.root.parent/'image.qcow2'
        image.touch(mode=0o400)
        pin = '2da2bb45d359b1d21cb6e746ea0b06ffb17140a287b65bf5750da14fd438210c'
        old_image = '854df2e7272735496a1e0684666407d00265bb6e1478b83e8a74deae39235199'
        for check_only in (False, True):
            for digest, mode, accepted in ((pin, 0o444, True), (old_image, 0o444, False),
                                           ('a'*64, 0o444, False), (pin, 0o644, False)):
                with self.subTest(check_only=check_only, digest=digest, mode=mode):
                    image.chmod(mode)
                    paths = (image, self.root.parent/'new', Path('/browser'), Path('/module'), Path('-'))
                    # Stop at the first common path check. Don't model a successful VM or disk.
                    class ReachedPathCheck(Exception): pass
                    def path_check(*_): raise ReachedPathCheck
                    with patch.object(os, 'getuid', path_check), self.assertRaises(ReachedPathCheck if accepted else ValueError):
                        guest['execute']({'case':guest['SEAFILE'], 'imageSha256':digest}, {'serviceId':'seafile'},
                                         paths, None, None, check_only)
                    self.assertFalse(paths[1].exists())

    def test_seafile_mail_failure_reads_only_the_phase_label(self):
        def label(data):
            def read(path):
                self.assertEqual(path,self.vm/'seafile/install.failure-stage')
                return data
            return guest['failure_kind'](self.root,'first-use',read,seafile=True)
        self.assertEqual(label(b'seafile-identity-mail-continuation\n'),'seafile-mail-continuation')
        self.assertEqual(label(b'seafile-identity-mail-confirmation-required\n'),'seafile-mail-confirmation-required')
        self.assertEqual(label(b'seafile-identity-mail-confirmation-required\nprivate'),'seafile-incomplete')
        for suffix in ('absent', 'unbound'):
            self.assertEqual(label(f'seafile-identity-mail-session-{suffix}\n'.encode()), f'seafile-mail-session-{suffix}')
        self.assertEqual(label(b'seafile-identity-mail-return\nprivate'),'seafile-incomplete')
        for name in ('file-oracle','file-driver-exit','mail-settlement-count','mail-settlement-login'):
            token = 'seafile-'+name
            self.assertEqual(label((token+'\n').encode()),token)
            self.assertEqual(label((token+'\nprivate').encode()),'seafile-incomplete')

    def test_ntfy_failure_labels_are_bounded_and_read_only(self):
        stages = runpy.run_path(str(RUNNERS/'guest_ntfy_host.py'))['STOP_STAGES']
        def label(data):
            def read(path):
                self.assertEqual(path,self.vm/'ntfy/install.failure-stage')
                return data
            return guest['failure_kind'](self.root,'first-use',read,ntfy=True)
        for stage in stages:
            self.assertEqual(label((stage+'\n').encode('ascii')),stage)
        self.assertEqual(label(b'ntfy-original-publish\nprivate'),'ntfy-incomplete')
        self.assertEqual(label(b'seafile-identity-mail-return\n'),'ntfy-incomplete')

    def test_search_callback_failure_is_bounded_and_not_an_authorization_pass(self):
        def label(data): return guest['failure_kind'](self.root, 'first-use', lambda p: data, search=True)
        self.assertEqual(label(b'edge-callback-http-500\n'), 'edge-callback-http-500')
        self.assertEqual(label(b'edge-callback-http-500\nprivate'), 'search-incomplete')
        self.assertEqual(label(b'issuer-sso\n'), 'issuer-sso')
        self.assertEqual(label(b'issuer-sso\nprivate'), 'search-incomplete')

    def test_host_tools_and_strict_browser_are_in_the_pinned_closure(self):
        for name, pin in guest['HOST_CODE'].items():
            self.assertEqual(q['file_digest'](RUNNERS.parents[1]/'image'/name), pin, name)
        self.assertIn('runners/guest_keycloak_browser.py', self.row['runnerFiles'])
        self.assertIn('runners/appliance_keycloak_case.py', self.row['runnerFiles'])


if __name__ == '__main__': unittest.main()
