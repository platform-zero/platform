#!/usr/bin/env python3
"""Offline lifecycle tests: no VM, container engine, Chromium, or network."""
import base64
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import tty
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
IMAGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(IMAGE))


def load(name, source):
    spec = importlib.util.spec_from_file_location(name, source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tr = load('transport', IMAGE / 'test-private-browser-transport.py')
runner = load('runner_contract', tr.RUNNER)
PID = b'23456789-1234-4abc-abcd-123456789abc'
SUBJECT = b'12345678-1234-4abc-abcd-123456789abc'
POLICY = b'public offline test notice'
INITIAL = b'a' * 64
LEAF = b'b' * 64
ISSUER = b'P0-BROWSER stage issuer\n'
SAMPLE = b'P0-BROWSER issuer-v1 sample 1 activating 3/7 1/0/4 present yes verified 5xx unconfirmed'
SAMPLE_REPORT = ('Guest issuer wait sample 1: prepare=activating images-present/selected=3/7 '
                 'init-started/completed/selected=1/0/4 caddy=present identity-web-ip=yes '
                 'discovery-tls=verified discovery-http=5xx keycloak=unconfirmed\n')


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='b-')))
        self.fixture = self.work / 'keycloak'
        self.alias = self.work / 'alias'

    def ca(self, cn):
        return subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', '/dev/null',
                               '-subj', f'/CN={cn}', '-addext', 'basicConstraints=critical,CA:TRUE'],
                              check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout

    def payload(self, ca, *, site=PID, policy=None, leaf=LEAF, subject=SUBJECT):
        return b'\n'.join((site, policy or tr.sha(POLICY).encode(), leaf, subject, ca))

    def handoff(self, payload, phase):
        with patch.object(tr, 'FIXTURE_ALIAS', self.alias), patch.object(tr, 'quiet') as mount:
            tr.handoff(payload, self.work, phase, tr.sha(POLICY))
            mount.assert_called_once_with(['mount', '--bind', self.fixture, self.alias], unittest.mock.ANY)
        self.alias.rmdir()

    def prepare_first_use(self):
        ca = self.ca('offline-original')
        self.handoff(INITIAL + b'\n' + self.payload(ca), 'first-use')
        (self.fixture / 'initial.txt').unlink()
        return ca

    def fake_runner_records(self, phase, account_ui=False):
        # Write using the real independent producer's contract; no browser invocation.
        with runner.fixture(self.fixture) as fd:
            site, _ = runner.site_inputs(fd)
            helper = runner.browser_helper()
            intent = runner.intent_for(site, phase, account_ui)
            intent_sha = runner.save(helper, self.fixture, fd, f'{phase}.intent.json', intent)
            if phase == 'first-use':
                runner.save(helper, self.fixture, fd, 'enrolled-totp.json',
                            {'seed': 'A' * 32, 'firstUseIntentSha256': intent_sha})
            runner.save(helper, self.fixture, fd, f'{phase}.result.json', runner.result_for(intent, intent_sha))

    def test_handoff_file_and_directory_are_durable_before_browser_start(self):
        import stat
        order = []
        with patch.object(tr.os, 'fsync', side_effect=lambda fd: order.append(stat.S_IFMT(os.fstat(fd).st_mode))):
            tr.private_file(self.work / 'fixture-only', b'test')
        self.assertEqual(order, [stat.S_IFREG, stat.S_IFDIR])
        with self.assertRaises(FileExistsError): tr.private_file(self.work / 'fixture-only', b'replacement')

    def test_original_site_policy_leaf_subject_and_ca_must_all_match(self):
        ca = self.prepare_first_use()
        before = {p.name: p.read_bytes() for p in self.fixture.iterdir()}
        for change in ({'site': SUBJECT}, {'policy': b'f' * 64}, {'leaf': b'c' * 64}, {'subject': PID}, {}):
            altered = self.payload(self.ca('other') if not change else ca, **change)
            with self.subTest(change=tuple(change)), self.assertRaises(tr.TransportError):
                tr.handoff(altered, self.work, 'reboot', tr.sha(POLICY))
        with self.assertRaises(tr.TransportError):
            tr.handoff(INITIAL + b'\n' + self.payload(ca), self.work, 'restore', tr.sha(POLICY))
        self.handoff(self.payload(ca), 'reboot')
        self.handoff(self.payload(ca), 'restore')
        self.assertEqual({p.name: p.read_bytes() for p in self.fixture.iterdir()}, before)
        self.assertFalse((self.fixture / 'initial.txt').exists())

    def test_named_runner_result_and_intent_not_just_exit_status(self):
        self.prepare_first_use()
        with self.assertRaises(FileNotFoundError):
            tr.checked_witness(self.work, 'first-use')
        for phase in tr.PHASES:
            self.fake_runner_records(phase)
            tr.checked_witness(self.work, phase)
        path = self.fixture / 'reboot.result.json'
        saved = path.read_bytes()
        for altered in (saved.replace(b'true', b'1'), saved.replace(b'native-chromium', b'arbitrary-probe'),
                        saved.replace(b'"phase":"reboot"', b'"phase":"restore"'),
                        saved.replace(b'"intentSha256":"', b'"intentSha256":"0')):
            path.write_bytes(altered)
            with self.assertRaises(tr.TransportError):
                tr.checked_witness(self.work, 'reboot')
        path.unlink()
        path.symlink_to(self.fixture / 'restore.result.json')
        with self.assertRaises(OSError):
            tr.checked_witness(self.work, 'reboot')
        with self.assertRaises(tr.TransportError):
            tr.witness_fresh(self.fixture, 'reboot')

    def test_opt_in_demands_mode_bound_intent_and_both_dom_checks(self):
        self.prepare_first_use()
        self.fake_runner_records('first-use')
        with self.assertRaises(tr.TransportError):
            tr.checked_witness(self.work, 'first-use', account_ui=True)
        self.fake_runner_records('reboot', account_ui=True)
        tr.checked_witness(self.work, 'reboot', account_ui=True)
        with self.assertRaises(tr.TransportError):
            tr.checked_witness(self.work, 'reboot')
        path = self.fixture / 'reboot.result.json'
        result = json.loads(path.read_bytes())
        for flag in ('ownerAccountUiRendered', 'anonymousAccountUiDenied'):
            altered = {**result, 'checks': {k: v for k, v in result['checks'].items() if k != flag}}
            path.write_bytes(tr.record(altered))
            with self.assertRaises(tr.TransportError):
                tr.checked_witness(self.work, 'reboot', account_ui=True)

    def test_runner_pin_and_phase_arguments(self):
        options = SimpleNamespace(chromium_sha256='a' * 64, playwright_module=self.work)
        for phase in tr.PHASES:
            cmd = tr.runner_command(options, Path('/usr/bin/chromium'), phase)
            self.assertEqual(cmd[:3], ['/usr/bin/python3', '-IB', str(tr.RUNNER)])
            self.assertEqual(cmd[cmd.index('--phase') + 1], phase)
            options.account_ui_readback = True
            strict = tr.runner_command(options, Path('/usr/bin/chromium'), phase)
            self.assertEqual(strict, cmd + [tr.ACCOUNT_UI])
            self.assertEqual(tr.search_command(self.work, phase, strict, 'run'),
                             tr.search_command(self.work, phase, cmd, 'run'))
            options.account_ui_readback = False
        with patch.object(tr, 'RUNNER_SHA256', 'f' * 64), self.assertRaises(tr.TransportError):
            tr.runner_command(options, Path('/usr/bin/chromium'), 'reboot')

    def test_cli_rejects_existing_disk_resume_and_lifecycle_command_without_echo(self):
        program = IMAGE / 'test-private-browser-transport.py'
        argv = [sys.executable, '-B', program, 'root.qcow2', 'new', '--planka-notice', 'notice',
                '--browser', '/fake', '--lifecycle', '--chromium-sha256', 'a' * 64, '--playwright-module', str(self.work)]
        for extra in (['--disk', 'do-not-echo'], ['--resume-existing', 'do-not-echo'], ['--', '/bin/true', 'do-not-echo']):
            proc = subprocess.run(argv + extra, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn(b'do-not-echo', proc.stdout + proc.stderr)

    def test_owner_only_policy_is_bound_to_the_live_image_and_never_grants_consent(self):
        image = self.work / 'release.qcow2'
        image.write_bytes(b'synthetic')
        image.chmod(0o400)
        self.assertIn(b'qbittorrent=not-accepted\n', tr.policy(None))
        self.assertIn(b'owner-mail=private-delivery\n', tr.policy(None, owner_mail=True))
        with self.assertRaisesRegex(tr.TransportError, 'mixed product notice choices'):
            tr.policy(None, consent=True)
        table = {'partitiontable': {'label': 'gpt', 'sectorsize': 512, 'partitions': [
            {'start': 2048, 'type': 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'}]}}
        good = b'owner-email\nowner-login\n'
        with patch.object(tr, 'standalone_image', return_value={'virtual-size': 2 * 1024**3}), \
                patch.object(tr, 'quiet') as command:
            for extra in (b'', b'qbt-legal\n', b'planka-terms\n'):
                command.side_effect = [None, json.dumps(table).encode(), None, good + extra]
                if extra:
                    with self.assertRaisesRegex(tr.TransportError, 'does not have owner-only site policy'):
                        tr.owner_only_site_policy(image, self.work)
                else:
                    self.assertEqual(tr.owner_only_site_policy(image, self.work), tr.sha(good))
                self.assertFalse(list(self.work.glob('.site-policy-*')))

    def test_missing_media_tool_is_bounded_and_temp_readback_is_removed(self):
        image = self.work / 'release.qcow2'
        image.touch(); image.chmod(0o400)
        table = {'partitiontable': {'label': 'gpt', 'sectorsize': 512, 'partitions': [
            {'start': 2048, 'type': 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'}]}}
        hidden = FileNotFoundError('/do-not-echo/private-path')
        with patch.object(tr, 'standalone_image', return_value={'virtual-size': 1024}), \
                patch.object(tr, 'quiet', side_effect=[None, json.dumps(table).encode(), hidden]):
            with self.assertRaisesRegex(tr.MissingMediaTool, '^required host media tool unavailable: mcopy$'):
                tr.owner_only_site_policy(image, self.work)
        self.assertFalse(list(self.work.glob('.site-policy-*')))

    def test_wiki_notice_free_requires_exact_roster_projection(self):
        policy = tr.policy(None, wiki=True)
        self.assertTrue(policy.startswith(b'P0-COMMISSION-V3\n'))
        self.assertIn(b'qbittorrent=not-accepted\n',policy)
        self.assertIn(b'wiki-nonmember=wikivisitor\n',policy)
        for options in ({'consent':True},{'owner_mail':True}):
            with self.assertRaises(tr.TransportError):tr.policy(None,wiki=True,**options)
        image=self.work/'wiki.qcow2'; image.touch(); image.chmod(0o400)
        table={'partitiontable':{'label':'gpt','sectorsize':512,'partitions':[
            {'start':2048,'type':'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'}]}}
        good=b'owner-email\nowner-login\n'; sample=b'roster'
        pins={'site-wiki-templates/identity-realm.json':tr.sha(sample)}
        with patch.object(tr,'WIKI_SCOPE_FILES',pins), patch.object(tr,'standalone_image',return_value={'virtual-size':1024}), patch.object(tr,'quiet') as command:
            prefix=[None,json.dumps(table).encode(),None]
            command.side_effect=prefix+[good,sample]
            self.assertEqual(tr.scoped_wiki_site_policy(image,self.work),tr.sha(good))
            command.side_effect=prefix+[good,b'foreign roster']
            with self.assertRaisesRegex(tr.TransportError,'scoped handbook projection differs'):tr.scoped_wiki_site_policy(image,self.work)
            command.side_effect=prefix+[good+b'qbt-legal\n']
            with self.assertRaisesRegex(tr.TransportError,'owner-only site policy'):tr.scoped_wiki_site_policy(image,self.work)

    def test_original_ntfy_nonacceptance_requires_notice_free_exact_image(self):
        image = self.work / 'release.qcow2'
        image.write_bytes(b'synthetic')
        image.chmod(0o400)
        pin = tr.digest(image)
        policy = b'P0-COMMISSION-NTFY1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\n'
        with patch.object(tr, 'owner_only_site_policy') as readback:
            tr.require_ntfy_notice_decision(image, self.work, policy, pin)
            readback.assert_called_once_with(image, self.work)
            with self.assertRaisesRegex(tr.TransportError, 'changed after notice readback'):
                tr.require_ntfy_notice_decision(image, self.work, policy, '0' * 64)
            readback.side_effect = tr.TransportError('selected product notice')
            with self.assertRaisesRegex(tr.TransportError, 'selected product notice'):
                tr.require_ntfy_notice_decision(image, self.work, policy, pin)
            tr.require_ntfy_notice_decision(image, self.work, policy.replace(b'not-accepted', b'accept-notice'), pin)

    def test_observer_and_seafile_helper_fit_one_oem_string_table(self):
        helper = (IMAGE/'tests/guest-seafile-observe.sh').read_bytes()
        public = {'p0-seafile-observer': helper, 'p0-commission-v1': tr.policy(None, seafile=True)}
        args = tr.diagnostics(PID.decode(), tr.GUEST, 3000, independent=True,
                              observer_args=(900,'first-use','f'*64,3000,'seafile','e'*64,'issuer-trace'),
                              public_credentials=public, import_credentials=tuple(public))
        rows = [s.removeprefix('type=11,value=') for s in args[1::2]]
        self.assertLessEqual(6 + sum(len(row.encode()) + 1 for row in rows), 65535)
        self.assertIn('io.systemd.credential.binary:p0-seafile-observer=' + base64.b64encode(helper).decode(), rows)

    def test_packed_observer_preserves_args_exit_status_and_refuses_bad_payload(self):
        script = self.work/'original.sh'
        script.write_bytes(b'printf "%s\\n" "$@"\nexit 27\n' + b'# harmless padding\n'*3000)
        def packed(extra=None):
            args = tr.diagnostics('first-use', script, observer_args=('alpha','omega'), public_credentials=extra)
            row, = (a for a in args if '=io.systemd.credential.binary:p0-cold-script=' in a)
            return base64.b64decode(row.split('p0-cold-script=',1)[1], validate=True)
        shell = packed()
        self.assertNotEqual(shell, script.read_bytes())
        for body, expected, status in ((shell, b'first-use\nalpha\nomega\n', 27),
                                        (shell.replace(tr.sha(script.read_bytes()).encode(), b'0'*64), b'', 1)):
            f = self.work/'launch.sh'; f.write_bytes(body)
            p = subprocess.run(['/bin/bash',f,'first-use','alpha','omega'],capture_output=True)
            self.assertEqual((p.stdout,p.returncode),(expected,status))
        with self.assertRaisesRegex(RuntimeError, 'SMBIOS table capacity'):
            packed({'p0-too-big': b'x'*50000})

    def test_compact_site_requires_matching_case_and_exact_generated_image(self):
        case = 'forgejo--workflow--web--browser'; pin = tr.FORGEJO_SCOPED_IMAGE
        self.assertEqual(tr.scoped_site_gib(case, pin), 16)
        for footprint in (None, (case, 'f'*64), ('wikijs--workflow--web--browser', pin)):
            with self.assertRaises(tr.TransportError): tr.new_site(self.work, 16, scope=footprint)
        with self.assertRaises(tr.TransportError): tr.new_site(self.work, 15, scope=(case, pin))
        self.assertFalse((self.work/'site.raw').exists())
        # Real sparse inode under the owner's normal private launch mask; formatter doubled.
        with patch.object(tr, 'quiet', return_value=b''), patch.object(tr, 'site_disk_uuid', return_value=PID.decode()):
            old = os.umask(0o077)
            try: disk, _ = tr.new_site(self.work, 16, scope=(case, pin))
            finally: os.umask(old)
        self.assertEqual(disk.stat().st_size, 16 * 1024**3)
        self.assertEqual(disk.stat().st_blocks, 0)

    def test_parent_admission_creates_disk_only_for_new_work(self):
        image, browser, notice, run = (self.work / key for key in ('root.qcow2', 'browser', 'notice', 'run'))
        image.write_bytes(b'synthetic')
        browser.write_bytes(b'\x7fELF synthetic')
        browser.chmod(0o700)
        notice.write_bytes(POLICY)
        args = SimpleNamespace(image=image, browser=browser, planka_notice=notice, run=run, lifecycle=True,
                               recovery_store=self.work/'store', chromium_sha256=tr.digest(browser), accept_disposable_qbt_notice=True, site_gib=64, cpus=1, memory_mib=512, boot_seconds=1,
                               runner_seconds=1, shutdown_seconds=1, init_grace_seconds=1, cold_seconds=1)
        with patch.object(tr.os, 'getuid', return_value=1000), patch.object(tr, 'runner_command'), \
                patch.object(tr, 'recovery_store', return_value=args.recovery_store), \
                patch.object(tr, 'provision_recovery') as provision, \
                patch.object(tr, 'quiet', return_value=b'{"format-specific":{"data":{}}}'), \
                patch.object(tr, 'new_site', return_value=(run / 'site.raw', PID.decode())) as fresh, \
                patch.object(tr, 'cycle') as lifecycle:
            run.mkdir()
            with self.assertRaises(FileExistsError):
                tr.launch(args, [])
            fresh.assert_not_called()
            run.rmdir()
            args.new_recovery_dir = self.work / 'already-exists'
            args.new_recovery_dir.mkdir(mode=0o700)
            with self.assertRaisesRegex(tr.TransportError, 'new canonical path'):
                tr.launch(args, [])
            fresh.assert_not_called()
            args.new_recovery_dir = None
            tr.launch(args, [])
            fresh.assert_called_once_with(run, 64)
            provision.assert_called_once_with(args.recovery_store,run,PID.decode())
            self.assertEqual(args.site_recovery,(args.recovery_store,provision.return_value))
            self.assertEqual(lifecycle.call_args.args[3:6], (run, run / 'site.raw', PID.decode()))

    def simulated_cycle(self, issue=None, scoped=False):
        if scoped:
            case_root = self.work / 'case'
            self.work = case_root / 'vm'
            import runpy
            shared = runpy.run_path(str(tr.RUNNER.parents[1] / 'scripts/qualified-runner.py'))
            adapter = runpy.run_path(str(tr.RUNNER.parent / 'appliance_keycloak_case.py'))
            cold_tools = runpy.run_path(str(tr.COLD_TOOL)); cold_tools['check_site'] = lambda _: None
            row, = [r for r in json.loads((tr.RUNNER.parents[1] / 'cases/manifest.json').read_text())['cases']
                    if (r['serviceId'], r['variant']) == ('keycloak', 'BROWSER')]
            self.case = adapter['Case'](case_root, {'case': 'keycloak--workflow--web--browser',
                'imageSha256': tr.sha(b'synthetic media'), 'policySha256': tr.sha(POLICY)}, row,
                lambda: None, shared['save'], cold_tools)
            self.case.claim(); self.work.mkdir(); self.fixture = self.work / 'keycloak'
        source, image, restored = (self.work / name for name in ('site.raw', 'release.qcow2', 'restored.raw'))
        for path in (source, image, restored):
            path.write_bytes(b'synthetic media')
        seen = []
        ca = self.ca('offline-cycle')

        def phase(args, root, browser, directory, disk, uuid, commission, command, *, phase, custody_root, policy_sha):
            seen.append(phase)
            self.assertEqual((root, directory, custody_root), (image, self.work / phase, self.work))
            self.assertEqual(uuid, PID.decode())
            self.assertEqual(commission, POLICY if phase == 'first-use' else None)
            self.assertEqual(disk, restored if phase == 'restore' else source)
            self.assertEqual(policy_sha, tr.sha(POLICY))
            self.handoff((INITIAL + b'\n' if phase == 'first-use' else b'') + self.payload(ca), phase)
            if phase == 'first-use':
                (self.fixture / 'initial.txt').unlink()
            if not (issue == 'zero-no-evidence' and phase == 'first-use'):
                self.fake_runner_records(phase, account_ui=scoped and issue != 'basic-instead-of-strict')
            if issue == 'reissued' and phase == 'reboot':
                with (self.fixture / 'enrolled-totp.json').open('ab') as f:
                    f.write(b'\n')
            if issue == 'source-change' and phase == 'restore':
                source.write_bytes(b'mutated')

        def cold(work, original, budget):
            self.assertEqual((work, original, seen), (self.work, source, ['first-use', 'reboot']))
            return restored, tr.file_identity(source), tr.digest(source)

        with patch.object(tr, 'runner_command'), patch.object(tr, 'run_phase', side_effect=phase), \
                patch.object(tr, 'cold_copy', side_effect=cold), redirect_stdout(io.StringIO()):
            invocation = lambda: tr.cycle(SimpleNamespace(cold_seconds=30, account_ui_readback=scoped), image,
                                          Path('/unused'), self.work, source, PID.decode(), POLICY,
                                          case=self.case if scoped else None)
            if issue:
                with self.assertRaises(tr.TransportError):
                    invocation()
            else:
                invocation()
        return seen

    def test_scoped_adapter_receives_only_checked_strict_results_and_stopped_source(self):
        self.assertEqual(self.simulated_cycle(scoped=True), list(tr.PHASES))
        original = self.case.root / 'install-result.json'
        restored = json.loads((self.case.root / 'restore-result.json').read_bytes())
        self.assertEqual(restored['sourceInstallSha256'], tr.digest(original))
        self.assertEqual(restored['siteOracleSha256'], tr.digest(self.work / 'site-custody.json'))
        self.assertEqual(restored['stoppedSourceSha256'], tr.digest(self.work / 'site.raw'))
        self.assertTrue(self.case.fenced)

    def test_scoped_adapter_rejects_basic_token_witness_before_install_result_or_next_boot(self):
        self.assertEqual(self.simulated_cycle('basic-instead-of-strict', scoped=True), ['first-use'])
        self.assertTrue((self.case.root / 'first-use-intent.json').is_file())
        self.assertFalse((self.case.root / 'install-result.json').exists())
        self.assertFalse((self.case.root / 'reboot-intent.json').exists())

    def test_cycle_topology_and_success(self):
        self.assertEqual(self.simulated_cycle(), list(tr.PHASES))
        self.assertTrue(json.loads((self.work / 'restore/verified.json').read_bytes())['sourceAndRootUnchanged'])

    def test_cycle_stops_on_zero_without_evidence(self):
        self.assertEqual(self.simulated_cycle('zero-no-evidence'), ['first-use'])
        self.assertFalse((self.work / 'first-use/verified.json').exists())

    def test_cycle_stops_on_changed_learned_credential(self):
        self.assertEqual(self.simulated_cycle('reissued'), ['first-use', 'reboot'])
        self.assertFalse((self.work / 'reboot/verified.json').exists())

    def test_cycle_does_not_certify_restore_when_source_changed(self):
        self.assertEqual(self.simulated_cycle('source-change'), list(tr.PHASES))
        self.assertFalse((self.work / 'restore/verified.json').exists())

    def test_qemu_topology_policy_and_grace_order(self):
        args = SimpleNamespace(memory_mib=512, cpus=1, boot_seconds=20, runner_seconds=20,
                               init_grace_seconds=1, shutdown_seconds=1)
        vm_args = []
        for phase in tr.PHASES:
            with self.subTest(phase=phase):
                directory = self.work / phase
                directory.mkdir()
                shutdown = b'Unmounted var-lib-p0.mount - /var/lib/p0.\nReached target System Power Off.\n'
                guest = SimpleNamespace(stdout=io.BytesIO(tr.INIT_READY + b'\r\n' + shutdown), poll=lambda: None)
                witness = SimpleNamespace(returncode=0, poll=lambda: 0)
                order = []

                def popen(argv, **kw):
                    self.assertEqual(kw['stderr'], subprocess.DEVNULL)
                    if argv[0] == 'qemu-system-x86_64':
                        vm_args.append(argv)
                        self.assertEqual(kw['cwd'], directory)
                        return unittest.mock.MagicMock(__enter__=lambda *_: guest)
                    self.assertEqual(kw['stdout'], subprocess.DEVNULL)
                    return unittest.mock.MagicMock(__enter__=lambda *_: witness)

                real_wait = tr.await_initializers

                def grace(*args):
                    real_wait(*args)
                    order.append('settled')

                target = self.work / ('restored.raw' if phase == 'restore' else 'site.raw')
                with patch.object(tr.shutil, 'copyfile') as firmware, patch.object(tr.subprocess, 'Popen', side_effect=popen), \
                        patch.object(tr, 'await_initializers', side_effect=grace), \
                        patch.object(tr, 'stop', side_effect=lambda *_: order.append('shutdown')), \
                        patch.object(tr, 'fsck', side_effect=lambda _: order.append('fsck')):
                    tr.run_phase(args, self.work / 'root.qcow2', Path('/chromium'), directory, target, PID.decode(),
                                 POLICY if phase == 'first-use' else None, ['/synthetic'], phase=phase,
                                 custody_root=self.work, policy_sha=tr.sha(POLICY))
                argv = vm_args[-1]
                self.assertEqual(order, ['settled', 'shutdown', 'fsck'])
                firmware.assert_called_once_with(tr.FIRMWARE / 'OVMF_VARS_4M.fd', directory / 'vars.fd')
                self.assertEqual(argv[argv.index('-nic') + 1], 'none')
                self.assertIn(f'unix:{directory}/qmp.sock,server=on,wait=off', argv)
                self.assertIn(f'if=virtio,format=raw,file={target}', argv)
                self.assertIn(f'if=virtio,format=qcow2,readonly=on,file={self.work}/root.qcow2', argv)
                self.assertNotIn(str(self.work / 'recovery.key'), ' '.join(argv))
                if phase == 'restore':
                    self.assertNotIn(str(self.work / 'site.raw'), ' '.join(argv))
                imports = [a for a in argv if a.startswith('type=11,value=io.systemd.credential.binary:p0-commission-v1=')]
                self.assertEqual(len(imports), int(phase == 'first-use'))
                unit = next(a.partition('service=')[2] for a in argv if 'extra-unit.p0-cold-observe.service=' in a)
                decoded = base64.b64decode(unit)
                self.assertEqual(b'ImportCredential=p0-commission-v1' in decoded, phase == 'first-use')
                self.assertEqual(b' issuer-trace\n' in decoded, phase == 'first-use')

    def test_scoped_success_keeps_unused_boot_window_without_adding_it_to_grace(self):
        args = SimpleNamespace(memory_mib=512, cpus=1, boot_seconds=3000, runner_seconds=300,
                               init_grace_seconds=1200, shutdown_seconds=240, settle_within_boot=True)
        for witness_elapsed, expected in ((840, 2160), (2800, 1200), (3100, 1200)):
            with self.subTest(elapsed=witness_elapsed):
                guest = SimpleNamespace(stdout=io.BytesIO(), poll=lambda: None)
                witness = SimpleNamespace(returncode=0, poll=lambda: 0)
                processes = [unittest.mock.MagicMock(__enter__=lambda *_, p=p: p) for p in (guest, witness)]
                with patch.object(tr.shutil, 'copyfile'), patch.object(tr.subprocess, 'Popen', side_effect=processes), \
                        patch.object(tr.time, 'monotonic', side_effect=(100, 100 + witness_elapsed)), \
                        patch.object(tr, 'await_initializers', side_effect=tr.InitializerSettlementTimeout('unsettled')) as wait, \
                        patch.object(tr, 'stop') as powerdown, patch.object(tr, 'fsck') as fsck:
                    with self.assertRaises(tr.InitializerSettlementTimeout):
                        tr.run_phase(args, self.work / 'root.qcow2', Path('/chromium'), self.work, self.work / 'site.raw',
                                     PID.decode(), POLICY, ['/synthetic'], phase='first-use', custody_root=self.work,
                                     policy_sha=tr.sha(POLICY))
                    wait.assert_called_once_with(guest, unittest.mock.ANY, expected)
                    powerdown.assert_called_once(); fsck.assert_not_called()

    def test_late_acpi_exit_after_deadline_cannot_count_as_clean_shutdown(self):
        proc = unittest.mock.Mock()
        proc.poll.return_value = None
        proc.wait.side_effect = [subprocess.TimeoutExpired('qemu', 900), 0]
        with patch.object(tr, 'powerdown') as acpi, self.assertRaises(tr.ShutdownTimeout):
            tr.stop(proc, self.work / 'qmp.sock', 900)
        acpi.assert_called_once_with(self.work / 'qmp.sock')
        self.assertEqual(proc.wait.call_args_list, [unittest.mock.call(timeout=900), unittest.mock.call(timeout=5)])
        proc.terminate.assert_called_once(); proc.kill.assert_not_called()

    def test_failed_worker_still_waits_for_init_before_powerdown(self):
        args = SimpleNamespace(memory_mib=512, cpus=1, boot_seconds=20, runner_seconds=20,
                               init_grace_seconds=1, shutdown_seconds=1)
        guest = SimpleNamespace(stdout=io.BytesIO(b''), poll=lambda: None)
        witness = SimpleNamespace(returncode=1, poll=lambda: 1)
        processes = [unittest.mock.MagicMock(__enter__=lambda *_, p=proc: p) for proc in (guest, witness)]
        order = []
        with patch.object(tr.shutil, 'copyfile'), patch.object(tr.subprocess, 'Popen', side_effect=processes), \
                patch.object(tr, 'await_initializers', side_effect=lambda *_: order.append('grace')), \
                patch.object(tr, 'stop', side_effect=lambda *_: order.append('shutdown')), patch.object(tr, 'fsck') as fsck:
            with self.assertRaisesRegex(tr.TransportError, 'private browser witness failed'):
                tr.run_phase(args, self.work / 'root.qcow2', Path('/chromium'), self.work, self.work / 'site.raw',
                             PID.decode(), POLICY, ['/synthetic'], phase='first-use', custody_root=self.work,
                             policy_sha=tr.sha(POLICY))
            self.assertEqual(order, ['grace', 'shutdown'])
            fsck.assert_not_called()

    def test_owner_cancellation_does_not_wait_an_initializer_grace_before_acpi(self):
        args = SimpleNamespace(memory_mib=512, cpus=1, boot_seconds=20, runner_seconds=20,
                               init_grace_seconds=1200, shutdown_seconds=240)
        guest = SimpleNamespace(stdout=io.BytesIO(), poll=lambda: None)
        with patch.object(tr.shutil, 'copyfile'), patch.object(tr.subprocess, 'Popen', side_effect=[
                unittest.mock.MagicMock(__enter__=lambda *_: guest), KeyboardInterrupt()]), \
                patch.object(tr, 'await_initializers') as grace, patch.object(tr, 'stop') as powerdown:
            with self.assertRaises(KeyboardInterrupt):
                tr.run_phase(args, self.work / 'root.qcow2', Path('/chromium'), self.work, self.work / 'site.raw',
                             PID.decode(), POLICY, ['/synthetic'], phase='first-use', custody_root=self.work,
                             policy_sha=tr.sha(POLICY))
            grace.assert_not_called(); powerdown.assert_called_once()

    def issuer_console(self, data):
        trace, evidence, settled = tr.IssuerTrace(), set(), threading.Event()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            tr.watch_shutdown(io.BytesIO(data), evidence, settled, 'first-use', trace)
            self.assertEqual(err.getvalue(), '')  # parser itself is silent
            trace.report_failure()
        self.assertEqual(evidence, set())
        self.assertFalse(settled.is_set())
        self.assertNotIn('issuer-v1', out.getvalue())
        return err.getvalue()

    def test_issuer_trace_exact_projection_and_bounded_history(self):
        self.assertEqual(self.issuer_console(ISSUER + SAMPLE + b'\r\n' + tr.ISSUER_TIMEOUT + b'\n'),
                         SAMPLE_REPORT + 'Guest issuer wait: timed out\n')
        second = b'P0-BROWSER issuer-v1 sample 2 failed-timeout -/128 -/-/4 missing unknown unknown none ready'
        last = SAMPLE.replace(b'sample 1 activating', b'sample 128 active')
        result = self.issuer_console(ISSUER + SAMPLE + b'\n' + second + b'\n' + SAMPLE + b'\n' + last + b'\n' + last + b'\n')
        self.assertEqual(result,
                         'Guest issuer wait sample 2: prepare=failed-timeout images-present/selected=-/128 '
                         'init-started/completed/selected=-/-/4 caddy=missing identity-web-ip=unknown '
                         'discovery-tls=unknown discovery-http=none keycloak=ready\n' +
                         SAMPLE_REPORT.replace('sample 1:', 'sample 128:').replace('prepare=activating', 'prepare=active'))
        self.assertEqual(self.issuer_console(ISSUER + tr.ISSUER_TIMEOUT + b'\n' + SAMPLE + b'\n'),
                         'Guest issuer wait: timed out\n')

    def test_issuer_trace_rejects_mixed_torn_and_out_of_range_lines(self):
        for bad in (SAMPLE, SAMPLE + b'\r', SAMPLE + b'\r\r\n', SAMPLE[:-1] + b'\n',
                    SAMPLE.replace(b'present', b'10.0.0.1') + b'\n',
                    SAMPLE.replace(b'issuer-v1', b'issuer-v2') + b'\n',
                    SAMPLE.replace(b' 1 ', b' 01 ') + b'\n', SAMPLE.replace(b' 1 ', b' 129 ') + b'\n',
                    SAMPLE.replace(b'3/7', b'8/7') + b'\n', SAMPLE.replace(b'3/7', b'0/129') + b'\n',
                    SAMPLE.replace(b'3/7', b'0/-') + b'\n', SAMPLE.replace(b'1/0/4', b'1/-/4') + b'\n',
                    SAMPLE.replace(b'5xx', b'2000') + b'\n', SAMPLE.replace(b'verified', b'unknown') + b'\n',
                    SAMPLE.replace(b'present', b'missing') + b'\n',
                    b'journal prefix ' + SAMPLE + b'\n', SAMPLE + b' secret\n',
                    SAMPLE + b' System Power Off\n', b'System Power Off ' + SAMPLE + b'\n',
                    SAMPLE + b' Unmounted var-lib-p0.mount - /var/lib/p0.\n',
                    SAMPLE + b'\r' + tr.INIT_READY + b'\n', SAMPLE + b'\x00\n',
                    b'x' * 16384 + SAMPLE + b'\n', SAMPLE + b'x' * 16384 + b'\n', tr.ISSUER_TIMEOUT,
                    tr.ISSUER_TIMEOUT + b' System Power Off\n'):
            with self.subTest(bad=bad[:160]):
                self.assertEqual(self.issuer_console(ISSUER + bad), '')
        self.assertEqual(self.issuer_console(SAMPLE + b'\n' + ISSUER), '')
        self.assertEqual(self.issuer_console(ISSUER + SAMPLE + b'\nP0-BROWSER stage subject\n' + SAMPLE + b'\n'), '')
        self.assertEqual(self.issuer_console(ISSUER + b'x' * 16384 + SAMPLE + b'\n' + SAMPLE + b'\n'), SAMPLE_REPORT)

    def test_issuer_trace_failure_only_and_opt_out(self):
        args = SimpleNamespace(memory_mib=512, cpus=1, boot_seconds=20, runner_seconds=20,
                               init_grace_seconds=1, shutdown_seconds=1)
        for rc, disabled in ((0, False), (1, False), (1, True)):
            with self.subTest(rc=rc, disabled=disabled):
                args.no_issuer_trace = disabled
                serial = ISSUER + SAMPLE + b'\nUnmounted var-lib-p0.mount - /var/lib/p0.\nSystem Power Off\n'
                guest = SimpleNamespace(stdout=io.BytesIO(serial), poll=lambda: None)
                witness = SimpleNamespace(returncode=rc, poll=lambda: rc)
                procs = [unittest.mock.MagicMock(__enter__=lambda *_, p=proc: p) for proc in (guest, witness)]
                out, err = io.StringIO(), io.StringIO()
                with patch.object(tr.shutil, 'copyfile'), patch.object(tr.subprocess, 'Popen', side_effect=procs) as popen, \
                        patch.object(tr, 'stop'), patch.object(tr, 'fsck') as fsck, redirect_stdout(out), redirect_stderr(err):
                    call = lambda: tr.run_phase(args, self.work / 'root.qcow2', Path('/chromium'), self.work,
                                                self.work / 'site.raw', PID.decode(), POLICY, ['/synthetic'])
                    if rc:
                        with self.assertRaisesRegex(tr.TransportError, 'private browser witness failed'):
                            call()
                        fsck.assert_not_called()
                    else:
                        call()
                        fsck.assert_called_once()
                    vm = popen.call_args_list[0].args[0]
                unit = next(a.partition('service=')[2] for a in vm if 'extra-unit.p0-cold-observe.service=' in a)
                self.assertEqual(b' issuer-trace\n' in base64.b64decode(unit), not disabled)
                self.assertEqual(out.getvalue(), 'Guest legacy: issuer\n')
                self.assertEqual(err.getvalue(), SAMPLE_REPORT if rc and not disabled else '')

    def test_readiness_does_not_open_the_engine_while_site_prepares(self):
        src = tr.GUEST.read_text()
        ready = src[src.index('\nready() {'):src.index('\n# Diagnostics only:')]
        marker = self.work / 'engine-opened'
        script = '''set -eu
        timeout() { [[ $* == '5 systemctl is-active --quiet p0-site-prepare.service' ]] || exit 71; return 3; }
        identity_ip() { touch "$MARKER"; return 1; }
        port=/dev/null; ca=$0
        ''' + ready + '\nready && exit 72; exit 0'
        ca = self.work / 'public-test-ca'
        ca.write_text('synthetic')
        subprocess.run(['bash', '-c', script, str(ca)], check=True,
                       env=dict(os.environ, MARKER=str(marker)), timeout=5)
        self.assertFalse(marker.exists())

    def test_guest_issuer_sample_projects_only_fixed_fields(self):
        guest = tr.GUEST.read_text()
        helpers = guest[guest.index('initializer_plan() {'):guest.index('\nwatcher=')]
        probe = guest[guest.index('identity_ip() {'):guest.index('\nmark issuer')]
        probe = probe.replace('/usr/share/p0', '"$BUNDLE"').replace(' > /dev/ttyS0', '')
        bundle, state = self.work / 'bundle', self.work / 'initializers'
        bundle.mkdir()
        state.mkdir()
        state.chmod(0o700)
        one, two, extra = 'a' * 64, 'b' * 64, 'c' * 64
        storage = self.work / 'oci-canonical/overlay-images'
        storage.mkdir(parents=True)
        (storage / 'images.json').write_text('[]')
        manifest = bundle / 'images.tsv'
        manifest.write_text(f'one.oci\t{one}\ntwo.oci\t{two}\n')
        plan = f'p0v3-vm-one\t{one}\np0v3-vm-two\t{two}\n'
        (bundle / 'initializers.tsv').write_text(plan)
        (state / 'plan.tsv').write_text(plan)
        (state / 'plan.tsv').chmod(0o400)
        receipt = state / 'p0v3-vm-one.started'
        receipt.write_text(one + '\n')
        receipt.chmod(0o600)
        wrong = state / 'p0v3-vm-two.completed'
        wrong.write_text(extra + '\n')
        wrong.chmod(0o600)
        stubs = r'''
        timeout() {
            if [[ $1 == -k ]]; then shift 3; else shift; fi
            if [[ $1 == podman && -v NO_ENGINE ]]; then touch "$NO_ENGINE"; return 1; fi
            case "$1:$3" in
                systemctl:--no-pager) printf '%s\n' "$STATUS";;
                podman:images) printf '%s' "$IMAGES";;
                podman:container) return 1;;
                podman:inspect) printf '10.5.6.7\n';;
                bash:*) [[ $KC_LINE =~ ${!#} ]];;
                *) exit 99;;
            esac
        }
        stat() {
            local format=${2//%u:%g/0:0}
            shift 2
            /usr/bin/stat -c "$format" "$@"
        }
        '''
        def sample(**changes):
            env = dict(os.environ, BUNDLE=str(bundle), site=str(self.work), STATUS='ActiveState=failed\nResult=timeout',
                       IMAGES=f'sha256:{one}\n{one}\n{extra}\n', HTTP='HTTP/1.1 503 text\r\nraw body',
                       KC_LINE='HTTP/1.1 200 OK\r')
            env.update(changes)
            script = 'set -euo pipefail\nexport LC_ALL=C\n' + stubs + helpers + '\n' + probe + '''
            caddy=present network=yes tls=verified http=none
            http_class "$HTTP"
            trace_sample 1
            '''
            result = subprocess.run(['bash', '-c', script], env=env, capture_output=True, check=True, timeout=5)
            self.assertEqual(result.stderr, b'')
            return result.stdout

        prefix = b'\nP0-BROWSER issuer-v1 sample 1 '
        self.assertEqual(sample(), prefix + b'failed-timeout 1/2 1/0/2 present yes verified 5xx ready\n')
        engine_marker = self.work / 'unexpected-engine-open'
        self.assertEqual(sample(STATUS='ActiveState=activating', IMAGES=one, HTTP='HTTP/1.1 2000 BAD\r\n',
                                KC_LINE='HTTP/1.1 2000 BAD\r', NO_ENGINE=str(engine_marker)),
                         prefix + b'activating -/2 1/0/2 present yes verified none unconfirmed\n')
        self.assertFalse(engine_marker.exists())
        (storage / 'images.json').unlink()
        self.assertEqual(sample(NO_ENGINE=str(engine_marker)),
                         prefix + b'failed-timeout -/2 1/0/2 present yes verified 5xx unconfirmed\n')
        self.assertFalse(engine_marker.exists())
        (storage / 'images.json').write_text('[]')
        (state / 'plan.tsv').unlink()
        manifest.write_text(f'one.oci\t{one}')  # torn manifest must not produce a count
        self.assertEqual(sample(STATUS='ActiveState=active', HTTP='HTTP/1.1 200 OK\r\n'),
                         prefix + b'active -/- -/-/2 present yes verified 200 ready\n')

    def test_only_known_complete_progress_once_no_sensitive_suffix(self):
        from contextlib import redirect_stdout
        data = b'P0-BROWSER stage issuer\r\n' * 2 + b'P0-BROWSER stage issuer secret\n' + b'x' * 16384 + b'P0-BROWSER stage relay\n'
        out, settled = io.StringIO(), threading.Event()
        with redirect_stdout(out):
            tr.watch_shutdown(io.BytesIO(data), set(), settled)
        self.assertEqual(out.getvalue(), 'Guest legacy: issuer\n')
        self.assertFalse(settled.is_set())

    def test_only_bounded_post_relay_initializer_diagnostic_is_retained(self):
        prefix = b'P0-BROWSER init-v1 unconfirmed '
        trace, evidence, settled = {}, set(), threading.Event()
        good = prefix + b'11 completed\r\n'
        noise = [b'129 completed', b'11 prepare', b'0 started', b'99 done', b'1 unit-state SECRET',
                 b'11 completed System Power Off', b'11 completed ' + tr.INIT_READY]
        def observe(data):
            with redirect_stdout(io.StringIO()):
                tr.watch_shutdown(io.BytesIO(data), evidence, settled, 'first-use', init_trace=trace)
        observe(good)
        self.assertFalse(trace)
        observe(b'P0-BROWSER stage relay\n' + good + b''.join(prefix + n + b'\n' for n in noise) +
                b'x' * 16384 + prefix + b'1 started\n' + prefix + b'9 unit-state')
        self.assertEqual(trace, {'last': (11, 'completed')})
        self.assertFalse(evidence or settled.is_set())

    def test_console_marker_uses_complete_records_and_grace_fails_closed(self):
        settled = threading.Event()
        tr.watch_shutdown(io.BytesIO(b'x' * 16384 + tr.INIT_READY + b'\n' + tr.INIT_READY), set(), settled)
        self.assertFalse(settled.is_set())
        with self.assertRaises(tr.InitializerSettlementTimeout):
            tr.await_initializers(SimpleNamespace(poll=lambda: None), settled, 0.01)
        threading.Timer(0.02, settled.set).start()
        tr.await_initializers(SimpleNamespace(poll=lambda: None), settled, 0.5)

    def test_guest_native_init_requires_receipts_and_terminal_phase_state(self):
        script = tr.GUEST.read_text().split('settled() {\n', 1)[1].split('\nwatcher=', 1)[0]
        script = ('settled() {\n' + script).replace('/usr/share/p0', '"$BUNDLE"')
        site, bundle = self.work / 'site', self.work / 'bundle'
        state = site / 'initializers'
        state.mkdir(parents=True)
        bundle.mkdir()
        unit = 'p0v3-vm-synthetic'
        plan = f'{unit}\t{"a" * 64}\n'
        for p in (state, bundle):
            (p / ('plan.tsv' if p == state else 'initializers.tsv')).write_text(plan)
        state.chmod(0o700)
        (state / 'plan.tsv').chmod(0o400)
        (state / (unit + '.started')).write_text('a' * 64 + '\n')
        (state / (unit + '.started')).chmod(0o600)
        stubs = '''
        timeout() { shift; "$@"; }
        systemctl() { if [[ $1 == show ]]; then printf '%s\\n' "$STATUS"; fi; }
        stat() {
            # Substitute only the guest root UID/GID. Exercise the production stat
            # format against real modes, link counts and sizes in the fixture.
            [[ $1 == -c ]] || return 1
            format=${2//%u:%g/0:0}; shift 2
            /usr/bin/stat -c "$format" "$@"
        }
        '''
        def settled(phase, status, expected_gap=None):
            env = dict(os.environ, site=str(site), BUNDLE=str(bundle), phase=phase, STATUS=status)
            check = '\nsettled || { printf "%s %s" "$init_row" "$init_check"; exit 1; }'
            r = subprocess.run(['bash', '-c', stubs + script + check], env=env, capture_output=True)
            if expected_gap is not None:
                self.assertEqual(r.stdout, expected_gap)
            return r.returncode == 0

        first = 'ActiveState=active\nSubState=exited\nResult=success'
        later = 'ActiveState=inactive\nSubState=dead\nResult=exec-condition'
        self.assertFalse(settled('first-use', first, b'1 completed'))
        (state / (unit + '.completed')).write_text('a' * 64 + '\n')
        self.assertFalse(settled('first-use', 'ActiveState=activating\nSubState=start\nResult=success'))
        (state / (unit + '.completed')).chmod(0o600)
        self.assertTrue(settled('first-use', first))
        os.link(state / 'plan.tsv', state / 'alias')
        self.assertFalse(settled('first-use', first, b'0 plan'))
        (state / 'alias').unlink()
        self.assertFalse(settled('reboot', first, b'1 unit-state'))
        self.assertTrue(settled('reboot', later))
        self.assertTrue(settled('restore', later))

    def test_guest_handoff_shell_does_not_open_owner_file_after_first_use(self):
        script = tr.GUEST.read_text()
        start = script.index('{\n    # Non-first-use phases')
        end = script.index('\nfi\n\n# Debian essential', start)
        owner = self.work / 'owner-probe'
        owner.write_text('#!/bin/bash\nprintf "called\\n" >> "$MARK"\nprintf "login=labowner\\ninitial-password=%s\\n" "$INITIAL" > "$2"\n')
        owner.chmod(0o700)
        ca, mark = self.work / 'ca', self.work / 'calls'
        ca.write_bytes(b'public CA\n')
        for phase in ('reboot', 'restore', 'first-use', 'legacy'):
            shell = 'set -eu\n' + script[start:end].replace('/usr/libexec/p0/owner-access', str(owner))
            env = dict(os.environ, phase=phase, subject=SUBJECT.decode(), site_id=PID.decode(),
                       policy_hash=tr.sha(POLICY), leaf=LEAF.decode(), private=str(self.work), ca=str(ca),
                       INITIAL=INITIAL.decode(), MARK=str(mark))
            subprocess.run(['bash', '-c', shell], env=env, check=True, capture_output=True)
            data = (self.work / 'handoff').read_bytes()
            if phase in ('reboot', 'restore'):
                self.assertFalse(mark.exists())
                self.assertEqual(data, self.payload(ca.read_bytes()))
            else:
                self.assertTrue(data.startswith(INITIAL + b'\n'))
                self.assertTrue(mark.exists())
                self.assertFalse((self.work / 'owner').exists())
                mark.unlink()

    def test_perl_wire_separates_legacy_first_use_and_identity_only(self):
        perl = tr.GUEST.read_bytes().split(b"<<'PERL'\n", 1)[1].rsplit(b'\nPERL\n', 1)[0]
        ca = b'-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n'
        for phase in ('legacy', *tr.PHASES):
            payload = ((INITIAL + b'\n' + SUBJECT + b'\n' + ca) if phase == 'legacy' else
                       (INITIAL + b'\n' if phase == 'first-use' else b'') + self.payload(ca))
            path = self.work / 'handoff'
            path.write_bytes(payload)
            master, slave = pty.openpty()
            try:
                tty.setraw(slave)
                kind = tr.HANDOFF[phase]
                with subprocess.Popen(['perl', '-', os.ttyname(slave), '127.0.0.1', path, kind.decode()],
                                      stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as relay:
                    try:
                        relay.stdin.write(perl)
                        relay.stdin.close()
                        data = b''
                        while len(data) < tr.HEADER.size + len(payload):
                            self.assertTrue(select.select([master], [], [], 2)[0])
                            data += os.read(master, 16384)
                        self.assertEqual(data, tr.HEADER.pack(kind, 0, len(payload)) + payload)
                    finally:
                        relay.kill()
                        relay.wait()
            finally:
                os.close(master)
                os.close(slave)

    def test_cold_copy_refuses_insufficient_space_before_key_or_archive(self):
        source = self.work / 'source.raw'
        with source.open('xb') as stream:
            stream.truncate(1024**3)
        with patch.object(tr.shutil, 'disk_usage', return_value=SimpleNamespace(free=1024**3)), \
                patch.object(tr, 'quiet') as invoke, self.assertRaisesRegex(tr.TransportError, 'insufficient free space'):
            tr.cold_copy(self.work, source, 30)
        invoke.assert_not_called()
        self.assertFalse((self.work / 'recovery.key').exists())

    @unittest.skipUnless(all(shutil.which(tool) for tool in ('age', 'age-keygen', '/usr/sbin/mke2fs', '/usr/sbin/e2fsck')),
                         'cold tools missing')
    def test_real_cold_helper_on_tiny_offline_ext4(self):
        source = self.work / 'site.raw'
        with source.open('xb') as stream:
            stream.truncate(16 * 1024 * 1024)
        subprocess.run(['/usr/sbin/mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', source], check=True, capture_output=True)
        store=self.work/'store'; run=self.work/'run'
        store.mkdir(mode=0o700); run.mkdir(mode=0o700)
        site=tr.site_disk_uuid(source)
        binding=tr.provision_recovery(store,run,site)
        restored, source_id, source_hash = tr.cold_copy(run, source, 30, recovery=(store,binding))
        self.assertEqual(tr.file_identity(source), source_id)
        self.assertEqual(tr.digest(restored), source_hash)
        self.assertFalse(source.samefile(restored))
        with (run / 'site.age').open('rb') as archive:
            self.assertEqual(archive.readline(64), b'age-encryption.org/v1\n')
        with self.assertRaises(tr.TransportError):
            tr.cold_copy(run, source, 30, recovery=(store,binding))
        self.assertEqual(tr.digest(restored), source_hash)


if __name__ == '__main__':
    os.umask(0o077)
    unittest.main()
