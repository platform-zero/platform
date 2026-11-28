#!/usr/bin/env python3
"""Offline lifecycle tests: no VM, container engine, Chromium, or network."""
import base64
from contextlib import redirect_stdout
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

    def fake_runner_records(self, phase):
        # Write using the real independent producer's contract; no browser invocation.
        with runner.fixture(self.fixture) as fd:
            site, _ = runner.site_inputs(fd)
            helper = runner.browser_helper()
            intent = runner.intent_for(site, phase)
            intent_sha = runner.save(helper, self.fixture, fd, f'{phase}.intent.json', intent)
            if phase == 'first-use':
                runner.save(helper, self.fixture, fd, 'enrolled-totp.json',
                            {'seed': 'A' * 32, 'firstUseIntentSha256': intent_sha})
            runner.save(helper, self.fixture, fd, f'{phase}.result.json', runner.result_for(intent, intent_sha))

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

    def test_runner_pin_and_phase_arguments(self):
        options = SimpleNamespace(chromium_sha256='a' * 64, playwright_module=self.work)
        for phase in tr.PHASES:
            cmd = tr.runner_command(options, Path('/usr/bin/chromium'), phase)
            self.assertEqual(cmd[:3], ['/usr/bin/python3', '-IB', str(tr.RUNNER)])
            self.assertEqual(cmd[cmd.index('--phase') + 1], phase)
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

    def test_parent_admission_creates_disk_only_for_new_work(self):
        image, browser, notice, run = (self.work / key for key in ('root.qcow2', 'browser', 'notice', 'run'))
        image.write_bytes(b'synthetic')
        browser.write_bytes(b'\x7fELF synthetic')
        browser.chmod(0o700)
        notice.write_bytes(POLICY)
        args = SimpleNamespace(image=image, browser=browser, planka_notice=notice, run=run, lifecycle=True,
                               chromium_sha256=tr.digest(browser), accept_disposable_qbt_notice=True, site_gib=64, cpus=1, memory_mib=512, boot_seconds=1,
                               runner_seconds=1, shutdown_seconds=1, init_grace_seconds=1, cold_seconds=1)
        with patch.object(tr.os, 'getuid', return_value=1000), patch.object(tr, 'runner_command'), \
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
            self.assertEqual(lifecycle.call_args.args[3:6], (run, run / 'site.raw', PID.decode()))

    def simulated_cycle(self, issue=None):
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
                self.fake_runner_records(phase)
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
            invocation = lambda: tr.cycle(SimpleNamespace(cold_seconds=30), image, Path('/unused'), self.work,
                                          source, PID.decode(), POLICY)
            if issue:
                with self.assertRaises(tr.TransportError):
                    invocation()
            else:
                invocation()
        return seen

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

    def test_only_known_complete_progress_once_no_sensitive_suffix(self):
        from contextlib import redirect_stdout
        data = b'P0-BROWSER stage issuer\r\n' * 2 + b'P0-BROWSER stage issuer secret\n' + b'x' * 16384 + b'P0-BROWSER stage relay\n'
        out, settled = io.StringIO(), threading.Event()
        with redirect_stdout(out):
            tr.watch_shutdown(io.BytesIO(data), set(), settled)
        self.assertEqual(out.getvalue(), 'Guest legacy: issuer\n')
        self.assertFalse(settled.is_set())

    def test_console_marker_uses_complete_records_and_grace_fails_closed(self):
        settled = threading.Event()
        tr.watch_shutdown(io.BytesIO(b'x' * 16384 + tr.INIT_READY + b'\n' + tr.INIT_READY), set(), settled)
        self.assertFalse(settled.is_set())
        with self.assertRaises(tr.TransportError):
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
        def settled(phase, status):
            env = dict(os.environ, site=str(site), BUNDLE=str(bundle), phase=phase, STATUS=status)
            return subprocess.run(['bash', '-c', stubs + script + '\nsettled'], env=env, capture_output=True).returncode == 0

        first = 'ActiveState=active\nSubState=exited\nResult=success'
        later = 'ActiveState=inactive\nSubState=dead\nResult=exec-condition'
        self.assertFalse(settled('first-use', first))
        (state / (unit + '.completed')).write_text('a' * 64 + '\n')
        self.assertFalse(settled('first-use', 'ActiveState=activating\nSubState=start\nResult=success'))
        (state / (unit + '.completed')).chmod(0o600)
        self.assertTrue(settled('first-use', first))
        os.link(state / 'plan.tsv', state / 'alias')
        self.assertFalse(settled('first-use', first))
        (state / 'alias').unlink()
        self.assertFalse(settled('reboot', first))
        self.assertTrue(settled('reboot', later))
        self.assertTrue(settled('restore', later))

    def test_guest_handoff_shell_does_not_open_owner_file_after_first_use(self):
        script = tr.GUEST.read_text()
        start = script.index('{\n    # Non-first-use phases')
        end = script.index('\n\n# Debian essential', start)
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
        restored, source_id, source_hash = tr.cold_copy(self.work, source, 30)
        self.assertEqual(tr.file_identity(source), source_id)
        self.assertEqual(tr.digest(restored), source_hash)
        self.assertFalse(source.samefile(restored))
        with (self.work / 'site.age').open('rb') as archive:
            self.assertEqual(archive.readline(64), b'age-encryption.org/v1\n')
        with self.assertRaises(tr.TransportError):
            tr.cold_copy(self.work, source, 30)
        self.assertEqual(tr.digest(restored), source_hash)


if __name__ == '__main__':
    os.umask(0o077)
    unittest.main()
