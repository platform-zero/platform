"""Component fault boundaries and socket-only Valkey controls. Never open a live store."""
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
SERVER = shutil.which('valkey-server')
CLI = shutil.which('valkey-cli')
POLICY = {'appendonly': 'yes', 'appendfsync': 'always', 'no-appendfsync-on-rewrite': 'no',
          'aof-load-truncated': 'no'}


class GuestBoundary(unittest.TestCase):
    def test_cannot_request_a_fault_on_a_provided_site(self):
        from unittest.mock import patch
        import component_vm
        for component in ('aof','office'):
            with patch.object(component_vm, 'boot') as boot, self.assertRaisesRegex(ValueError, 'private destination'):
                component_vm.child(-1, component)
            boot.assert_not_called()
        with self.assertRaises(ValueError):component_vm.receipt('foreign')

    def test_refuse_preexisting_destination_or_insufficient_space_before_claim(self):
        from unittest.mock import patch
        import component_vm
        with tempfile.TemporaryDirectory() as tmp, patch.object(component_vm,'preflight') as check, \
             patch.object(shutil,'disk_usage') as usage:
            out=Path(tmp)/'new'
            usage.return_value.free=188*1024**3-1
            with self.assertRaisesRegex(ValueError,'188 GiB'):component_vm.admit(out)
            check.assert_called_once_with(out)
            self.assertFalse(out.exists())
            usage.return_value.free+=1
            component_vm.admit(out)
            out.mkdir()
            with self.assertRaisesRegex(ValueError,'new component'):component_vm.admit(out)

    def test_component_scripts_fit_firmware_and_bind_known_receipts(self):
        import ast
        import component_vm
        import guest_trial
        script=ROOT/'qualification/integrity/component_guest.sh'
        for label in ('BOOTSTRAP','LEDGER'):
            code=script.read_text().split("<<'"+label+"'")[1].split('\n',1)[1].split('\n'+label+'\n')[0]
            ast.parse(code)
        for phase in guest_trial.COMPONENTS:
            args=guest_trial.guest_args(10,maintenance=True)+guest_trial.diagnostics(
                phase,script,2000,independent=True,observer_uart=True)
            self.assertLessEqual(sum(len(v.encode())+1 for v in args if v.startswith('type=11,'))+4096,65525)
        self.assertEqual(component_vm.receipt('aof'),b'6cf450c29bfd8870700f3d7da934f209cdd8065c1f3a94376d92850705eff691')
        self.assertEqual(component_vm.receipt('office'),b'e4b467e286947387dc462a5614d770464f6cda52a9fe0796d494106281267535')

    def test_requires_separate_offline_service_and_exact_frame(self):
        import guest_trial
        from unittest.mock import Mock, patch
        import component_vm
        script = ROOT/'qualification/integrity/component_guest.sh'
        sp.run(['bash', '-n', script], check=True)
        for phase,marker in guest_trial.COMPONENTS.items():
            expected = component_vm.receipt(phase.split('-')[0])
            for role,peer,fd,pin in [('services',None,None,expected), ('workplace',None,4,expected),
                                     ('services',object(),4,expected), ('services',None,4,None)]:
                with self.assertRaisesRegex(ValueError, 'isolated image descriptor'):
                    with guest_trial.boot(role, phase, script, peer, image_fd=fd, expected=pin):
                        self.fail('should not boot')
            proc, memory, wire = Mock(), Mock(), Mock()
            proc.poll.return_value = None
            memory.failure = None
            wire.recv.side_effect = [b'CUT-START\n' + marker + b' ' + b'a'*64, b'\n']
            with patch('builtins.print'), self.assertRaisesRegex(RuntimeError,'wrong component'):
                guest_trial.readback(wire, proc, memory, marker, 1, expected=expected)
            memory.check.assert_not_called()
            wire.sendall.assert_not_called()
            wire.recv.side_effect = [b'CUT-START\n' + marker + b' ' + expected, b'\n']
            with patch('builtins.print'):
                self.assertEqual(guest_trial.readback(wire, proc, memory, marker, 1, expected=expected), [expected])
            if marker.endswith(b'-ACK'):
                wire.sendall.assert_not_called()
            else:
                wire.sendall.assert_called_once_with(b'+')


@unittest.skipUnless(SERVER and CLI and os.geteuid() != 0, 'requires unprivileged Valkey server and CLI')
class AppendOnly(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir='/tmp')))
        self.sock = self.root/'test.sock'
        self.env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(self.root)}
        # Use only the guest persistence directives. Private test socket and
        # synthetic ACL, no guest credentials, TCP, cluster or replication.
        text = (ROOT/'image/guest/prepare-site.sh').read_text()
        section = text.split('install_input valkey.conf ', 1)[1].split('\nEOF\n', 1)[0]
        settings = [line for line in section.splitlines() if line.partition(' ')[0] in POLICY]
        self.assertCountEqual(settings, [f'{k} {v}' for k,v in POLICY.items()])
        self.config = self.root/'test.conf'
        self.config.write_text('\n'.join(settings) + '\nport 0\nunixsocketperm 700\nsave ""\n'
                               'user default reset on nopass ~fixture:* -@all +ping +config|get +set +get\n')

    def cli(self, *words):
        return sp.check_output([CLI, '--raw', '-s', self.sock, *words], cwd=self.root, env=self.env,
                               stderr=sp.DEVNULL, timeout=3, text=True).rstrip('\n')

    @contextmanager
    def server(self, directory, *, expect_refusal=False):
        self.sock.unlink(missing_ok=True)
        with sp.Popen([SERVER, self.config, '--dir', directory, '--unixsocket', self.sock],
                      cwd=self.root, env=self.env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL) as proc:
            try:
                if expect_refusal:
                    self.assertGreater(proc.wait(timeout=10), 0)
                else:
                    until = time.monotonic() + 10
                    while not self.sock.exists():
                        self.assertIsNone(proc.poll())
                        self.assertLess(time.monotonic(), until)
                        time.sleep(.02)
                    self.assertEqual(self.cli('PING'), 'PONG')
                    for key, value in POLICY.items():
                        self.assertEqual(self.cli('CONFIG', 'GET', key), key+'\n'+value)
                yield proc
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        self.assertEqual(proc.wait(timeout=5), 0)
                    except sp.TimeoutExpired:
                        proc.kill()
                        raise

    def test_acknowledged_writes_and_truncated_clone(self):
        source = self.root/'new'
        source.mkdir(mode=0o700)
        rows = [(f'fixture:{i}', 'record-'+str(i)) for i in range(64)]
        with self.server(source) as server:
            for key, value in rows:
                self.assertEqual(self.cli('SET', key, value), 'OK')
            server.kill()
            self.assertEqual(server.wait(timeout=5), -9)
        # The sole corruption target is a newly made copy of this synthetic
        # append log. Require that the original inode is not the one changed.
        clone = self.root/'damaged'
        shutil.copytree(source, clone)
        original, = (source/'appendonlydir').glob('*.incr.aof')
        target = clone/original.relative_to(source)
        self.assertFalse(target.samefile(original))
        self.assertGreater(target.stat().st_size, 100)
        with target.open('r+b') as log:
            log.truncate(target.stat().st_size - 5)
        with self.server(clone, expect_refusal=True):
            pass
        with self.server(source):
            for key, value in rows:
                self.assertEqual(self.cli('GET', key), value)
