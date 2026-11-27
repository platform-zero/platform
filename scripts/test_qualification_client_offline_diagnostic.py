"""Offline only: no KVM, Podman, sockets, network or ADB execution."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location('diagnostic', Path(__file__).resolve().parents[1] /
    'src/main/resources/runtime/qualification-client-offline-diagnostic.py')
diag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)


class OfflineBootDriver(unittest.TestCase):
    def test_fixed_arguments_use_acceleration_and_restricted_radio_wifi(self):
        argv = diag.emulator_argv('p0v3-api34')
        self.assertEqual(argv[argv.index('-accel') + 1], 'on')
        self.assertEqual(argv[argv.index('-network-user-mode-options') + 1], 'restrict=on,ipv6=off')
        self.assertEqual(argv[argv.index('-wifi-user-mode-options') + 1], 'restrict=on,ipv6=off')
        self.assertEqual(argv[argv.index('-feature') + 1], 'VirtioVsockPipe')
        self.assertTrue({'-no-window', '-no-snapshot', '-wipe-data'} <= set(argv))
        self.assertFalse({'-writable-system', '-net-tap', '-wifi-tap', '-http-proxy'} & set(argv))

    @patch.object(diag.socket, 'socket')
    @patch.object(diag.ctypes, 'CDLL')
    def test_host_vsock_filter_fails_closed_on_install_or_probe(self, libc, socket):
        libc.return_value.prctl.return_value = 1
        with self.assertRaisesRegex(RuntimeError, 'failed to install'):
            diag.deny_host_vsock()
        socket.assert_not_called()
        libc.return_value.prctl.return_value = 0
        with self.assertRaisesRegex(RuntimeError, 'unexpectedly available'):
            diag.deny_host_vsock()
        socket.side_effect = [OSError(diag.errno.EPERM, 'blocked'), socket.return_value]
        self.assertTrue(diag.deny_host_vsock())

    @patch.object(diag.subprocess, 'run')
    def test_preflight_needs_pinned_network_capability_and_real_version_contract(self, run):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'engine'
            features = Path(directory) / 'advancedFeatures.ini'
            features.write_text('VirtioVsockPipe = on\n')
            with patch.object(diag, 'ENGINE', file), patch.object(diag, 'FEATURES', features):
                file.write_bytes(b'network_user_mode_options\x00wifi_user_mode_options\x00net=%s,restrict=%s')
                run.return_value = diag.subprocess.CompletedProcess([], 0, 'Android emulator version 37.2.0', '')
                diag.verify_emulator_version({})
                run.return_value.returncode = 1
                with self.assertRaisesRegex(RuntimeError, 'version did not run'):
                    diag.verify_emulator_version({})
                file.write_bytes(b'fake')
                with self.assertRaisesRegex(RuntimeError, 'lacks the boot-only networking controls'):
                    diag.verify_emulator_version({})

    @patch.object(diag.socket, 'if_nameindex', return_value=[(1,'lo'), (2,'eth0')])
    @patch.object(diag.os, 'readlink', return_value='net:[456]')
    def test_fake_network_refuses_before_start(self, _link, _ifaces):
        with self.assertRaisesRegex(RuntimeError, 'not loopback-only'):
            diag.isolation('net:[123]')
        with self.assertRaisesRegex(RuntimeError, 'not loopback-only'):
            diag.isolation('net:[456]')

    def drive_boot(self, wrong_avd=False):
        with tempfile.TemporaryDirectory() as directory:
            shell = MagicMock()
            server, guest = MagicMock(), MagicMock()
            server.pid, guest.pid = 9999981, 9999982
            server.poll.return_value = guest.poll.return_value = None
            guest.wait.return_value = 0
            state = 'initial'
            def simulate(argv, env, seconds):
                nonlocal state
                args = argv[3:]
                if args == ['devices']:
                    return 'List of devices attached' + ('\nemulator-5564\tdevice' if state == 'boot' else '')
                self.assertEqual(args[0:2], ['-s', 'emulator-5564'])
                if args[2:] == ['emu', 'kill']:
                    state = 'done'
                    return 'OK'
                result = {'sys.boot_completed':'1', 'ro.build.version.sdk':'34', 'ro.kernel.qemu':'1',
                          'ro.boot.qemu.avd_name':'foreign' if wrong_avd else 'p0v3-api34'}[args[-1]]
                state = 'boot'
                return result
            with (patch.object(diag, 'SCRATCH', Path(directory)),
                    patch.object(diag, 'perform', side_effect=simulate),
                    patch.object(diag.subprocess, 'Popen', side_effect=(server, guest)) as native,
                    patch.object(diag, 'owned_engine', return_value=(9999999, guest.pid)) as owned,
                    patch.object(diag, 'stop') as stopped,
                    patch.object(diag.socket, 'socket') as listener):
                listener.return_value.__enter__.return_value.connect_ex.return_value = 0
                if wrong_avd:
                    with self.assertRaisesRegex(RuntimeError, 'differs from owned slot'):
                        diag.boot('34', shell, {}, 'net:[456]')
                    owned.assert_not_called()
                else:
                    proof = diag.boot('34', shell, {}, 'net:[456]')
                    self.assertEqual((proof['sdk'], proof['serial'], proof['bootCompleted']), ('34', 'emulator-5564', '1'))
                    self.assertTrue(proof['engineAbsent'] and proof['transportAbsent'])
                    owned.assert_called_once_with(guest, 'net:[456]')
                self.assertEqual(native.call_count, 2)
                shell.stage_official_avds.assert_called_once_with('34', ('p0v3-api34',))
                self.assertEqual([c.args for c in stopped.call_args_list], [(guest,), (server,)])

    def test_positive_complete_control_flow(self):
        self.drive_boot()

    def test_wrong_actual_avd_fails_without_result_and_fences_both_children(self):
        self.drive_boot(wrong_avd=True)


if __name__ == '__main__':
    unittest.main()
