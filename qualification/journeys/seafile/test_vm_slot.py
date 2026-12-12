#!/usr/bin/env python3
"""Host-only checks for the disposable VM concurrency guard."""
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from vm import observe_boot, stop_vm, vm_slot


class VmSlotTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(Path, 'home', return_value=self.home))

    def test_two_receipts_can_run_without_admitting_a_third_guest(self):
        with vm_slot(timeout=0), vm_slot(timeout=0):
            with self.assertRaisesRegex(RuntimeError, 'disposable VM slots are busy'):
                with vm_slot(timeout=0):
                    self.fail('third guest admitted')
        with vm_slot(timeout=0), vm_slot(timeout=0):
            pass

    def test_console_retains_only_bounded_boot_categories(self):
        chunks = (b'a' * 4089 + b'Linux v' + b'ersion 6.12\nnot-a-credential\np0-cold-observe.service\n'
                  b'Stopping p0v3-vm-sidekiq.service\nUnmounted var-lib-p0.mount\n')
        categories = set()
        observe_boot(io.BytesIO(chunks), categories)
        self.assertEqual(categories, {'linux', 'observer-unit', 'stopping-sidekiq', 'site-unmounted'})

    def test_clean_teardown_requires_acknowledged_powerdown_and_zero_exit(self):
        proc = Mock()
        proc.poll.return_value = None
        proc.wait.return_value = 0
        with patch('vm.powerdown') as powerdown:
            self.assertIsNone(stop_vm(proc, 'private.sock'))
            powerdown.assert_called_once()
        proc.wait.assert_called_once_with(timeout=120)
        proc.kill.assert_not_called()
        proc.poll.return_value = 0
        with patch('vm.powerdown') as powerdown:
            self.assertEqual(stop_vm(proc, 'private.sock'), 'premature exit')
            powerdown.assert_not_called()

    def test_forced_cleanup_is_not_a_clean_teardown(self):
        proc = Mock()
        proc.poll.return_value = None
        proc.wait.side_effect = [subprocess.TimeoutExpired('guest', 260), -9]
        with patch('vm.powerdown'):
            self.assertEqual(stop_vm(proc, 'private.sock', timeout=260), 'ACPI shutdown timed out')
        self.assertEqual(proc.wait.call_args_list[0].kwargs, {'timeout': 260})
        proc.kill.assert_called_once()

    def test_refuses_symlink_in_private_state(self):
        with vm_slot(timeout=0):
            pass
        slot = self.home / '.local/state/p0-qualification/journey-vm-0.lock'
        slot.unlink()
        slot.symlink_to('not-a-lock')
        with self.assertRaises(OSError):
            with vm_slot(timeout=0):
                self.fail('linked slot admitted')


if __name__ == '__main__':
    unittest.main()
