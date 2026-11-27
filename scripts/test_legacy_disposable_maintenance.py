import hashlib
import json
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
import tempfile
import unittest
from unittest.mock import patch

from disposable_test_run import CleanupBlocked, Enrollment, Workspace, _save
from legacy_disposable_maintenance import LegacyMaintenanceClient


class LegacyMaintenanceClientTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name).resolve() / 'workspace'
        self.workspace.mkdir(mode=0o700)
        self.client = LegacyMaintenanceClient('/not-executed/p0-v3-platform')
        self.name = 'q-aaaaaaaaaaaa'
        self.enrollment = Enrollment(self.workspace / self.name, self.name, 'c' * 64)
        self.enrollment.directory.mkdir(mode=0o700)

    def reply(self, **overrides):
        value = {'schemaVersion': 1, 'status': 'BLOCKED', 'workspace': str(self.workspace),
                 'reason': 'no-authorized-legacy-disposable-reclaimer', 'generation': None,
                 'enrollmentSha256': None, 'requestSha256': None} | overrides
        return CompletedProcess([], 0, json.dumps(value).encode(), b'')

    @patch('legacy_disposable_maintenance.subprocess.run')
    def test_preflight_uses_only_fixed_no_effect_command(self, run):
        run.return_value = self.reply()
        with self.assertRaisesRegex(CleanupBlocked, '^no-authorized-legacy-disposable-reclaimer$'):
            self.client.preflight(self.workspace)
        argv = run.call_args.args[0]
        self.assertEqual(argv, ['/not-executed/p0-v3-platform', 'release', 'legacy-disposable-maintenance',
                                'check', str(self.workspace)])
        self.assertEqual(run.call_args.kwargs['timeout'], 20)

    @patch('legacy_disposable_maintenance.subprocess.run')
    def test_done_request_digest_and_scope_must_match(self, run):
        digest = _save(self.enrollment.retirement_request, {'scope': 'fixture'})
        fields = {'generation': self.name, 'enrollmentSha256': self.enrollment.sha256}
        run.return_value = self.reply(requestSha256='a' * 64, **fields)
        with self.assertRaisesRegex(CleanupBlocked, '^unbound-legacy-retirement-request$'):
            self.client.reconcile(self.enrollment, 'FAIL')
        run.return_value = self.reply(requestSha256=digest, **fields)
        observed = self.client.reconcile(self.enrollment, 'FAIL')
        self.assertIsNone(observed.clearance_sha256)
        self.assertEqual(observed.enrollment_sha256, self.enrollment.sha256)
        self.assertEqual(run.call_args.args[0][-3:], [self.name, self.enrollment.sha256, 'FAIL'])

    @patch('legacy_disposable_maintenance.subprocess.run')
    def test_reconcile_waits_for_controller_without_a_client_kill_or_retry(self, run):
        run.return_value = CompletedProcess([], -9, b'', b'')
        with self.assertRaisesRegex(CleanupBlocked, '^legacy-maintenance-reconcile-result-unconfirmed$'):
            self.client.reconcile(self.enrollment, 'ABANDONED')
        run.assert_called_once()
        self.assertNotIn('timeout', run.call_args.kwargs)

    @patch('legacy_disposable_maintenance.subprocess.run')
    def test_clearance_requires_durable_bound_receipt_not_stdout(self, run):
        digest = _save(self.enrollment.retirement_request, {'scope': 'fixture'})
        raw = json.dumps({'schemaVersion': 1, 'generation': self.name, 'enrollmentSha256': self.enrollment.sha256,
                          'planSha256': 'a' * 64, 'batches': ['b' * 64], 'disposableAbsent': []}).encode()
        clearance = hashlib.sha256(raw).hexdigest()
        run.return_value = CompletedProcess([], 0, json.dumps({'schemaVersion': 1, 'status': 'CLEARED',
            'workspace': str(self.workspace), 'generation': self.name, 'enrollmentSha256': self.enrollment.sha256,
            'requestSha256': digest, 'clearanceSha256': clearance}).encode(), b'')
        with self.assertRaisesRegex(CleanupBlocked, '^legacy-cleanup-clearance-unavailable$'):
            self.client.reconcile(self.enrollment, 'FAIL')
        path = self.enrollment.directory / 'legacy-cleanup-clearance.json'
        path.touch(mode=0o600)
        path.write_bytes(raw)
        self.assertEqual(clearance, self.client.reconcile(self.enrollment, 'FAIL').clearance_sha256)
        path.write_bytes(raw + b' ')
        with self.assertRaisesRegex(CleanupBlocked, '^changed-legacy-cleanup-clearance$'):
            self.client.reconcile(self.enrollment, 'FAIL')

    @patch('legacy_disposable_maintenance.subprocess.run')
    def test_success_output_cannot_grant_admission(self, run):
        run.return_value = self.reply(status='CLEARED')
        with self.assertRaisesRegex(CleanupBlocked, '^invalid-legacy-maintenance-response$'):
            self.client.preflight(self.workspace)
        run.return_value = self.reply(workspace='/other-scope')
        with self.assertRaisesRegex(CleanupBlocked, '^invalid-legacy-maintenance-response$'):
            self.client.preflight(self.workspace)

    @patch('legacy_disposable_maintenance.subprocess.run')
    def test_unavailable_dispatch_blocks_before_enrollment(self, run):
        run.side_effect = TimeoutExpired([], 20)
        fresh = self.workspace.parent / 'fresh'
        with self.assertRaisesRegex(CleanupBlocked, '^legacy-maintenance-controller-unavailable$'):
            with Workspace.held(fresh, self.client):
                self.fail('an unavailable maintenance controller cannot admit a run')
        self.assertEqual({p.name for p in fresh.iterdir()}, {'workspace.lock'})


if __name__ == '__main__':
    unittest.main()
