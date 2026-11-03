"""Unit-only recovery adapter checks. All subprocesses are mocked; no timers or services run."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('d04_backup_adapter', Path(__file__).resolve().parents[1] / 'runners/backup-restore-native.py')
ADAPTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADAPTER)


class RecoveryAdapterTest(unittest.TestCase):
    def weekly(self):
        return {'operation': 'cap-111111111111', 'target': 'q-222222222222', 'targetBundleSha256': 'b' * 64,
                'snapshot': {'generation': 'q-111111111111', 'bundleSha256': 'a' * 64, 'id': 'cap-111111111111', 'snapshotId': 'c' * 32},
                'sourceResumed': True, 'requiredAssertions': ['fixture:readback'],
                'functional': {'operation': 'cap-111111111111', 'target': 'q-222222222222', 'targetBundleSha256': 'b' * 64,
                               'snapshotId': 'c' * 32, 'assertions': ['fixture:readback'], 'passed': True},
                'targetIsolation': {'passed': True, 'failureType': None, 'action': 'isolate', 'bundleSha256': 'b' * 64,
                                    'fences': {'q-222222222222-core': 'fence'}}}

    def test_functional_evidence_requires_exact_snapshot_assertions_and_isolation(self):
        baseline = self.weekly()
        ADAPTER.checked_weekly(baseline, 'q-111111111111', 'a' * 64)
        for key in ('snapshot', 'assertions', 'target', 'resume', 'isolation'):
            value = copy.deepcopy(baseline)
            if key == 'snapshot': value['functional']['snapshotId'] = 'other'
            if key == 'assertions': value['functional']['assertions'] = []
            if key == 'target': value['functional']['target'] = 'q-111111111111'
            if key == 'resume': value['sourceResumed'] = False
            if key == 'isolation': value['targetIsolation']['passed'] = False
            with self.subTest(key=key), self.assertRaises(ValueError):
                ADAPTER.checked_weekly(value, 'q-111111111111', 'a' * 64)

    def test_live_isolation_and_source_resume_are_not_inferred_from_result(self):
        source = {'id': 'q-111111111111', 'bundleSha256': 'a' * 64,
                  'members': [{'name': 'q-111111111111-core', 'maintenanceId': None, 'statuses': [{'state': 'running', 'exitCode': 0}]}]}
        target = {'id': 'q-222222222222', 'bundleSha256': 'b' * 64,
                  'members': [{'name': 'q-222222222222-core', 'maintenanceId': 'fence', 'statuses': [{'state': 'exited', 'exitCode': 0}]}]}
        ADAPTER.verify_live_audit(source, target, self.weekly())
        for value in ('running', 'paused', 'created', 'unknown'):
            changed = copy.deepcopy(target); changed['members'][0]['statuses'][0]['state'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                ADAPTER.verify_live_audit(source, changed, self.weekly())
        source['members'][0]['maintenanceId'] = 'retained'
        with self.assertRaises(ValueError): ADAPTER.verify_live_audit(source, target, self.weekly())

    def test_runner_records_intent_before_mocked_process_and_preserves_unknown_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = ADAPTER.Runner(Path(tmp), 30)
            def subprocess_result(*args, **kwargs):
                self.assertTrue((Path(tmp) / 'command-0001-intent.json').exists())
                self.assertNotIn('HOME', kwargs['env'])
                return subprocess.CompletedProcess(args[0], 0, b'native-result', b'')
            with mock.patch.object(ADAPTER.subprocess, 'run', side_effect=subprocess_result):
                self.assertEqual('native-result', runner.call(['unit-only-command']))
            with mock.patch.object(ADAPTER.subprocess, 'run', side_effect=subprocess.TimeoutExpired('unit', 1)):
                with self.assertRaises(subprocess.TimeoutExpired): runner.call(['unit-only-command'])
            self.assertTrue((Path(tmp) / 'command-0002-intent.json').exists())
            self.assertFalse((Path(tmp) / 'command-0002-result.json').exists())

    def test_wrong_scope_fails_before_any_command(self):
        request = {'schemaVersion': 1, 'invocation': {'serviceId': 'other', 'surface': 'native', 'binding': {}}, 'context': {}}
        runner = mock.Mock()
        with self.assertRaises(ValueError): ADAPTER.exercise(request, runner)
        runner.call.assert_not_called()

    def test_private_file_refuses_links_and_reused_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); path = root / 'record.json'
            ADAPTER.write(path, {'value': 'synthetic'})
            self.assertEqual({'value': 'synthetic'}, json.loads(ADAPTER.private(path)))
            with self.assertRaises(FileExistsError): ADAPTER.write(path, {})
            link = root / 'link'; link.symlink_to(path)
            with self.assertRaises(ValueError): ADAPTER.private(link)
            os.chmod(path, 0o644)
            with self.assertRaises(ValueError): ADAPTER.private(path)


if __name__ == '__main__':
    unittest.main()
