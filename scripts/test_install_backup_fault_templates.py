import importlib.util
from pathlib import Path
import stat
import re
import textwrap
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('backup_templates',
    Path(__file__).with_name('install-backup-fault-templates.py'))
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)


class BackupFaultTemplateTest(unittest.TestCase):
    def test_two_exact_controller_pinned_disabled_templates_without_shell_or_timer(self):
        digest = 'a' * 64
        rendered = owner.render(digest, 1000)
        self.assertEqual(set(rendered), {'p0v3-backup-fault-' + digest + '@.service',
            'p0v3-backup-fault-alert-' + digest + '@.service'})
        guard = rendered['p0v3-backup-fault-' + digest + '@.service'].decode('ascii')
        alert = rendered['p0v3-backup-fault-alert-' + digest + '@.service'].decode('ascii')
        self.assertIn('OnFailure=p0v3-backup-fault-alert-' + digest + '@%i.service\n', guard)
        for body, command in ((guard, 'guard'), (alert, 'alert')):
            self.assertIn('User=1000\nUMask=0077\n', body)
            self.assertIn('TimeoutStartSec=120\nTimeoutStopSec=30\nKillMode=process\nRestart=no\n', body)
            self.assertIn('/runtime-supervision/releases/' + digest + '/bin/p0-v3-platform release backup-schedule-fault-' + command + '-instance %i\n', body)
            self.assertNotIn('EnvironmentFile=', body)
            self.assertNotIn('OnCalendar=', body)
            self.assertNotIn('WantedBy=', body)
            self.assertNotIn('ExecStart=/bin/sh', body)
        self.assertNotIn('OnFailure=', alert)
        for bad in ('a'*63, '../'+'a'*64, 'A'*64):
            with self.assertRaises(AssertionError): owner.render(bad, 1000)
        for bad in (0, 65535, '1000', True):
            with self.assertRaises(AssertionError): owner.render(digest, bad)

    def test_installer_templates_match_frozen_recovery_kotlin_renderer_exact_bytes(self):
        source = (Path(__file__).resolve().parents[1] / 'src/main/kotlin/net/datamancy/platform/QualificationBackupScheduleFault.kt').read_text()
        match = re.search(r'fun renderTemplate\(controllerSha256: String, userId: Int\).*?'
            r'fun service\(operation: String, onFailure: Boolean\) = """\n(.*?)\n\s*"""\.trimIndent\(\) \+ "\\n"',
            source, re.S)
        self.assertIsNotNone(match, 'Recovery source renderer changed; exact review required')
        template = textwrap.dedent(match.group(1)).strip('\n') + '\n'
        digest='a'*64; uid=1000
        pinned='/mnt/media/p0-v3/runtime-supervision/releases/' + digest + '/bin/p0-v3-platform'
        for name, binary in owner.render(digest,uid).items():
            failure=name.startswith('p0v3-backup-fault-' + digest)
            operation='backup-schedule-fault-guard-instance' if failure else 'backup-schedule-fault-alert-instance'
            expected=(template.replace('${if (onFailure) "OnFailure=${alertName}%i.service" else ""}',
                'OnFailure=p0v3-backup-fault-alert-' + digest + '@%i.service' if failure else '')
                .replace('$cli',pinned).replace('$operation',operation).replace('$userId',str(uid)))
            self.assertEqual(binary, expected.encode('ascii'))

    def test_absent_root_review_refuses_before_receipt_or_any_native_command(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipts = root / 'receipts'; receipts.mkdir(mode=0o700)
            with mock.patch.object(owner, 'original_controller', return_value=root), \
                 mock.patch.object(owner, 'reviewed_install_authority', side_effect=FileNotFoundError), \
                 mock.patch.object(owner.subprocess, 'run') as native:
                with self.assertRaises(FileNotFoundError):
                    owner.stage('a'*64, receipts=receipts, supervision=root)
                native.assert_not_called()
            self.assertEqual(list(receipts.iterdir()), [])

    def test_one_use_owned_record_create_new_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'intent.json'
            owner.save_new(destination, b'{"unit":"only"}')
            self.assertEqual(destination.read_bytes(), b'{"unit":"only"}')
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError): owner.save_new(destination, b'{"different":true}')
            self.assertEqual(destination.read_bytes(), b'{"unit":"only"}')


if __name__ == '__main__':
    unittest.main()
