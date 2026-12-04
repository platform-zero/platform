"""Source-only regressions for original A10 client and retained uncertain effects.

These tests are intentionally NOT executed in this implementation run.
"""
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
from unittest import TestCase
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / 'runners' / 'mail_social_qualified.py'
spec = importlib.util.spec_from_file_location('mail_social_qualified_tests', MODULE)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class MailSocialSourceTest(TestCase):
    def test_private_legacy_oracle_rejects_world_reader_symlink_and_link_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            oracle = root / 'original.json'; oracle.write_bytes(b'original')
            oracle.chmod(0o600)
            self.assertEqual(helper.private(oracle), b'original')
            oracle.chmod(0o644)
            with self.assertRaises(ValueError):
                helper.private(oracle)
            oracle.chmod(0o600)
            link = root / 'link.json'; link.symlink_to(oracle)
            with self.assertRaises(ValueError):
                helper.private(link)
            alias = root / 'alias.json'; os.link(oracle, alias)
            with self.assertRaises(ValueError):
                helper.private(oracle)

    def test_missing_or_caller_boolean_qclient_gate_never_admits_native_case(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            request = {'artifactDirectory': str(root),
                'invocation': {'invocationId': 'case-' + 'a' * 36,
                               'binding': {'generationId': 'q-' + 'b' * 12}},
                'context': {'qualificationClientNativeFile': str(
                    Path('/mnt/media/p0-v3/release-generations') / ('q-' + 'b' * 12) /
                    'qualification-client' / ('case-' + 'a' * 36) / 'native.json')}}
            with self.assertRaises(FileNotFoundError):
                helper.client_gate(request, {'clientContainerId': 'c' * 64, 'clientPid': 123,
                    'caddyIp': '10.2.0.4', 'passed': True})
            forged = root / 'qualification-client-gate.json'
            forged.write_text('{"passed":true}')
            forged.chmod(0o600)
            with self.assertRaises(FileNotFoundError):
                helper.client_gate(request, {'clientContainerId': 'c' * 64, 'clientPid': 123,
                    'caddyIp': '10.2.0.4'})

    def test_uncertain_lost_ack_retains_intent_and_refuses_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            intent = root / 'source-status-intent.json'
            original_sha = helper.save(intent, {'source': 'original', 'phase': 'INSTALL'})
            with self.assertRaises(FileExistsError):
                helper.save(intent, {'source': 'replacement', 'phase': 'INSTALL'})
            self.assertEqual(helper.digest(helper.private(intent)), original_sha)
            self.assertEqual(json.loads(intent.read_text())['source'], 'original')

    def test_tool_requires_actual_pinned_bytes_not_callback_reported_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            binary = root / 'installed'; binary.write_bytes(b'original tool')
            record = {'path': str(binary), 'sha256': helper.digest(b'original tool')}
            self.assertEqual(helper.tool(record), str(binary))
            binary.write_bytes(b'foreign tool')
            with self.assertRaises(ValueError):
                helper.tool(record)
