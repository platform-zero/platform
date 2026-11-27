"""A08 pure source regression contracts; authoring only, NEVER run in this source-only phase."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location('a08_collaboration', Path(__file__).with_name('a08_collaboration.py'))
_a08 = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_a08)


class CollaborationSourceTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='a08-unit-')
        self.root = Path(self.directory.name)
        self.root.chmod(0o700)

    def tearDown(self):
        self.directory.cleanup()

    def private(self, name, content):
        path = self.root / name
        path.write_bytes(content)
        path.chmod(0o600)
        return str(path)

    def request(self, original_bytes=b'{"z":1,"a":2}\n', process_ids=('seafile-users-init', 'seafile-schema-init')):
        original = json.loads(original_bytes)
        original_file = self.private('source-oracle.json', original_bytes)
        receipt = {'schemaVersion': 1, 'serviceId': 'seafile', 'variant': 'API34',
                   'sourceGeneration': 'q-012345abcdef', 'targetGeneration': 'q-123456abcdef',
                   'snapshotId': 'snapshot-1234', 'nativeInitializerResults': {
                       name: 'absent-from-restored-process-graph' for name in process_ids},
                   'sourceOracleSha256': _a08.sha(original_bytes)}
        for field in _a08.DIGESTS - {'sourceOracleSha256'}:
            receipt[field] = 'a' * 64
        receipt_bytes = _a08.encoded(receipt)
        receipt_file = self.private('startup-receipt.json', receipt_bytes)
        return {'invocation': {'serviceId': 'seafile', 'variant': 'API34',
                               'binding': {'phase': 'RESTORE', 'generationId': 'q-123456abcdef'}},
                'sourceOracle': original,
                'context': {'sourceOracleFile': original_file,
                            'sourceOracleFileSha256': _a08.sha(original_bytes),
                            'restoreStartupReceiptFile': receipt_file,
                            'restoreStartupReceiptSha256': _a08.sha(receipt_bytes),
                            'effectiveCredentialRevisionHeadSha256': 'a' * 64}}, receipt

    def test_original_raw_bytes_survive_without_json_canonicalization(self):
        request, receipt = self.request()
        self.assertNotEqual(_a08.original_sha(request['sourceOracle']), receipt['sourceOracleSha256'])
        self.assertEqual(_a08.startup(request, request['sourceOracle'],
            {'seafile-schema-init', 'seafile-users-init'}), receipt)

    def test_tamper_legacy_bytes_and_missing_graph_proof_fail_closed(self):
        request, _ = self.request()
        request['sourceOracle']['a'] = 3
        with self.assertRaises(_a08.A08Refused):
            _a08.startup(request, request['sourceOracle'], {'seafile-schema-init', 'seafile-users-init'})
        request, _ = self.request()
        with self.assertRaises(_a08.A08Refused):
            _a08.startup(request, request['sourceOracle'],
                {'seafile-schema-init', 'seafile-users-init', 'foreign-init'})
        request, _ = self.request()
        request['context']['effectiveCredentialRevisionHeadSha256'] = 'b' * 64
        with self.assertRaises(_a08.A08Refused):
            _a08.startup(request, request['sourceOracle'], {'seafile-schema-init', 'seafile-users-init'})
        request, _ = self.request()
        request['context']['sourceOracleFileSha256'] = 'f' * 64
        with self.assertRaises(_a08.A08Refused):
            _a08.startup(request, request['sourceOracle'], {'seafile-schema-init', 'seafile-users-init'})

    def test_private_inputs_refuse_symlink_mode_duplicate_and_oversize(self):
        path = Path(self.private('protected.json', b'{"a":1}\n'))
        link = self.root / 'link.json'; link.symlink_to(path)
        with self.assertRaises(OSError):
            _a08.private(str(link))
        path.chmod(0o644)
        with self.assertRaises(_a08.A08Refused):
            _a08.private(str(path))
        path.chmod(0o600); path.write_bytes(b'{"a":1,"a":2}\n')
        with self.assertRaises(_a08.A08Refused):
            _a08.read_json(str(path))
        path.write_bytes(b'x' * 4096)
        with self.assertRaises(_a08.A08Refused):
            _a08.private(str(path), 1024)

    def test_browser_original_hostname_bridge_only_private_and_pinned(self):
        executable = self.private('chromium-fixture', b'not executable; pin bytes only')
        context = {'browserExecutable': executable, 'browserSha256': _a08.sha(Path(executable).read_bytes()),
                   'bridge': {'originalHost': 'files.datamancy.net', 'port': 443,
                              'address': '10.13.12.11', 'isolationProofSha256': 'd' * 64},
                   'targetIsolationProofSha256': 'd' * 64}
        binary, args = _a08.browser_args(context, 'https://files.datamancy.net/', 'RESTORE')
        self.assertEqual(binary, executable)
        self.assertEqual(args[-1], '--host-resolver-rules=MAP files.datamancy.net 10.13.12.11, EXCLUDE localhost')
        context['bridge']['address'] = '8.8.8.8'
        with self.assertRaises(_a08.A08Refused):
            _a08.browser_args(context, 'https://files.datamancy.net/', 'RESTORE')
        context['bridge']['address'] = '10.13.12.11'; context['bridge']['originalHost'] = 'work.datamancy.net'
        with self.assertRaises(_a08.A08Refused):
            _a08.browser_args(context, 'https://files.datamancy.net/', 'RESTORE')
        with self.assertRaises(_a08.A08Refused):
            _a08.browser_args(context, 'https://files.datamancy.net/', 'INSTALL')

    def test_artifacts_are_exclusive_and_protected(self):
        self.assertEqual(_a08.artifact(self.root, 'original.json', b'original bytes\n'),
                         _a08.sha(b'original bytes\n'))
        self.assertEqual(stat.S_IMODE((self.root / 'original.json').stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            _a08.artifact(self.root, 'original.json', b'possible replay')
        with self.assertRaises(_a08.A08Refused):
            _a08.artifact(self.root, '../escape', b'foreign')


if __name__ == '__main__':
    unittest.main()
