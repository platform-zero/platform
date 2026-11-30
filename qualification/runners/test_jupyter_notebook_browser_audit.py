"""Offline controls only: no browser, Hub, credentials or kernel. No result artifacts."""
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


entry = runpy.run_path(str(Path(__file__).with_name('jupyter-notebook-browser.py')))
hub = entry['_hub']
NAME = 'p0v3-' + 'a' * 24 + '.ipynb'


class NotebookContract(unittest.TestCase):
    def test_only_managed_notebook_workflow_may_delegate(self):
        invocation = {'serviceId': 'jupyter-notebook', 'journey': 'workflow'}
        request = {'invocation': invocation, 'context': {'managedHub': True}}
        with patch.object(hub, 'execute', return_value='delegated') as delegate:
            self.assertEqual(entry['execute'](request), 'delegated')
            delegate.assert_called_once_with(request, None)
            delegate.reset_mock()
            for bad in ({**request, 'context': {}}, {**request, 'context': {'managedHub': 'true'}},
                        {**request, 'invocation': {**invocation, 'journey': 'startup'}},
                        {**request, 'invocation': {**invocation, 'serviceId': 'jupyterhub'}}):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    entry['execute'](bad)
            delegate.assert_not_called()


class GateHandoff(unittest.TestCase):
    def setUp(self):
        # Simulate only the v2 Case record reader. Nothing is published or accepted
        # as a receipt, and no file is opened.
        sha = hub._a08.sha
        key = 'jupyterhub--workflow--web--browser'
        intent_pin, site, witness = (sha(b) for b in [b'case', b'site', b'ui'])
        case_id = '00000000-0000-4000-8000-000000000001'
        original = hub._a08.encoded(dict(notebookName=NAME, rawSha256=sha(b'doc'), cellId='original-cell',
            sourceCode='print(sum(range(11)))', output='55', executionCount=1,
            owner='alice', otherUser='bob', deniedUser='outsider'))
        intent = hub._a08.encoded(dict(phase='first-use', invocationId=case_id, caseIntentSha256=intent_pin))
        install = hub._a08.encoded(dict(schemaVersion=1, case=key, phase='INSTALL', invocationId=case_id,
            siteOracleSha256=site, phaseIntentSha256=sha(intent), originalHubNotebookOracleSha256=sha(original),
            strictUiWitnessSha256=witness, assertions={'browser-workflow': True, 'browser-authorization-denial': True}))
        self.files = {'hub-notebook-oracle.json': original, 'first-use-intent.json': intent, 'install-result.json': install}
        self.case = SimpleNamespace(id=case_id, original=site, binding={'case': key}, index=1, pending=None,
            root=Path('/not-opened'), records={k: sha(v) for k, v in self.files.items()},
            witnesses={witness}, unchanged=Mock())
        self.case.records['case-intent.json'] = intent_pin
        self.kw = dict(phase='install', original_pin=None, hub_install_pin=sha(install), site_pin=site)

    def bound(self):
        with patch.object(hub._a08, 'private', side_effect=lambda p, n: self.files[p.name]):
            return entry['appliance_readback_inputs'](self.case, **self.kw)

    def test_original_bytes_pass_unchanged_to_all_phases(self):
        for phase in ('install', 'reboot', 'restore'):
            self.kw.update(phase=phase, original_pin=self.kw['hub_install_pin'] if phase != 'install' else None)
            inputs = self.bound()
            self.assertEqual(inputs['hubInstall'], self.files['install-result.json'])
            self.assertEqual(inputs['oracleBytes'], self.files['hub-notebook-oracle.json'])
        self.assertEqual(self.case.unchanged.call_count, 3)

    def test_reject_unlinked_subject_observation_or_different_file(self):
        self.case.witnesses.clear()
        with self.assertRaisesRegex(ValueError, 'Unlinked'): self.bound()
        self.files['hub-notebook-oracle.json'] += b'\n'
        with self.assertRaisesRegex(ValueError, 'record changed'): self.bound()

    def test_reject_pending_or_wrong_recovery_source_before_read(self):
        self.case.pending = 'unfinished'
        with self.assertRaises(ValueError): self.bound()
        self.case.pending = None
        self.kw.update(phase='restore', original_pin='a' * 64)
        with self.assertRaises(ValueError): self.bound()
        self.case.unchanged.assert_not_called()


class ServedDocument(unittest.TestCase):
    def open_snapshot(self, active_name):
        # Synthetic Lab with two files in its sidebar but just one open notebook.
        # No goto is issued outside this mock. Both notebooks display 55.
        tree = hub.ORIGIN + 'user/alice/lab/tree/'
        page = Mock(spec_set=['goto', 'locator', 'url'])
        page.url = tree + active_name
        notebook, outputs, body = Mock(), Mock(), Mock()
        page.locator.side_effect = {'.jp-Notebook': notebook,
                                    '.jp-OutputArea-output': outputs, 'body': body}.__getitem__
        body.inner_text.return_value = f'Files\n{NAME}\nother.ipynb\n{active_name}\n55'
        hub.open_original(page, NAME)
        page.goto.assert_called_once_with(tree + NAME, wait_until='domcontentloaded', timeout=90000)
        outputs.get_by_text.assert_called_once_with('55', exact=True)

    def test_open_named_document(self):
        self.open_snapshot(NAME)

    @unittest.expectedFailure  # Shared open_original accepts a sidebar filename.
    def test_reject_another_served_document(self):
        with self.assertRaises(ValueError):
            self.open_snapshot('other.ipynb')


class RetainedCell(unittest.TestCase):
    def read_saved(self, output):
        # The digest is deliberately correct even in the negative control: a
        # faithfully retained file is not proof that its original output was 55.
        cell = {'id': 'original-cell', 'cell_type': 'code', 'execution_count': 1,
                'source': ['print(sum(range(11)))'], 'outputs': [output]}
        raw = json.dumps({'nbformat': 4, 'nbformat_minor': 5, 'metadata': {},
                          'cells': [dict(cell, metadata={})]}).encode()
        oracle = {'cellId': cell['id'], 'executionCount': 1, 'sourceCode': cell['source'][0],
                  'notebookName': NAME, 'output': '55', 'rawSha256': hub._a08.sha(raw),
                  'owner': 'alice', 'otherUser': 'bob', 'deniedUser': 'outsider'}
        hub.validate(oracle)
        with TemporaryDirectory() as home:
            work = Path(home) / 'work'
            work.mkdir(mode=0o700)
            (work / NAME).write_bytes(raw)
            observed = hub.native_file({'aliceHomeReadOnlyPath': home}, oracle)
            self.assertEqual(hub._a08.sha(observed), oracle['rawSha256'])

    def test_exact_saved_stdout(self):
        self.read_saved({'output_type': 'stream', 'name': 'stdout', 'text': ['55\n']})

    @unittest.expectedFailure  # Shared native_file accepts a substring in stderr.
    def test_reject_wrong_saved_output_even_with_matching_hash(self):
        with self.assertRaises(ValueError):
            self.read_saved({'output_type': 'stream', 'name': 'stderr', 'text': ['155\n']})


if __name__ == '__main__':
    unittest.main()
