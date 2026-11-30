"""Element adapter controls. Synthetic inputs in memory; no launcher or product access."""
import importlib.util
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('element_browser', HERE / 'element-browser.py')
adapter = importlib.util.module_from_spec(spec)
with patch.object(sys, 'path', [str(HERE), *sys.path]):
    spec.loader.exec_module(adapter)


class ElementBrowser(unittest.TestCase):
    def setUp(self):
        self.source = {'credentialCustodySha256': '0' * 64, 'ownerRecoveryKeySha256': '1' * 64,
                       'readerRecoveryKeySha256': '2' * 64, 'feature': {
                           'sender': '@owner:matrix.datamancy.net', 'algorithm': 'm.megolm.v1.aes-sha2',
                           'room': '!shared', 'forbiddenRoomId': '!private',
                           'event': '$owner-post', 'forbiddenEventId': '$reader-post'}}
        self.request = {'invocation': {'serviceId': 'element', 'surface': 'WEB', 'variant': 'BROWSER',
                                       'journey': 'workflow', 'binding': {'phase': 'RESTORE'}},
                        'context': {'executionMode': 'QCLIENT_RUNNER', 'canonicalRecipe': 'canonical-shared-core-v3'},
                        'url': 'https://chat.datamancy.net/', 'sourceOracle': self.source}
        delegate = patch.object(adapter, 'canonical_execute')
        self.addCleanup(delegate.stop)
        self.delegate = delegate.start()

    def test_bound_restore_reaches_only_stub(self):
        adapter.execute(self.request, None)
        self.delegate.assert_called_once_with(self.request, None)

    def test_foreign_sender_or_reused_room_or_event_is_not_original_evidence(self):
        for key, value in [('sender', '@reader:matrix.datamancy.net'), ('forbiddenRoomId', '!shared'),
                           ('forbiddenEventId', '$owner-post')]:
            with self.subTest(key=key), patch.dict(self.source['feature'], {key: value}):
                with self.assertRaises(ValueError):
                    adapter.execute(self.request, None)
        self.delegate.assert_not_called()

    def test_shared_recovery_commitment_is_not_two_actors(self):
        self.source['readerRecoveryKeySha256'] = self.source['ownerRecoveryKeySha256']
        with self.assertRaises(ValueError):
            adapter.execute(self.request, None)
        self.delegate.assert_not_called()

    def test_wrong_entry_or_authority_rejected_before_custody(self):
        for section, key, value in [('invocation', 'surface', 'HEADLESS'), ('invocation', 'serviceId', 'synapse'),
                                    ('context', 'executionMode', 'HOST_NATIVE'), ('context', 'canonicalRecipe', 'other')]:
            with self.subTest(key=key), patch.dict(self.request[section], {key: value}):
                with self.assertRaises(ValueError):
                    adapter.execute(self.request, None)
        self.delegate.assert_not_called()


class SharedProbeBlocker(unittest.TestCase):
    @unittest.expectedFailure
    def test_timeout_is_not_authority_for_a_create_key_click(self):
        # Isolate the pinned source's ambiguous acknowledgement branch, not Element's DOM.
        java = (HERE.parent / 'scripts/MatrixIdentityBrowserProbe.java').read_text()
        login = java.split('static Page qualifiedLogin(', 1)[1].split('static void resolved(', 1)[0]
        for handler in re.findall(r'catch\s*\(TimeoutError \w+\)\s*\{([^}]*)}', login):
            self.assertNotRegex(handler, r'"Create recovery key"[^;]+\.click\(\)')


if __name__ == '__main__':
    unittest.main()
