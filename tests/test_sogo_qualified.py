"""SOGo protected original DAV/draft/attachment regressions, NOT executed here."""
import importlib.util
import json
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / 'runners'
# The helper source pin is verified by sogo_qualified's normal module import.
import sys
sys.path.insert(0, str(HERE))
import sogo_qualified as sogo
import mail_social_qualified as common


class SogoOriginalUiSourceTest(TestCase):
    def test_one_native_compose_click_after_protected_intent(self):
        source = (Path(__file__).resolve().parents[1] / 'scripts/SogoBrowserProbe.java').read_text()
        self.assertIn('"intentSha256"', source)
        self.assertEqual(source.count('mailbox.newMessage($event)'), 1)
        self.assertNotIn('button[aria-label=\'Write a new message\']:not([ng-click])', source)

    def test_original_draft_before_effect_intent_refuses_uncertain_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            marker = root / 'sogo-original-draft.intent.json'
            original = common.save(marker, {'nonce': 'a' * 12, 'source': 'original'})
            with patch.object(common, 'browser', side_effect=AssertionError('replayed compose')) as browser:
                with self.assertRaises(FileExistsError):
                    common.save(marker, {'nonce': 'a' * 12, 'source': 'replacement'})
                browser.assert_not_called()
            self.assertEqual(common.digest(common.private(marker)), original)

    def test_bare_caller_boolean_cannot_fake_real_java_browser_screenshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            users = root / 'users.json'
            users.write_text(json.dumps({'alice': 'a' * 64, 'bob': 'b' * 64,
                                         'outsider': 'c' * 64})); users.chmod(0o600)
            asset = root / 'original.bin'; asset.write_bytes(b'original private attachment'); asset.chmod(0o600)
            ca = root / 'original-ca.pem'; ca.write_bytes(b'original CA'); ca.chmod(0o600)
            context = {'sogoUsersFile': str(users), 'originalMailAttachmentFile': str(asset),
                       'originalMailAttachmentSha256': common.digest(asset.read_bytes()),
                       'hostTls': {'caFile': str(ca), 'leafSha256': 'd' * 64,
                                   'spkiSha256Base64': 'A' * 43 + '='},
                       'tools': {'chromium': {'path': '/no-browser', 'sha256': 'e' * 64}}}
            with patch.object(common, 'browser', return_value={
                    'nonce': 'a' * 12, 'phase': 'RESTORE', 'calendarVisible': True,
                    'contactVisible': True, 'keyboardCompose': True, 'draftReadback': True,
                    'foreignDavDenied': True, 'draftId': 'original',
                    'draftIdSha256': common.digest(b'original'),
                    'originalAttachmentSha256': context['originalMailAttachmentSha256']}):
                with self.assertRaises(ValueError):
                    sogo.observe(context, {'sourceGenerationId': 'q-' + '1' * 12,
                        'sourceDeployment': 'q-' + '1' * 12 + '-canonical-release-v2',
                        'clientPid': 19, 'caddyIp': '10.1.0.2'},
                        'RESTORE', root, 'a' * 12, '20261109', original_draft='original')
            # Despite the caller's all-true report, absent actual bounded browser PNG
            # and original attachment download cannot certify the case.

    def test_restored_draft_id_is_exactly_original_not_a_new_compose(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            users = root / 'users.json'; users.write_text(json.dumps({
                'alice': 'a' * 64, 'bob': 'b' * 64, 'outsider': 'c' * 64})); users.chmod(0o600)
            data = root / 'attachment'; data.write_bytes(b'original'); data.chmod(0o600)
            ca = root / 'ca'; ca.write_bytes(b'ca'); ca.chmod(0o600)
            context = {'sogoUsersFile': str(users), 'originalMailAttachmentFile': str(data),
                       'originalMailAttachmentSha256': common.digest(data.read_bytes()),
                       'hostTls': {'caFile': str(ca), 'leafSha256': 'd' * 64,
                                   'spkiSha256Base64': 'A' * 43 + '='},
                       'tools': {'chromium': {'path': '/no-browser', 'sha256': 'e' * 64}}}
            forged = {'nonce': 'a' * 12, 'phase': 'RESTORE', 'calendarVisible': True,
                      'contactVisible': True, 'keyboardCompose': True, 'draftReadback': True,
                      'foreignDavDenied': True, 'draftId': 'replacement',
                      'draftIdSha256': common.digest(b'replacement'),
                      'originalAttachmentSha256': context['originalMailAttachmentSha256']}
            with patch.object(common, 'browser', return_value=forged):
                with self.assertRaises(ValueError):
                    sogo.observe(context, {'sourceGenerationId': 'q-' + '1' * 12,
                        'sourceDeployment': 'original', 'clientPid': 19, 'caddyIp': '10.1.0.2'},
                        'RESTORE', root, 'a' * 12, '20261109', original_draft='original')
