"""Offline SOGo adapter controls. No product, credential, network or browser access."""
import json
import os
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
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
        toggle = source.index("button[aria-label='Write a new message']:not([ng-click])")
        self.assertLess(toggle, source.index('newMessage::click'))
        self.assertEqual(source.count('newMessage::click'), 1)
        self.assertNotIn('newMessage.click()', source)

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

    def restore_fixture(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name); root.chmod(0o700)

        def sealed(name, value):
            path = root / name
            return {'path': str(path), 'sha256': common.save(path, value)}

        users = sealed('users', dict(alice='a' * 64, bob='b' * 64, outsider='c' * 64))
        attachment = sealed('attachment', b'original private attachment')
        ca = sealed('ca', b'synthetic CA bytes')
        generation = 'q-' + '1' * 12
        deployment = generation + '-v2'
        manifest = sealed('manifest.json', {'name': deployment})
        probe = Path(__file__).resolve().parents[1] / 'scripts/SogoBrowserProbe.java'
        tools = {name: sealed(name, name.encode()) for name in ('java', 'chromium')}
        tools['probe'] = {'path': str(probe), 'sha256': sogo.PROBE_SHA256}
        tools['jars'] = [sealed('jar' + str(n), b'never executed') for n in range(4)]
        context = dict(sogoUsersFile=users['path'], originalMailAttachmentFile=attachment['path'],
                       originalMailAttachmentSha256=attachment['sha256'], manifest=manifest,
                       selectedServedLeafReceiptSha256='e' * 64, sourceLeafSha256='d' * 64,
                       caSha256=ca['sha256'], tools=tools,
                       hostTls=dict(caFile=ca['path'], leafSha256='d' * 64, spkiSha256Base64='A' * 43 + '='))
        identity = dict(sourceGenerationId=generation, sourceDeployment=deployment,
                        sourceRecipeSha256=manifest['sha256'], originalServedLeafReceiptSha256='e' * 64,
                        originalLeafSha256='d' * 64, clientPid=os.getpid(), caddyIp='10.1.0.2')
        proof = dict(nonce='a' * 12, phase='RESTORE', calendarVisible=True, contactVisible=True,
                     keyboardCompose=False, draftReadback=True, foreignDavDenied=True, foreignMailboxDenied=True,
                     draftId='12', draftReadbackUrl='https://groupware.datamancy.net/SOGo/so/alice/Mail/view#!/Mail/0/Drafts/12',
                     draftIdSha256=common.digest(b'12'), originalAttachmentSha256=attachment['sha256'])
        # These bytes test the wrapper's magic/digest checks, not image decoding or Java behavior.
        files = {'sogo-original-' + name + '.png': b'\x89PNG\r\n\x1a\nsynthetic-' + name.encode()
                 for name in ('calendar', 'contact', 'draft', 'outsider-denial')}
        files['sogo-original-attachment.bin'] = Path(attachment['path']).read_bytes()

        def observe(report):
            def child(command, *, input, **kwargs):
                self.assertEqual(command, [tools['java']['path'], '-Djava.io.tmpdir=' + str(root),
                                          '--class-path', ':'.join(j['path'] for j in tools['jars']), str(probe)])
                values = json.loads(input)
                self.assertEqual(values['originalDraftId'], '12')
                self.assertEqual(values['phase'], 'RESTORE')
                self.assertNotIn('intentSha256', values)
                return SimpleNamespace(returncode=0, stdout=json.dumps(report).encode())
            with patch.object(sogo.subprocess, 'run', side_effect=child) as run:
                try:
                    return sogo.observe(context, identity, 'RESTORE', root, 'a' * 12, '20261109',
                                        original_draft='12')
                finally:
                    run.assert_called_once()
        return root, proof, files, observe

    def test_bare_caller_boolean_cannot_fake_real_java_browser_screenshot(self):
        root, proof, files, observe = self.restore_fixture()
        for name, data in files.items():
            common.save(root / name, data)
        for missing, data in files.items():
            with self.subTest(missing=missing):
                (root / missing).unlink()
                with self.assertRaises(FileNotFoundError) as error:
                    observe(proof)
                self.assertEqual(Path(error.exception.filename), root / missing)
                common.save(root / missing, b'forged bytes')
                with self.assertRaises(ValueError):
                    observe(proof)
                (root / missing).unlink()
                common.save(root / missing, data)
        self.assertEqual(observe(proof), (proof, {name: common.digest(data) for name, data in files.items()}))

    def test_restored_draft_id_is_exactly_original_not_a_new_compose(self):
        root, proof, files, observe = self.restore_fixture()
        for name, data in files.items():
            common.save(root / name, data)
        self.assertEqual(observe(proof)[0]['draftId'], '12')
        url = proof['draftReadbackUrl']
        for change in (dict(draftReadbackUrl=url + '3'), dict(draftReadbackUrl=url.replace('/alice/', '/outsider/')),
                       dict(draftReadbackUrl=url[:-2] + '123', draftId='123', draftIdSha256=common.digest(b'123')),
                       dict(draftIdSha256=common.digest(b'123')), dict(keyboardCompose=True), dict(foreignMailboxDenied=False)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                observe(dict(proof, **change))

    def test_web_restore_rejects_another_target_before_client_or_browser(self):
        # Import also exercises the actual WEB -> native/helper source pins.
        web = runpy.run_path(str(HERE / 'sogo-browser.py'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = dict(sourceGenerationId='q-'+'1'*12, sourceDeployment='original', sourceRecipeSha256='a'*64,
                            groupwareContainerId='b'*64, nonce='c'*12, browserDraftIdSha256=common.digest(b'12'),
                            originalAttachmentSha256='d'*64)
            context = {}
            for key, doc in {
                'originalSogoOracleFile': original,
                'originalSogoBrowserProofFile': dict(phase='INSTALL', keyboardCompose=True, nonce=original['nonce'],
                    draftId='12', draftReadbackUrl='https://groupware.datamancy.net/SOGo/so/alice/Mail/view#!/Mail/0/Drafts/12',
                    draftIdSha256=original['browserDraftIdSha256'], originalAttachmentSha256='d'*64),
                'sourceIsolationReceiptFile': dict(original, targetGenerationId='q-'+'3'*12, sourceStoppedProofSha256='e'*64),
            }.items():
                context[key] = str(root / key); common.save(context[key], doc)
            context['sourceStoppedProofSha256'] = 'e'*64
            invocation = dict(serviceId='sogo', surface='WEB', variant='BROWSER', journey='workflow',
                invocationId='case-'+'1'*36, binding=dict(phase='RESTORE', generationId='q-'+'2'*12),
                requiredAssertions=sorted(web['ASSERTIONS'] | web['RESTORE']))
            request = dict(schemaVersion=1, invocation=invocation, context=context, sourceOracle=original,
                           artifactDirectory=directory, url='https://groupware.datamancy.net/')
            feature = web['legacy_modules']()[-1]
            with patch.object(feature, 'stopped_source') as stopped, patch.object(feature, 'observed_client') as client:
                with self.assertRaises(ValueError):
                    web['execute'](request)
                stopped.assert_called_once_with(context, original)
                client.assert_not_called()
