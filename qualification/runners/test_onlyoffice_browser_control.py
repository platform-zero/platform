"""Offline controls for the actual C1 Office adapter. No browser, HTTP or case directories."""
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch
import zipfile

spec = importlib.util.spec_from_file_location('office', Path(__file__).with_name('onlyoffice-browser.py'))
office = importlib.util.module_from_spec(spec)
spec.loader.exec_module(office)
REFUSED = office._a08.A08Refused
ORACLE = dict(seafileRepositoryId='12345678-1234-1234-1234-123456789abc',
              documentName='p0v3-' + 'b' * 32 + '.docx', ownerMarker='Native owner edit ' + 'a' * 24,
              editorMarker='Native second editor ' + 'b' * 24)
ACTOR = 'outsider@localhost.invalid'


class BrowserWitness(unittest.TestCase):
    def refusal_page(self):
        p = MagicMock()
        p.goto.return_value.url = p.url = office.document_url(ORACLE['seafileRepositoryId'], ORACLE['documentName'])
        p.goto.return_value.status = 200
        p.goto.return_value.frame = p.main_frame
        p.goto.return_value.request.redirected_from = None
        p.locator.return_value.count.return_value = 0
        p.locator.return_value.inner_text.return_value = 'Unable to view file'
        p.content.return_value = '<p>Unable to view file</p>'
        return p

    def test_rendered_seahub_refusal_requires_same_actor_afterward(self):
        p = self.refusal_page()
        with patch.object(office, 'verify_profile') as profile:
            office.refused_document(p, ORACLE, ACTOR)
            p.locator.assert_any_call('img[src$="/img/error-tip.png"] + p')
            loc = p.locator.return_value
            self.assertEqual(loc.filter.call_args.kwargs['has_text'].pattern, '^Unable to view file$')
            loc.filter.return_value.wait_for.assert_called_once()
            profile.assert_called_once_with(p, ACTOR)

    def test_reject_redirect_even_if_final_page_claims_refusal(self):
        p = self.refusal_page()
        p.goto.return_value.request.redirected_from = object()
        with self.assertRaises(REFUSED):
            office.refused_document(p, ORACLE, ACTOR)
        p.locator.assert_not_called()

    def test_reject_hidden_disclosure_on_refusal(self):
        p = self.refusal_page()
        p.content.return_value += '<!--' + ORACLE['editorMarker'] + '-->'
        with self.assertRaises(REFUSED):
            office.refused_document(p, ORACLE, ACTOR)

    def test_visible_profile_for_different_actor_does_not_count(self):
        p = MagicMock()
        reply = p.expect_response.return_value.__enter__.return_value.value
        reply.status = 200
        reply.json.return_value = {'name': 'Someone Else', 'email': 'reader@localhost.invalid'}
        with patch.object(office, 'open_files_page'), self.assertRaises(REFUSED):
            office.verify_profile(p, ACTOR)

    def test_failed_human_preflight_precedes_token_and_create(self):
        native = MagicMock()
        request = {'schemaVersion': 1, 'invocation': {'serviceId': 'onlyoffice', 'surface': 'WEB', 'variant': 'BROWSER',
            'binding': {'phase': 'INSTALL'}, 'requiredAssertions': ['browser-workflow', 'browser-authorization-denial']},
            'url': office.ORIGIN, 'sourceOracle': None, 'context': {'origin': office.ORIGIN,
            'seafileAccountsFile': 'unused', 'caFile': 'unused'}}
        roles = ('owner', 'reader', 'outsider')
        accounts = {r: {'username': r + '@localhost.invalid', 'password': str(i) * 64} for i, r in enumerate(roles)}
        with patch.object(office._a08, 'read_json', return_value=accounts), \
             patch.object(office._a08, 'browser_args', return_value=('unused', [])), \
             patch.object(office, 'signed_in_page', side_effect=[object(), object(), REFUSED('no outsider')]), \
             patch.object(office._a08, 'artifact') as artifact, self.assertRaisesRegex(REFUSED, 'no outsider'):
            office.execute(request, browser_factory=MagicMock, client_factory=lambda *a, **k: native)
        self.assertEqual(native.mock_calls, [])
        artifact.assert_not_called()

    def test_docx_text_uses_paragraph_runs_not_instructions(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(office.source_docx())) as original, zipfile.ZipFile(stream, 'w') as doc:
            for part in original.namelist():
                data = original.read(part)
                if part == 'word/document.xml':
                    data = data.replace(b'<w:t>Original synthetic private Office document.</w:t>',
                        b'<w:t>Native</w:t></w:r><w:r><w:t> owner edit</w:t><w:instrText>NOT SAVED TEXT</w:instrText>')
                doc.writestr(part, data)
        self.assertEqual(office.docx_text(stream.getvalue()), 'Native owner edit')


if __name__ == '__main__':
    unittest.main()
