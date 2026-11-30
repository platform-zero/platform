"""Offline controls for the historical WEB adapter. No Chromium, accounts or network."""
from pathlib import Path
import json
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SUITE = Path(__file__).resolve().parents[1]
ui = runpy.run_path(str(SUITE / 'runners/mastodon-browser.py'))
ORACLE = dict(ownerId='71', readerId='86', statusId='170', statusText='Original test marker',
              mediaPath='/system/test/original.png', mediaSha256='1' * 64)
TARGET = 'https://social.datamancy.net/@owner/170'


class MastodonStatusView(unittest.TestCase):
    def page(self, viewer, *, url=TARGET, http=200, message='Not found', body='', details=0, api=404):
        page = Mock(url=url)
        def goto(*args, **kwargs):
            if page.on.called and api is not None:
                page.on.call_args.args[1](SimpleNamespace(url='https://social.datamancy.net/api/v1/statuses/170',
                                                         request=SimpleNamespace(method='GET'), status=api))
            return SimpleNamespace(url=url, status=http)
        page.goto.side_effect = goto
        # Use independent locators: sidebar text and status content aren't interchangeable.
        nodes = {selector: Mock() for selector in ('script#initial-state', '.detailed-status', 'body')}
        page.locator.side_effect = nodes.__getitem__
        nodes['script#initial-state'].evaluate.return_value = viewer
        nodes['body'].inner_text.return_value = body
        nodes['.detailed-status'].count.return_value = details
        def text(pattern):
            match = Mock()
            if not pattern.search(message):
                match.wait_for.side_effect = TimeoutError('no rendered denial')
            return match
        page.get_by_text.side_effect = text
        return page

    def test_owner_requires_visible_original_in_status_and_its_decoded_image(self):
        page = self.page('71', details=1)
        status = page.locator('.detailed-status')
        content, images = Mock(), Mock()
        def within_status(selector):
            if selector == '.status__content':
                return content
            self.assertIn('img', selector)
            self.assertIn(ORACLE['mediaPath'], selector)
            return images
        status.locator.side_effect = within_status
        picture = images.first
        picture.evaluate.return_value = True
        page.evaluate.return_value = ORACLE['mediaSha256']
        self.assertIs(ui['read_status'](page, ORACLE, True), page.screenshot.return_value)
        content.get_by_text.assert_called_once_with(ORACLE['statusText'], exact=True)
        content.get_by_text.return_value.wait_for.assert_called_once_with(state='visible', timeout=15000)
        picture.wait_for.assert_called_once_with(state='visible', timeout=15000)
        self.assertEqual(page.evaluate.call_args.args[1], 'https://' + ui['HOST'] + ORACLE['mediaPath'])
        page.screenshot.reset_mock()
        for broken, digest in ((True, ORACLE['mediaSha256']), (False, '2' * 64)):
            picture.evaluate.return_value = not broken
            page.evaluate.return_value = digest
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                ui['read_status'](page, ORACLE, True)
        page.screenshot.assert_not_called()

    def test_reader_denial_at_original_permalink_only(self):
        for http, api in ((404, None), (200, 404)):
            page = self.page('86', http=http, api=api, body='Not found')
            self.assertIs(ui['read_status'](page, ORACLE, False), page.screenshot.return_value)
        for viewer, changes in [(None, {}), ('71', {}), ('86', {'http': 503}),
                ('86', {'url': TARGET.split('/@')[0] + '/auth/sign_in'}),
                ('86', {'message': 'Private account'}), ('86', {'api': 200}), ('86', {'api': None}),
                ('86', {'body': ORACLE['statusText']}),
                ('86', {'details': 1})]:
            with self.subTest(viewer=viewer, changes=changes):
                page = self.page(viewer, **changes)
                with self.assertRaises((ValueError, TimeoutError)):
                    ui['read_status'](page, ORACLE, False)
                page.screenshot.assert_not_called()

    def test_partial_native_predecessor_is_not_a_completed_workflow(self):
        obs = dict(schemaVersion=2, serviceId='mastodon', surface='HEADLESS', journey='workflow',
                   variant='NATIVE', phase='INSTALL', generationId='source',
                   assertions=dict.fromkeys(ui['feature'].NATIVE, True))
        social = ui['social']
        oracle = json.dumps(ORACLE).encode()
        obs['artifacts'] = {'oracle.json': social.sha(oracle)}
        for incomplete in (False, True):
            if incomplete:
                obs['assertions'] = {'authorization-denial': True}
            native = json.dumps(obs).encode()
            prior, result = Path('/synthetic/oracle.json'), Path('/synthetic/native-result.json')
            ctx = dict(sourceNativeOracleFile=str(prior), sourceNativeObservationFile=str(result),
                       sourceNativeOracleSha256=social.sha(oracle), sourceNativeObservationSha256=social.sha(native))
            args = (ctx, {'binding': {'generationId': 'source'}}, ORACLE)
            with patch.object(social, 'private', side_effect={prior: oracle, result: native}.__getitem__):
                if incomplete:
                    with self.assertRaisesRegex(ValueError, 'native journey'):
                        ui['predecessor'](*args)
                else:
                    ui['predecessor'](*args)

    def test_shared_appliance_selector_currently_refuses_this_case(self):
        # Isolate ONLY the first gate. Invalid pins deliberately prevent any later admission.
        select = runpy.run_path(str(SUITE / 'scripts/qualified-runner.py'))['appliance_browser']
        with self.assertRaisesRegex(ValueError, 'Unsupported case'):
            select(['--check-appliance-browser', 'mastodon--workflow--web--browser', *['unused'] * 9, '--no-effects'])


if __name__ == '__main__':
    unittest.main()
