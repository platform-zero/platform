"""Offline browser-contract controls. Only in-memory text, URLs and return values."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock


spec = importlib.util.spec_from_file_location('alert_browser', Path(__file__).with_name('alertmanager-browser.py'))
alert = importlib.util.module_from_spec(spec)
spec.loader.exec_module(alert)

CASE = '0123456789abcdef'
COMMENT = 'Original private synthetic-only qualification ' + CASE
ID = '12345678-1234-1234-1234-123456789abc'
URL = 'https://alerts.datamancy.net/#/silences/' + ID


class SilenceDetail(unittest.TestCase):
    def detail(self, body, final_url=URL):
        page = Mock(url=final_url)
        page.locator.return_value.inner_text.return_value = body
        alert.require_silence_detail(page, URL, {'silenceComment': COMMENT, 'labels': {'case': CASE}})
        page.get_by_text.assert_called_once_with(COMMENT, exact=True)
        page.get_by_text.return_value.first.wait_for.assert_called_once_with(state='visible', timeout=30000)
        page.locator.assert_called_once_with('body')

    def test_original_comment_and_distinct_equality_matcher(self):
        self.detail(f'case="{CASE}"\n{COMMENT}')

    def test_case_substring_in_comment_is_not_a_matcher(self):
        for wrong in ('', f'case!="{CASE}"', f'case=~"{CASE}"', f'other_case={CASE}', f'case={CASE}0'):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'equality matcher'):
                self.detail(f'{COMMENT}\n{wrong}')

    def test_right_text_on_list_or_replacement_detail_is_not_the_original(self):
        for wrong in (URL.split(ID)[0], URL.replace(ID, '00000000-1234-1234-1234-123456789abc')):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'detail URL'):
                self.detail(f'case={CASE}\n{COMMENT}', wrong)

    def test_api_matcher_flags_are_json_booleans_not_numbers(self):
        config = 'route:\n  receiver: private-inert\n'
        matcher = {'name': 'case', 'value': CASE, 'isRegex': False, 'isEqual': True}
        start, end = '2030-01-01T00:00:00Z', '2030-02-01T00:00:00Z'
        native = {'silenceId': ID, 'silenceStartedAt': start, 'silenceEndsAt': end,
                  'silenceCreatedBy': 'p0v3-qualification', 'silenceComment': COMMENT,
                  'silenceMatchers': [matcher], 'receiver': 'private-inert',
                  'configSha256': alert.shared().digest(config.encode())}
        row = {'id': ID, 'status': {'state': 'active'}, 'startsAt': start, 'endsAt': end,
               'createdBy': native['silenceCreatedBy'], 'comment': COMMENT, 'matchers': [matcher]}
        status = {'config': {'original': config}}
        self.assertEqual(alert.original_durable_silence(native, row, status), ID)
        for malformed in (dict(matcher, isRegex=0), dict(matcher, isEqual=1)):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                alert.original_durable_silence(native, dict(row, matchers=[malformed]), status)


class SharedDenialGap(unittest.TestCase):
    @unittest.expectedFailure  # Remove when the shared helper distinguishes the actors.
    def test_login_redirect_is_not_an_authenticated_outsider_denial(self):
        browser = Mock()
        page = browser.new_context.return_value.new_page.return_value
        page.url = 'https://auth.datamancy.net/realms/p0v3/protocol/openid-connect/auth'
        page.goto.return_value.status = 200
        page.locator.return_value.inner_text.return_value = 'Sign in'
        with self.assertRaises(ValueError):
            alert.shared().denied_browser(browser, URL, 'excluded-actor-placeholder',
                                          'alerts.datamancy.net', (CASE, ID, COMMENT))


if __name__ == '__main__':
    unittest.main()
