"""Isolated desired rejections in the shared legacy adapter. No client or filesystem inputs."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock

spec = importlib.util.spec_from_file_location('legacy_prometheus', Path(__file__).with_name('prometheus-browser.py'))
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)


class LegacyGaps(unittest.TestCase):
    @unittest.expectedFailure
    def test_mismatched_series_at_same_instant_must_be_rejected(self):
        native = {'evaluationTime': 1800000000, 'scrapeTime': '1799999996.1', 'value': '42'}

        def vector(metric, value):
            return {'status': 'success', 'data': {'resultType': 'vector', 'result': [
                {'metric': metric, 'value': [1800000000, value]}]}}

        labels = {'fixture': 'node-exporter', 'job': 'private-node', 'instance': 'node:9100'}
        with self.assertRaises(ValueError):
            legacy.historical_sample(native, vector(dict(labels, instance='other:9100'), native['scrapeTime']),
                                     vector(dict(labels, __name__='p0v3_synthetic_probe'), '42'))

    @unittest.expectedFailure
    def test_outsider_returned_to_login_is_not_a_signed_in_group_denial(self):
        browser = Mock()
        page = browser.new_context.return_value.new_page.return_value
        page.goto.return_value.status = 200
        page.url = 'https://auth.datamancy.net/realms/p0v3/protocol/openid-connect/auth'
        page.locator.return_value.inner_text.return_value = 'Sign in'
        with self.assertRaises(ValueError):
            legacy.denied_browser(browser, 'https://metrics.datamancy.net/query', 'dummy', legacy.HOST)


if __name__ == '__main__':
    unittest.main()
