"""Apply the review patch ONLY to temporary source copies; no browser, site or product."""
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parent
PATCH = HERE.parent / 'coordination/browser-audit/proposals/prometheus.patch'
LABELS = {'instance': 'node:9100', 'job': 'private-node', 'fixture': 'node-exporter'}
NAMED = dict(LABELS, __name__='p0v3_synthetic_probe')
AT, STAMP = 1770000000, '1769999999.2'
SUB = '00000001-0000-4000-8000-000000000001'


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def vector(labels, value):
    return {'status': 'success', 'data': {'resultType': 'vector', 'result': [
        {'metric': labels, 'value': [AT, value]}]}}


class ProposedGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        dest = root / 'qualification/runners'
        dest.mkdir(parents=True)
        for f in ('prometheus-browser.py', 'prometheus-native.py', 'a12_private.py', 'alertmanager-browser.py',
                  'observability_native.py', 'native_control.py', 'native_projection.py', 'qbittorrent-browser.py',
                  'test_home_phase_observability_browser.py'):
            shutil.copyfile(HERE / f, dest / f)
        for args in (['--check'], []):
            subprocess.run(['git', 'apply', '--no-index', *args, str(PATCH)], cwd=root, check=True)
        # Include the shared consumer's existing offline regressions, with the corrected doubles.
        subprocess.run([sys.executable, '-IB', str(dest / 'test_home_phase_observability_browser.py')], check=True)
        sys.path.insert(0, str(dest))
        cls.addClassCleanup(sys.path.remove, str(dest))
        cls.native = load(dest / 'prometheus-native.py')
        cls.prom = load(dest / 'prometheus-browser.py')
        cls.alert = load(dest / 'alertmanager-browser.py').shared()

    def test_timestamp_and_value_belong_to_the_exact_series_at_both_ends(self):
        held = {'evaluationTime': AT, 'scrapeTime': STAMP, 'value': '42'}
        for labels, value, expr in ((LABELS, STAMP, f'timestamp({self.native.METRIC})'),
                                    (NAMED, '42', self.native.METRIC)):
            for candidate in (labels, dict(labels, instance='other'), dict(labels, job='other'),
                              {'fixture': 'node-exporter'}, dict(labels, extra='unexpected'),
                              dict(labels, __name__='wrong'), dict(labels, fixture='other')):
                with self.subTest(expr=expr, labels=candidate):
                    evidence = vector(candidate, value)
                    client = Mock(); client.request.return_value = (200, evidence)
                    args = (held, evidence, vector(NAMED, '42')) if value == STAMP else (held, vector(LABELS, STAMP), evidence)
                    if candidate == labels:
                        self.assertEqual(self.native.vector(client, expr, 'test', AT), evidence['data']['result'][0])
                        self.assertEqual(self.prom.historical_sample(*args), STAMP)
                    else:
                        with self.assertRaises(ValueError): self.native.vector(client, expr, 'test', AT)
                        with self.assertRaises(ValueError): self.prom.historical_sample(*args)
        # Two mutually consistent, equally valued foreign series are not the original either.
        with self.assertRaises(ValueError):
            self.prom.historical_sample(held, vector(dict(LABELS, job='other'), STAMP), vector(dict(NAMED, job='other'), '42'))

    def test_same_navigation_authentication_required_on_both_consumers(self):
        login = 'https://auth.datamancy.net/realms/p0v3/protocol/openid-connect/auth?state=test'
        for helper, host, path in ((self.prom, 'metrics.datamancy.net', '/query'),
                                   (self.alert, 'alerts.datamancy.net', '/#/silences/test-id')):
            target = 'https://' + host + path
            for name, outsider, final, status, redirect, actual_sub, ok in (
                ('verified outsider', 'dummy', target, 403, False, 'outsider', True),
                ('anonymous challenge', None, login, 200, True, None, True),
                ('anonymous direct', None, target, 401, False, None, True),
                ('login, not outsider', 'dummy', login, 200, True, 'outsider', False),
                ('issuer 403', 'dummy', login, 403, True, 'outsider', False),
                ('different resource', 'dummy', target + '/other', 403, False, 'outsider', False),
                ('redirect back', 'dummy', target, 403, True, 'outsider', False),
                ('unverified bearer', 'dummy', target, 403, False, None, False),
                ('different subject', 'dummy', target, 403, False, 'owner', False),
                ('expired session', 'dummy', target, 401, False, 'outsider', False),
                ('successful access', 'dummy', target, 200, False, 'outsider', False),
                ('issuer error', None, login, 500, True, None, False),
            ):
                with self.subTest(host=host, case=name):
                    browser = Mock(); context = browser.new_context.return_value; page = context.new_page.return_value
                    page.url = final; page.locator.return_value.inner_text.return_value = 'No content'
                    reply = page.goto.return_value
                    reply.url = final.partition('#')[0]; reply.status = status
                    reply.request.redirected_from = object() if redirect else None
                    # Independent test witness keyed to the exact response, not the header/status.
                    subjects = {'outsider': SUB, 'owner': '00000002-0000-4000-8000-000000000002'}
                    lookup = Mock(side_effect={reply: subjects.get(actual_sub)}.get)
                    kwargs = {'expected_subject': SUB, 'denial_subject': lookup} if outsider else {}
                    if ok:
                        helper.denied_browser(browser, target, outsider, host, **kwargs)
                    else:
                        with self.assertRaises(ValueError): helper.denied_browser(browser, target, outsider, host, **kwargs)
                    if outsider and final == target and status == 403 and not redirect:
                        lookup.assert_called_once_with(reply)
                    else:
                        lookup.assert_not_called()
                    context.close.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
