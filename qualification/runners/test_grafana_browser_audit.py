"""Grafana predicate controls only. No browser, product, case directory or result files."""
import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def load(filename):
    spec = importlib.util.spec_from_file_location(filename, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


browser = load('grafana-browser.py')
native = load('grafana-native.py')


class GrafanaControls(unittest.TestCase):
    def test_original_rendered_sample(self):
        headers = ['Time', 'p0v3_synthetic_probe{fixture="node-exporter", job="node"}']
        row = ['2025-01-01 12:00:00', '42']
        end = 1735732800000
        held = browser.validate_sample(headers, row, end)
        self.assertEqual(held, browser.validate_sample(headers, row, end, held))
        for columns, cells in [([], []), (['Time', 'p0v3_synthetic_probe'], row),
                               (['Time', 'p0v3_synthetic_probe{fixture="other"}'], row),
                               (headers, [row[0], 'No data']), (headers, [row[0], '41']),
                               (headers, ['2025-01-01 11:59:59', '42']),
                               (headers, ['2025-01-01 10:00:00', '42'])]:
            with self.subTest(columns=columns, cells=cells), self.assertRaises(ValueError):
                browser.validate_sample(columns, cells, end, held)

    def test_signed_in_refusal_not_login_or_missing_save(self):
        def inspect(path, status, message, nav=True, save=False):
            page = Mock(url=browser.HOST + path)
            page.goto.return_value.status = status
            page.get_by_role.return_value.first.is_visible.return_value = nav
            def find(pattern):
                locator = Mock()
                if not pattern.search(message):
                    locator.first.wait_for.side_effect = TimeoutError('no matching visible refusal')
                return locator
            page.get_by_role.return_value.get_by_text.side_effect = find
            page.get_by_role.return_value.count.return_value = int(save)
            browser.viewer_denial(page)
        inspect('dashboard/new', 200, 'Access denied')
        with self.assertRaises(ValueError):
            inspect('dashboard/new', 200, 'Access denied', save=True)
        for path, status, message, nav in [('login', 200, 'Access denied', True),
                                           ('dashboard/new', 403, 'Access denied', True),
                                           ('dashboard/new', 200, 'Access denied', False),
                                           ('dashboard/new', 200, '', True),
                                           ('dashboard/new', 200, 'Manage permissions', True)]:
            with self.subTest(path=path, status=status, message=message, nav=nav), self.assertRaises((ValueError, TimeoutError)):
                inspect(path, status, message, nav)

    def test_profile_is_not_a_navigation_landmark(self):
        page = Mock(url=browser.HOST + 'profile')
        field = page.get_by_role.return_value
        field.input_value.return_value = 'p0-observer'
        browser.verify_profile(page, 'p0-observer')
        with self.assertRaises(ValueError):
            browser.verify_profile(page, 'p0v3_private_operator')

    def test_org_user_not_create_response(self):
        row = {'login': 'p0-observer', 'role': 'Viewer', 'userId': 2}
        native.verify_viewer([row], row['login'], 2)
        for rows in [[dict(row, userId=3, id=2)], [dict(row, role='Admin')], [row, row]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                native.verify_viewer(rows, row['login'], 2)


def shared_path_control():
    # Exercise the actual shared request prefilter. No __init__, credentials,
    # filesystem or network: _public is replaced by a terminal path recorder.
    transport = native.NativeQualificationTransport.__new__(native.NativeQualificationTransport)
    transport.phase = 'INSTALL'
    transport.service = 'grafana'
    transport._public = lambda tag, method, path, *args: path
    transport.invocation = {'invocationId': 'offline-control'}
    transport.case = Path('/never-opened')
    uid = 'p0-' + hashlib.sha256(b'offline-control').hexdigest()[:12]
    payload = {'dashboard': {'uid': uid}, 'overwrite': False}
    seal = {'uid': uid, 'phase': 'INSTALL', 'bodySha256': native.contents(payload)}
    paths = [('original-users-readback', 'GET', '/api/org/users'),
             ('original-dashboard-create', 'POST', '/api/dashboards/db'),
             ('original-dashboard-readback', 'GET', '/api/dashboards/uid/' + uid),
             ('admin-stats-read', 'GET', '/api/admin/stats')]
    ok = True
    for tag, method, path in paths:
        try:
            body = payload if method == 'POST' else None
            with patch('observability_native.load_json', side_effect={
                    transport.case / 'grafana-dashboard-create.intent.json': seal}.__getitem__):
                reached = transport.request('grafana', tag, method, path, body) == path
        except ValueError as exc:
            if str(exc) != 'Foreign native method, path, case or product':
                raise
            reached = False
        print(f'{method} {path}: {"admitted to stub" if reached else "rejected by shared prefilter"}')
        ok &= reached
    return 0 if ok else 1


if __name__ == '__main__':
    if sys.argv[1:] == ['--shared-paths']:
        sys.exit(shared_path_control())
    unittest.main()
