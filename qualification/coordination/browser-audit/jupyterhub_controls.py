"""Offline reproducers for the shared A08 adapter. No Playwright, site, or result."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


adapter = Path(__file__).resolve().parents[2] / 'runners/jupyterhub-browser.py'
spec = importlib.util.spec_from_file_location('hub_browser_under_test', adapter)
hub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hub)


class ReachedBob(Exception):
    """Stop immediately after the actual outsider check, before any result."""


class HubControls(unittest.TestCase):
    def verdict(self, status, body, notebooks=0, redirect=None, output='55\n'):
        # Supply only setup doubles. Exercise execute's native cell check and its actual
        # outsider navigation and verdict. No credential input, real login or file receipt.
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / 'work'
            work.mkdir(mode=0o700)
            request = {'schemaVersion': 1, 'sourceOracle': None, 'url': hub.ORIGIN,
                       'context': {'origin': hub.ORIGIN, 'aliceHomeReadOnlyPath': tmp},
                       'artifactDirectory': tmp,
                       'invocation': {'serviceId': 'jupyterhub', 'surface': 'WEB', 'variant': 'BROWSER',
                                      'binding': {'phase': 'INSTALL'}, 'invocationId': 'control',
                                      'requiredAssertions': ['browser-workflow', 'browser-authorization-denial']}}
            def save_sample(_page, name):
                cell = {'cell_type': 'code', 'source': 'print(sum(range(11)))', 'id': 'cell12345678',
                        'execution_count': 1, 'outputs': [{'output_type': 'stream', 'name': 'stdout', 'text': [output]}]}
                (work / name).write_text(json.dumps({'nbformat': 4, 'cells': [cell]}))

            foreign = Mock()
            page = foreign.new_page.return_value
            def goto(target, **_):
                notebook, = work.iterdir()
                self.assertEqual(target, hub.ORIGIN + 'user/alice/lab/tree/' + notebook.name)
                page.url = redirect or target
                return Mock(status=status, url=page.url)
            page.goto.side_effect = goto
            page.locator.side_effect = {'body': Mock(inner_text=lambda: body),
                                        '.jp-Notebook': Mock(count=lambda: notebooks)}.__getitem__
            browser = Mock()
            browser.new_context.side_effect = [Mock(), foreign, ReachedBob()]
            with patch.object(hub, 'hub_inputs', return_value=dict.fromkeys(('alice', 'bob', 'outsider'), '0'*64)), \
                 patch.object(hub._a08, 'browser_args', return_value=(None, [])), \
                 patch.object(hub._a08, 'restrict_browser'), patch.object(hub._a08, 'artifact'), \
                 patch.object(hub, 'login'), patch.object(hub, 'create_once', side_effect=save_sample):
                try:
                    hub.execute(request, browser_factory=lambda: browser)
                except ReachedBob:
                    page.goto.assert_called_once()
                    return 'accepted'
                except hub._a08.A08Refused:
                    return 'refused'
                self.fail('Control should stop before returning a suite result')

    def test_visible_notebook_is_not_denial(self):
        self.assertEqual(self.verdict(200, '55', notebooks=1), 'refused')

    def test_denial_branch_reaches_next_actor(self):
        self.assertEqual(self.verdict(403, '403 : Forbidden'), 'accepted')

    def test_service_unavailable_is_not_denial(self):
        self.assertEqual(self.verdict(503, 'Service unavailable'), 'refused')

    def test_login_redirect_is_not_denial(self):
        self.assertEqual(self.verdict(200, 'Sign in', redirect=hub.ORIGIN + 'hub/login'), 'refused')

    def test_different_saved_output_is_not_original(self):
        self.assertEqual(self.verdict(403, '403 : Forbidden', output='155\n'), 'refused')


if __name__ == '__main__':
    unittest.main()
