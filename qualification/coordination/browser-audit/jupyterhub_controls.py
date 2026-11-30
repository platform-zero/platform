"""Offline reproducers for the shared A08 adapter. No Playwright, site, or result."""
from contextlib import nullcontext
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
    def verdict(self, status, body, notebooks=0, redirect=None, output='55\n',
                subject='outsider', redirected=False, stream='stdout', saved_id='cell12345678'):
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
                        'execution_count': 1, 'outputs': [{'output_type': 'stream', 'name': stream, 'text': [output]}]}
                (work / name).write_text(json.dumps({'nbformat': 4, 'cells': [cell]}))
                return dict(cell, id=saved_id)  # What the matching UI PUT contained.

            foreign = Mock()
            page = foreign.new_page.return_value
            def goto(target, **_):
                notebook, = work.iterdir()
                self.assertEqual(target, hub.ORIGIN + 'user/alice/lab/tree/' + notebook.name)
                page.url = redirect or target
                return Mock(status=status, url=page.url, request=Mock(
                    redirected_from=object() if redirected else None, frame=page.main_frame))
            page.goto.side_effect = goto
            widget = Mock()
            widget.get_by_text.side_effect = lambda name, exact: Mock(is_visible=lambda: exact and name == subject)
            widget.locator.side_effect = {'a[href="/hub/logout"]': Mock(is_visible=lambda: subject is not None)}.__getitem__
            page.get_by_role.side_effect = lambda role, name: Mock(is_visible=lambda:
                role == 'heading' and bool(name.fullmatch(body)))
            page.locator.side_effect = {'body': Mock(inner_text=lambda: body), '#login_widget': widget,
                                        '.jp-Notebook': Mock(count=lambda: notebooks)}.__getitem__
            browser = Mock()
            browser.new_context.side_effect = [Mock(), foreign, ReachedBob()]
            with patch.object(hub, 'hub_inputs', return_value=dict.fromkeys(('alice', 'bob', 'outsider'), '0'*64)), \
                 patch.object(hub._a08, 'browser_args', return_value=(None, [])), \
                 patch.object(hub._a08, 'restrict_browser'), patch.object(hub._a08, 'artifact'), \
                 patch.object(hub, 'login'), patch.object(hub, 'open_original'), \
                 patch.object(hub, 'create_once', side_effect=save_sample):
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

    def test_blank_and_wrong_or_missing_subject_are_not_denial(self):
        for body, subject in [('', 'outsider'), ('403 : Forbidden', None), ('403 : Forbidden', 'alice')]:
            with self.subTest(body=body, subject=subject):
                self.assertEqual(self.verdict(403, body, subject=subject), 'refused')

    def test_indirect_403_is_not_denial(self):
        self.assertEqual(self.verdict(403, '403 : Forbidden', redirected=True), 'refused')

    def test_stderr_is_not_stdout(self):
        self.assertEqual(self.verdict(403, '403 : Forbidden', stream='stderr'), 'refused')

    def test_acknowledged_and_stored_cells_must_match(self):
        self.assertEqual(self.verdict(403, '403 : Forbidden', saved_id='anothercell'), 'refused')


@unittest.skipUnless(hasattr(hub, 'save_once'), 'Document checks target the proposed adapter')
class DocumentControls(unittest.TestCase):
    name = 'p0v3-' + 'a' * 24 + '.ipynb'
    code = 'print(sum(range(11)))'  # Inert text only.

    def readback(self, *, filename=None, source=None, rendered='55\n', count=1, prompt='[1]:', read_id='savedcell'):
        page = Mock()
        target = hub.ORIGIN + 'user/alice/lab/tree/' + self.name
        page.url = target if filename is None else target.replace(self.name, filename)
        page.goto.return_value = Mock(url=target, status=200)
        stored = {'cell_type': 'code', 'id': read_id, 'source': [self.code], 'execution_count': 1,
                  'outputs': [{'output_type': 'stream', 'name': 'stdout', 'text': '55\n'}]}
        response = Mock(url=hub.ORIGIN + 'user/alice/api/contents/' + self.name + '?content=1', status=200,
                        request=Mock(method='GET', frame=page.main_frame))
        response.json.return_value = {'type': 'notebook', 'name': self.name, 'path': self.name,
                                      'content': {'nbformat': 4, 'cells': [stored]}}
        def loaded(predicate, timeout):
            self.assertTrue(predicate(response))
            self.assertFalse(predicate(Mock(url=response.url.replace(self.name, 'wrong.ipynb'), request=response.request)))
            return nullcontext(Mock(value=response))
        page.expect_response.side_effect = loaded
        tab = Mock(get_attribute=lambda attr: {'aria-controls': 'panel-1'}[attr])
        page.get_by_role.side_effect = lambda role, name, exact, selected: {
            ('tab', self.name, True, True): tab}[(role, name, exact, selected)]
        def text(value):
            return Mock(inner_text=lambda: value, is_visible=lambda: True)
        cell = Mock()
        cell.locator.side_effect = {
            '.cm-content': text(self.code if source is None else source), '.jp-InputArea-prompt': text(prompt),
            '.jp-OutputArea-output': Mock(count=lambda: 1),
            '.jp-OutputArea-output[data-mime-type="application/vnd.jupyter.stdout"] pre': text(rendered),
        }.__getitem__
        notebook = Mock()
        notebook.locator.side_effect = {'.jp-CodeCell': cell, '.jp-Cell': Mock(count=lambda: count)}.__getitem__
        # No global body, other panel, or global output locator can satisfy the check.
        page.locator.side_effect = {'.jp-NotebookPanel[id="panel-1"] .jp-Notebook': notebook}.__getitem__
        hub.open_original(page, {'notebookName': self.name, 'sourceCode': self.code, 'executionCount': 1,
                                 'cellId': 'savedcell', 'output': '55'})

    def test_selected_document_and_cell(self):
        self.readback()
        for change in [dict(filename='foreign.ipynb'), dict(source='other'), dict(count=2),
                       dict(rendered='155\n'), dict(prompt='[2]:'), dict(read_id='differentcell')]:
            with self.subTest(change=change), self.assertRaises(hub._a08.A08Refused):
                self.readback(**change)

    def save(self, *, same_request=True, path=None, status=200, extras=False):
        page = Mock(); target = hub.ORIGIN + 'user/alice/api/contents/' + self.name
        stream = {'output_type': 'stream', 'name': 'stdout', 'text': ['5', '5\n']}
        cell = {'id': 'savedcell', 'cell_type': 'code', 'source': [self.code], 'execution_count': 1,
                'outputs': [stream] * (2 if extras else 1)}
        req = Mock(method='PUT', url=target, frame=page.main_frame, redirected_from=None,
                   post_data_json={'content': {'nbformat': 4, 'cells': [cell]}})
        ack = Mock(request=req if same_request else Mock(method='PUT', url=target,
                   frame=page.main_frame, redirected_from=None), url=target, status=status)
        ack.json.return_value = {'type': 'notebook', 'name': self.name, 'path': path or self.name}
        def sent(predicate, timeout):
            self.assertTrue(predicate(req))
            for change in [dict(method='GET'), dict(url=target + '.other'), dict(redirected_from=req),
                           dict(frame=object())]:
                fields = dict(method='PUT', url=target, frame=page.main_frame, redirected_from=None)
                self.assertFalse(predicate(Mock(**(fields | change))))
            return nullcontext(Mock(value=req))
        def received(predicate, timeout):
            self.assertTrue(predicate(ack))
            return nullcontext(Mock(value=ack))
        page.expect_request.side_effect = sent; page.expect_response.side_effect = received
        saved = hub.save_once(page, self.name)
        page.keyboard.press.assert_called_once_with('Control+s')
        return saved

    def test_acknowledged_save_only(self):
        self.assertEqual(self.save()['id'], 'savedcell')
        for change in [dict(same_request=False), dict(path='other.ipynb'), dict(status=503), dict(extras=True)]:
            with self.subTest(change=change), self.assertRaises(hub._a08.A08Refused):
                self.save(**change)


if __name__ == '__main__':
    unittest.main()
