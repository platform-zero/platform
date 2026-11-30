"""In-memory controls for the DoneTick detail-view evidence rule, not product tests."""
from contextlib import contextmanager
from pathlib import Path
import re
import runpy
import tempfile
from types import SimpleNamespace
import unittest

adapter = runpy.run_path(str(Path(__file__).with_name('donetick-browser.py')))
visit = adapter['visit_detail']
origin = adapter['ORIGIN']
oracle = {'owner': 'owner', 'permalink': origin + 'chores/7',
          'choreName': 'Original web chore ' + '1' * 24,
          'description': 'Original private chore description ' + '1' * 24}


class DetailPage:
    def __init__(self, status, body, texts):
        self.main_frame = object()
        self.detail = SimpleNamespace(url=origin + 'api/v1/chores/7', status=status, json=lambda: body,
                                      request=SimpleNamespace(method='GET', resource_type='fetch'),
                                      frame=self.main_frame)
        self.document = SimpleNamespace(status=200, url=oracle['permalink'])
        self.texts = texts
        self.url = oracle['permalink']

    @contextmanager
    def expect_response(self, predicate, *, timeout):
        yield SimpleNamespace(value=self.detail)
        if not predicate(self.detail):
            raise TimeoutError('no matching UI request')

    def goto(self, url, **kwargs):
        if url != oracle['permalink']:
            raise AssertionError('not the original detail')
        return self.document

    def get_by_text(self, match, *, exact=False):
        hits = [s for s in self.texts if (match.search(s) if isinstance(match, re.Pattern)
                                          else s == match if exact else match in s)]
        def visible(*, state):
            if state != 'visible' or not hits:
                raise TimeoutError('expected rendered text missing')
        first = SimpleNamespace(wait_for=visible)
        return SimpleNamespace(count=lambda: len(hits), wait_for=visible, first=first)


class DetailControls(unittest.TestCase):
    def test_appliance_artifact_hold_has_no_override(self):
        with self.assertRaisesRegex(ValueError, 'held'):
            adapter['execute_appliance_browser']({'case':'donetick--workflow--web--browser','imageSha256':'0'*64},
                                                 {'adapter':'runners/donetick-browser.py'}, None, None, None, True)

    def test_task_intent_is_exclusive_and_never_reopened_for_recovery(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for phase in ('reboot', 'restore'):
                with self.assertRaises(ValueError):
                    adapter['task_intents'](root, phase)
            self.assertEqual(list(root.iterdir()), [])
            spend = adapter['task_intents'](root, 'install')
            spend('request-membership')
            with self.assertRaises(ValueError):
                adapter['task_intents'](root, 'install')
            with self.assertRaises(ValueError):
                spend('complete-task')
            with self.assertRaises(ValueError):
                spend('approve-assignee')
            self.assertEqual([p.name for p in root.iterdir()], ['donetick-request-membership.intent'])

    def test_owner_requires_rendered_name_and_description_on_detail(self):
        page = DetailPage(200, {}, [oracle['choreName'], oracle['description']])
        visit(page, oracle, nonmember=False)
        page.texts.remove(oracle['description'])
        with self.assertRaises(TimeoutError):
            visit(page, oracle, nonmember=False)

    def test_app_refusal_requires_specific_read_and_visible_outcome(self):
        visit(DetailPage(404, {'error': 'Chore not found'}, ['Task not found.']), oracle, nonmember=True)
        for status, body, texts in (
            (500, {'error': 'Failed to retrieve chore'}, ['Task not found.']),
            (401, {}, ['Sign in']), (403, {}, ['Access denied']),
            (404, {}, ['Task not found.']), (200, {}, ['My chores']),
            (404, {'error': 'Chore not found'}, ['My chores']),
            (404, {'error': 'Chore not found'}, ['Task not found.', 'Private: ' + oracle['description']]),
        ):
            with self.subTest(status=status, texts=texts), self.assertRaises((ValueError, TimeoutError)):
                visit(DetailPage(status, body, texts), oracle, nonmember=True)

    def test_other_task_or_login_redirect_cannot_witness_original(self):
        page = DetailPage(404, {'error': 'Chore not found'}, ['Task not found.'])
        for other in ('api/v1/chores/70', 'api/v1/chores/', 'oauth2/start'):
            page.detail.url = origin + other
            with self.subTest(other=other), self.assertRaises(TimeoutError):
                visit(page, oracle, nonmember=True)
        page.detail.url = origin + 'api/v1/chores/7'
        page.url = origin + 'login'
        with self.assertRaises(ValueError):
            visit(page, oracle, nonmember=True)


if __name__ == '__main__':
    unittest.main()
