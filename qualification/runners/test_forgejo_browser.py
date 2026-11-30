"""Offline adapter controls. No Playwright, site, credential file or evidence writer."""
import importlib.util
import json
from pathlib import Path
import re
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('forgejo_browser', HERE / 'forgejo-browser.py')
ui = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ui)
NONCE = 'a' * 24
ORIGINAL = dict(owner='owner', repository='p0v3-' + NONCE, issue=31,
                title='Original browser issue ' + NONCE, body='Original browser note ' + NONCE)
BASE = ui.ORIGIN + 'owner/' + ORIGINAL['repository']
ISSUE = BASE + '/issues/31'
ACCOUNT = ui.ORIGIN + 'user/settings/account'


class Page:
    """Only observations supplied by the script may be navigated/read."""
    def __init__(self, documents):
        self.documents = documents
        self.visits = []

    def goto(self, url, **_):
        self.visits.append(url)
        self.doc = self.documents[url]
        self.url = self.doc.get('url', url)
        return SimpleNamespace(url=self.url, status=self.doc['status'], request=SimpleNamespace(
            redirected_from=self.doc.get('redirect')))

    def locator(self, selector):
        if selector == 'body':
            return SimpleNamespace(inner_text=lambda: self.doc['body'])
        if selector == 'input[name=private]':
            return SimpleNamespace(is_checked=lambda: self.doc['private'])
        raise AssertionError('unexpected selector')

    def get_by_text(self, text, *, exact):
        def wait_for(*, state):
            if not (exact and state == 'visible' and text in self.doc['visible']):
                raise TimeoutError('not visible')
        return SimpleNamespace(first=SimpleNamespace(wait_for=wait_for))


def owner_page():
    return Page({BASE: {'status': 200}, BASE + '/settings': {'status': 200, 'private': True},
                 ISSUE: {'status': 200, 'visible': [ORIGINAL['title'], ORIGINAL['body']]}})


def outsider_page():
    return Page({BASE: {'status': 404, 'body': 'Not found'}, ISSUE: {'status': 403, 'body': 'Forbidden'},
                 ACCOUNT: {'status': 200, 'visible': ['outsider@localhost.invalid']}})


class ForgejoBrowserTest(unittest.TestCase):
    def test_source_record(self):
        ui.oracle_check(ORIGINAL, 'owner')
        for change in ({'issue': True}, {'issue': 0}, {'owner': 'p0v3-bootstrap'},
                       {'body': 'Original browser note ' + 'b' * 24}, {'repository': 'p0v3-' + 'c' * 24}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ui.oracle_check(dict(ORIGINAL, **change), 'owner')

    def test_owner_reads_exact_private_original(self):
        page = owner_page()
        ui.read_original(page, BASE, ISSUE, ORIGINAL)
        self.assertEqual(page.visits, [BASE, BASE + '/settings', ISSUE])
        for key, change in ((BASE + '/settings', {'private': False}), (ISSUE, {'status': 404}),
                            (ISSUE, {'url': BASE + '/issues/32'}), (ISSUE, {'visible': [ORIGINAL['title']]})):
            page = owner_page(); page.documents[key].update(change)
            with self.subTest(key=key, change=change), self.assertRaises((TimeoutError, ValueError)):
                ui.read_original(page, BASE, ISSUE, ORIGINAL)

    def test_signed_in_refusal_and_false_positives(self):
        outsider = {'username': 'outsider'}
        page = outsider_page()
        ui.check_denial(page, BASE, ISSUE, ORIGINAL, outsider)
        self.assertEqual(page.visits, [BASE, ISSUE, ACCOUNT])
        for key, change in ((BASE, {'status': 200}), (ISSUE, {'url': ui.ORIGIN + 'user/login'}),
                            (ISSUE, {'redirect': 'intermediate'}), (ISSUE, {'body': ORIGINAL['body']}),
                            (ACCOUNT, {'visible': ['owner@localhost.invalid']}), (ACCOUNT, {'status': 401})):
            page = outsider_page(); page.documents[key].update(change)
            with self.subTest(key=key, change=change), self.assertRaises((TimeoutError, ValueError)):
                ui.check_denial(page, BASE, ISSUE, ORIGINAL, outsider)

    def test_bootstrap_or_swapped_actor_rejected_before_browser(self):
        request = dict(schemaVersion=1, invocation=dict(binding={'phase': 'INSTALL'}, serviceId='forgejo',
            surface='WEB', variant='BROWSER', requiredAssertions=sorted(ui.BROWSER)), url=ui.ORIGIN,
            context=dict(origin=ui.ORIGIN, ownerCredentialFile='first', outsiderCredentialFile='second'))
        browser = Mock()
        for first, second in [('p0v3-bootstrap', 'outsider'), ('owner', 'p0v3-bootstrap'), ('outsider', 'owner')]:
            def synthetic(key):
                return json.dumps(dict(username=first if key == 'first' else second,
                                       password=('a' if key == 'first' else 'b') * 64)).encode()
            with self.subTest(first=first, second=second), patch('a09_business.private', synthetic), self.assertRaisesRegex(ValueError, 'account'):
                ui.execute(request, browser)
        browser.assert_not_called()

    def test_restore_uses_retained_issue_without_create(self):
        original = ORIGINAL.copy()
        request = dict(schemaVersion=1, invocation=dict(invocationId='offline', binding={'phase': 'RESTORE'},
            serviceId='forgejo', surface='WEB', variant='BROWSER', requiredAssertions=sorted(ui.BROWSER |
            {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})), url=ui.ORIGIN,
            context={'origin': ui.ORIGIN}, artifactDirectory='/unused', sourceOracle=original)
        browser = Mock()
        pages = [owner_page(), outsider_page()]
        browser.new_context.side_effect = [Mock(new_page=Mock(return_value=p)) for p in pages]
        actors = [dict(username=name, password=name) for name in ('owner', 'outsider')]
        with patch.object(ui, 'sealed_account', side_effect=actors), patch.object(ui, 'browser_args', return_value=('', [])), \
             patch.object(ui, 'login') as login, patch.object(ui, 'save', return_value='mock') as save:
            result = ui.execute(request, lambda: browser)
        self.assertEqual(result['oracle'], ORIGINAL)
        self.assertEqual(original, ORIGINAL)
        self.assertEqual([c.args for c in login.call_args_list], list(zip(pages, actors)))
        self.assertEqual([p.visits for p in pages], [[BASE, BASE + '/settings', ISSUE], [BASE, ISSUE, ACCOUNT]])
        self.assertEqual([c.args[0].name for c in save.call_args_list], ['forgejo-browser-proof.json'])

    def test_only_owner_install_forms_or_login(self):
        for create in (True, False):
            for url in (ui.ORIGIN + 'repo/create', BASE + '/issues/new'):
                self.assertEqual(ui.allowed_request('POST', url, create, BASE), create)
            self.assertTrue(ui.allowed_request('POST', ui.ORIGIN + 'user/login', create, BASE))
            for method, url in [('GET', 'https://other.invalid/'), ('POST', ui.ORIGIN + 'api/v1/user/repos'),
                                ('POST', BASE + '/settings'), ('DELETE', ISSUE)]:
                self.assertFalse(ui.allowed_request(method, url, create, BASE))


def check_guest_route():
    # Isolated red control for the shared case projection. Do not dispatch a case.
    root = HERE.parents[1]
    source = (root / 'compiler/compat/kotlin/net/datamancy/platform/GuestDatabaseInputs.kt').read_text()
    origin = re.search(r'private const val forgejoOrigin = "([^"]+)"', source)[1]
    manifest = json.loads((HERE.parent / 'cases/manifest.json').read_text())
    row, = [r for r in manifest['cases'] + manifest['applianceCases'] if
            (r['serviceId'], r['surface'], r['variant']) == ('forgejo', 'WEB', 'BROWSER')]
    launcher = runpy.run_path(str(HERE.parent / 'scripts/qualified-runner.py'))
    key = 'forgejo--workflow--web--browser'
    projected = launcher.get('APPLIANCE_BROWSER_ORIGINS', {}).get(key, row['url'])
    if projected != origin:
        raise SystemExit(f'Forgejo URL mismatch: suite {projected} != guest {origin}')


if __name__ == '__main__':
    if sys.argv[1:] == ['--check-guest-route']:
        check_guest_route()
    else:
        unittest.main()
