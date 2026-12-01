"""WEB-only synthetic controls; run with check_openbao_proposal.py. No Playwright or Bao."""
from contextlib import contextmanager
from copy import deepcopy
import unittest
from unittest.mock import Mock, patch

if __name__ == '__main__':
    # Preserve the original control entry point; never import a live runner from here.
    from check_openbao_proposal import main
    main()
    raise SystemExit(0)

import keykeeper_bao as bao
import test_keykeeper_bao as fixture

RECORD = fixture.RECORD.replace('-cli-', '-ui-')
VALUES = ['synthetic version one', 'synthetic version two']


class PageFixture:
    """Drive the integrated route handler and response predicate at goto/Save, without a browser."""
    def __init__(self, api, token):
        self.api, self.token = api, token
        self.page = Mock()
        self.page.main_frame = self.frame = object()
        self.page.goto.side_effect = self.goto
        self.page.expect_response = self.expect
        self.page.get_by_role.side_effect = self.role
        self.page.get_by_text.return_value.count.return_value = 0
        self.payload = lambda i, value: {'options': {'cas': i}, 'data': {'value': value}}
        self.endpoint = bao.ORIGIN + '/v1/' + bao.data_path(RECORD)
        self.listing = bao.ORIGIN + '/v1/' + bao.MOUNT + '/metadata/demos?list=true'
        self.offset, self.awaiting = 0, None
        self.forwarded, self.views = [], []
        self.denial, self.status, self.redirect = 'Permission denied', 403, None
        self.request_predecessor = None
        self.revealed = False

    @contextmanager
    def expect(self, predicate):
        self.awaiting, self.reply = predicate, None
        try:
            yield self
            if self.reply is None:
                raise RuntimeError('No matching page response')
        finally:
            self.awaiting = None

    @property
    def value(self):
        return self.reply

    def send(self, method, url, body=None):
        request = Mock(url=url, method=method, frame=self.frame, post_data_json=body,
                       redirected_from=self.request_predecessor)
        request.header_value.side_effect = lambda name: self.token if name == 'x-vault-token' else None
        route = Mock(request=request)
        guard = self.page.context.route.call_args.args[1]
        guard(route)
        if route.abort.called:
            route.fallback.assert_not_called()
            raise RuntimeError('Refused before forwarding')
        route.fallback.assert_called_once()
        self.forwarded.append((method, url))
        return Mock(request=request, url=url)

    def deliver(self, reply):
        if self.awaiting(reply):
            self.reply = reply

    def goto(self, url):
        self.views.append(url)
        self.page.url = self.redirect or url
        if self.awaiting is None:
            return
        if self.token == fixture.TOKEN:
            reply = self.send('GET', self.endpoint)
            reply.status = 200
            reply.json.return_value = {'data': self.api.doc}
        else:
            reply = self.send('GET', self.listing if url.endswith('list/demos/') else self.endpoint)
            reply.status = self.status
            reply.json.return_value = {'errors': ['permission denied']}
        self.deliver(reply)

    def role(self, role, **kw):
        el = Mock()
        el.count.return_value = 0
        if role == 'alert':
            def filtered(*, has_text):
                def wait(*, state):
                    if state != 'visible' or not has_text.fullmatch(self.denial):
                        raise RuntimeError('No visible permission denial')
                return Mock(wait_for=wait)
            el.filter.side_effect = filtered
        elif role == 'button' and kw['name'] == 'Save':
            el.click.side_effect = self.save
        elif role == 'button':
            el.click.side_effect = lambda: setattr(self, 'revealed', True)
        return el

    def save(self):
        i = self.offset
        # Use the value filled by the actual reader, not an independently invented reply.
        value = self.page.locator.return_value.fill.call_args.args[0]
        reply = self.send('POST', self.endpoint, self.payload(i, value))
        self.offset += 1
        self.api.doc['data']['value'] = value
        self.api.doc['metadata']['version'] = self.offset
        reply.status = 200
        reply.json.return_value = {'data': {'version': self.offset}}
        self.deliver(reply)


class BrowserContract(unittest.TestCase):
    def setUp(self):
        self.api = fixture.NativeApi()
        self.member = PageFixture(self.api, fixture.TOKEN)
        self.outsider = PageFixture(self.api, fixture.OUTSIDER_TOKEN)

    def session(self, page, write=False):
        session = bao.WebSession(page.page, bao.ISSUER, RECORD, install_member=write)
        session.token = page.token
        return session

    def record(self):
        return bao.ui_record(self.session(self.member, True), VALUES, 2, None)

    def test_explicit_create_and_update_cas(self):
        self.assertEqual(self.record(), VALUES[1])
        self.assertEqual(self.member.offset, 2)
        self.assertTrue(self.member.revealed)

    def test_wrong_update_cas_refused(self):
        self.member.payload = lambda i, value: {'options': {'cas': 0}, 'data': {'value': value}}
        with self.assertRaisesRegex(RuntimeError, 'before forwarding'):
            self.record()
        self.assertEqual(self.member.offset, 1)

    def test_missing_create_cas_refused(self):
        self.member.payload = lambda i, value: {'data': {'value': value}}
        with self.assertRaisesRegex(RuntimeError, 'before forwarding'):
            self.record()
        self.assertEqual(self.member.offset, 0)

    def test_bool_cas_extra_field_wrong_value_or_wrong_record_refused_before_forwarding(self):
        for bad in ('bool', 'extra', 'value', 'path'):
            with self.subTest(bad=bad):
                self.member = PageFixture(self.api, fixture.TOKEN)
                if bad == 'path':
                    self.member.endpoint += '-other'
                else:
                    self.member.payload = lambda i, v: {'options': {'cas': False if bad == 'bool' else i},
                        'data': {'value': 'other' if bad == 'value' else v}, **({'extra': 0} if bad == 'extra' else {})}
                with self.assertRaisesRegex(RuntimeError, 'before forwarding'):
                    self.record()
                self.assertFalse(self.member.forwarded)

    def test_no_second_save_without_fresh_permit(self):
        self.record()
        with self.assertRaisesRegex(RuntimeError, 'before forwarding'):
            self.member.send('POST', self.member.endpoint, self.member.payload(1, VALUES[1]))
        self.assertEqual(self.member.offset, 2)

    def test_lost_save_acknowledgment_spends_session(self):
        session = self.session(self.member, True)
        self.member.page.locator('field').fill(VALUES[0])
        # Forward the request but drop its reply at the browser I/O boundary.
        with patch.object(self.member, 'deliver'), self.assertRaisesRegex(RuntimeError, 'No matching'):
            session.save(0, VALUES[0])
        self.assertEqual(self.member.offset, 1)
        self.assertTrue(session.refused)
        for cas in (0, 1):
            with self.assertRaises(RuntimeError):
                session.save(cas, VALUES[cas])
        self.assertEqual(self.member.offset, 1)

    def test_recovery_and_outsider_deny_mutation_pre_and_post_login(self):
        for token in (None, fixture.TOKEN, fixture.OUTSIDER_TOKEN):
            for method in ('DELETE', 'POST', 'PUT', 'PATCH'):
                with self.subTest(method=method, logged_in=token is not None):
                    session = self.session(self.member)
                    session.token = token
                    with self.assertRaisesRegex(RuntimeError, 'before forwarding'):
                        self.member.send(method, self.member.endpoint, self.member.payload(0, 'fixture'))
                    self.assertTrue(session.refused)
        self.assertFalse(self.member.forwarded)

    def test_recovery_allows_login_posts_only_during_login(self):
        for method, url in [('POST', bao.ISSUER + '/login-actions/authenticate?fixture'),
                            ('PUT', bao.ORIGIN + '/v1/auth/' + bao.AUTH + '/oidc/auth_url')]:
            with self.subTest(method=method):
                session = self.session(self.member)
                session.token = None
                self.member.send(method, url)
                session.token = fixture.TOKEN
                self.member.send('POST', bao.ORIGIN + '/v1/sys/capabilities-self')
                with self.assertRaisesRegex(RuntimeError, 'before forwarding'):
                    self.member.send(method, url)

    def test_original_digest_and_current_record_required_before_reveal(self):
        for bad in ('digest', 'other path', 'historic version'):
            with self.subTest(bad=bad):
                self.member = PageFixture(self.api, fixture.TOKEN)
                digest = '0' * 64
                if bad != 'digest':
                    digest = bao.sha(fixture.ORIGINAL.encode())
                    self.member.endpoint += '-other' if bad == 'other path' else '?version=2'
                with self.assertRaises(RuntimeError):
                    bao.ui_record(self.session(self.member), None, 2, digest)
                self.assertFalse(self.member.revealed)
                self.assertEqual(self.member.offset, 0)

    def workflow(self, source=None, record=RECORD, shared_password=False):
        restore = source is not None
        pages = iter([self.outsider.page, self.member.page])

        @contextmanager
        def page():
            yield next(pages)

        def login(opened, actor, issuer):
            who = self.member if actor[0] == 'member' else self.outsider
            self.assertIs(opened, who.page)
            opened.context.route.assert_called_once()  # before either login, includes popup
            return who.token

        request = {'invocation': {'binding': {'phase': 'RESTORE' if restore else 'INSTALL',
                                              'generationId': fixture.TARGET if restore else fixture.SOURCE}},
                   'artifactDirectory': 'unused', 'sourceOracle': source, 'context': {
                       'member': fixture.MEMBER, 'outsider': fixture.OUTSIDER,
                       'principalGroupId': fixture.GROUP_ID, 'bundle': {'sha256': 'b' * 64}, 'observerToken': None}}
        with (patch.object(fixture, 'RECORD', RECORD),
              patch.object(bao, 'pin', return_value=fixture.OBSERVER_TOKEN.encode()),
              patch.object(bao, 'credentials', side_effect=lambda a: (a['actor'], 'shared' if shared_password else
                           a['actor']+'-synthetic-password', {'seed': a['actor']})),
              patch.object(bao, 'ui_login', side_effect=login)):
            return bao.workflow(request, 'WEB', self.api, Mock(page=page), None, restore, record)

    def test_shared_password_refused_before_ui_login(self):
        with self.assertRaises(RuntimeError):
            self.workflow(shared_password=True)
        self.assertFalse(self.member.forwarded or self.outsider.forwarded)
        self.member.page.context.route.assert_not_called()
        self.outsider.page.context.route.assert_not_called()

    def test_api_only_outsider_denial_refused(self):
        self.outsider.denial = 'Service unavailable'
        with self.assertRaisesRegex(RuntimeError, 'No visible permission denial'):
            self.workflow()
        self.assertTrue(self.member.revealed)  # actual record already exists at the denial decision
        self.assertEqual(self.api.revoked, {fixture.OUTSIDER_TOKEN, fixture.TOKEN})

    def test_expired_outsider_cannot_pass_visible_403(self):
        original_call = self.api.call

        def call(method, path, token=None, *args, **kwargs):
            doc = original_call(method, path, token, *args, **kwargs)
            if (token == fixture.OUTSIDER_TOKEN and path == '/v1/auth/token/lookup-self' and
                    len(self.outsider.views) == 2):
                doc['data']['ttl'] = 0
            return doc

        with patch.object(self.api, 'call', side_effect=call), self.assertRaises(RuntimeError):
            self.workflow()
        self.assertEqual(len(self.outsider.views), 2)

    def test_denial_rejects_foreign_session_frame_record_redirect_leak_or_non403(self):
        for defect in ('token', 'frame', 'record', 'login', 'indirect', 'disclosed', '200'):
            with self.subTest(defect=defect):
                page = PageFixture(self.api, fixture.OUTSIDER_TOKEN)
                session = self.session(page)
                if defect == 'token':
                    session.token = fixture.TOKEN
                elif defect == 'frame':
                    page.frame = object()
                elif defect == 'record':
                    page.endpoint += '-other'
                elif defect == 'login':
                    page.redirect = bao.UI + 'vault/auth'
                elif defect == 'indirect':
                    page.request_predecessor = object()
                elif defect == 'disclosed':
                    page.page.get_by_text.return_value.count.return_value = 1
                else:
                    page.status = 200
                with self.assertRaises(RuntimeError):
                    bao.ui_denials(session, VALUES[1])

    def test_unchanged_oracle_two_denials_and_no_recovery_writes(self):
        source = self.workflow()
        self.assertEqual(self.member.offset, 2)
        original = deepcopy(source)
        self.api.revoked.clear()
        self.api.calls.clear()
        self.outsider = PageFixture(self.api, fixture.OUTSIDER_TOKEN)
        self.member = PageFixture(self.api, fixture.TOKEN)
        self.assertIs(self.workflow(source), source)
        self.assertEqual(source, original)
        self.assertEqual(source['path'], RECORD)
        self.assertEqual(self.outsider.forwarded, [('GET', self.outsider.listing), ('GET', self.outsider.endpoint)])
        self.assertEqual(self.member.forwarded, [('GET', self.member.endpoint)])
        self.assertTrue(self.member.revealed)
        self.assertEqual({(m, p) for m, p, *_ in self.api.calls if m not in ('GET', 'LIST')},
                         {('POST', '/v1/sys/capabilities-self'), ('POST', '/v1/auth/token/revoke-self')})
        self.member = PageFixture(self.api, fixture.TOKEN)
        self.outsider = PageFixture(self.api, fixture.OUTSIDER_TOKEN)
        with self.assertRaises(RuntimeError):
            self.workflow(source, record=RECORD.replace('000', '111'))
        self.outsider.page.context.route.assert_not_called()  # refused before login, not a later timeout
