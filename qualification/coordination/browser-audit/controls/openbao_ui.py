"""Isolated contract controls for the shared native Bao reader. No I/O to a product."""
from contextlib import contextmanager
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'runners'))
import keykeeper_bao as bao
import test_keykeeper_bao as fixture  # reuse only public synthetic API/actors

RECORD = fixture.RECORD.replace('-cli-', '-ui-')
VALUES = ['synthetic version one', 'synthetic version two']


class BrowserContract(unittest.TestCase):
    def record(self, create_options, update_cas):
        # Only the wire replies are prescribed here. Exercise the reader's actual
        # event predicates, request inspection, version/value and reveal checks.
        endpoint = bao.ORIGIN + '/v1/' + bao.data_path(RECORD)
        replies = []
        for i, options in enumerate((create_options, {'options': {'cas': update_cas}})):
            reply = Mock(status=200, url=endpoint)
            reply.request.method = 'POST'
            reply.request.post_data_json = {'data': {'value': VALUES[i]}, **options}
            reply.json.return_value = {'data': {'version': i + 1}}
            replies.append(reply)
        read = Mock(status=200, url=endpoint)
        read.request.method = 'GET'
        read.json.return_value = {'data': {'data': {'value': VALUES[1]}, 'metadata': {
            'version': 2, 'destroyed': False, 'deletion_time': ''}}}
        replies.append(read)

        @contextmanager
        def expect_response(predicate):
            reply = replies.pop(0)
            self.assertTrue(predicate(reply))
            yield Mock(value=reply)

        page = Mock(expect_response=expect_response)
        actual = bao.ui_record(page, RECORD, VALUES, 2, False)
        self.assertFalse(replies)
        page.get_by_text.assert_called_once_with(VALUES[1], exact=True)
        page.get_by_text.return_value.wait_for.assert_called_once_with(state='visible')
        return actual

    def test_explicit_create_and_update_cas(self):
        self.assertEqual(self.record({'options': {'cas': 0}}, 1), VALUES[1])

    def test_wrong_update_cas_refused(self):
        with self.assertRaises(RuntimeError):
            self.record({'options': {'cas': 0}}, 0)

    def test_missing_create_cas_refused(self):
        with self.assertRaises(RuntimeError):
            self.record({}, 1)

    def test_api_only_outsider_denial_refused(self):
        # Model successful caller authentication, valid observer readbacks and
        # genuine ACL responses, but no post-login UI evidence for the outsider.
        api = fixture.NativeApi()

        class NoDenialScreen:
            def __getattr__(self, name):
                raise RuntimeError('No post-login browser evidence')

        pages = iter([NoDenialScreen(), object()])

        @contextmanager
        def page():
            yield next(pages)

        def member_record(_, path, values, version, restore):
            self.assertEqual((path, version, restore), (RECORD, 2, False))
            api.doc['data']['value'] = values[1]
            return values[1]

        request = {'invocation': {'binding': {'phase': 'INSTALL', 'generationId': fixture.SOURCE}},
                   'artifactDirectory': 'unused', 'sourceOracle': None, 'context': {
                       'member': fixture.MEMBER, 'outsider': fixture.OUTSIDER,
                       'principalGroupId': fixture.GROUP_ID, 'bundle': {'sha256': 'b' * 64},
                       'observerToken': None}}
        with (patch.object(fixture, 'RECORD', RECORD),
              patch.object(bao, 'pin', return_value=fixture.OBSERVER_TOKEN.encode()),
              patch.object(bao, 'credentials', side_effect=lambda a: (a['actor'], '', {'seed': a['actor']})),
              patch.object(bao, 'ui_login', side_effect=[fixture.OUTSIDER_TOKEN, fixture.TOKEN]),
              patch.object(bao, 'ui_record', side_effect=member_record),
              self.assertRaisesRegex(RuntimeError, 'No post-login browser evidence')):
            bao.workflow(request, 'WEB', api, Mock(page=page), None, False, RECORD)


if __name__ == '__main__':
    unittest.main()
