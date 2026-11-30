"""Offline predicate/locator controls only. No execute(), credentials, Playwright or case files."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('ha_browser', Path(__file__).with_name('homeassistant-browser.py'))
ha = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ha)
HOME = 'https://home.p0.home.arpa/'


class BrowserControls(unittest.TestCase):
    def test_signed_in_original_regular_user(self):
        page = Mock()
        page.evaluate.return_value = {'id': 'expected', 'is_owner': False, 'is_admin': False}
        ha.actor(page, 'expected', owner=False)
        for change in ({'id': 'someone-else'}, {'is_owner': True}, {'is_admin': True}, {'is_admin': 0}):
            with self.subTest(change=change), self.assertRaises(ha.a.Refused):
                page.evaluate.return_value = {'id': 'expected', 'is_owner': False, 'is_admin': False, **change}
                ha.actor(page, 'expected', owner=False)

    def test_never_fill_onboarding_or_issuer_form(self):
        for url in (HOME + 'onboarding.html', 'https://auth.p0.home.arpa/auth/authorize'):
            page = Mock(url=url)
            with self.subTest(url=url), self.assertRaises(ha.a.Refused):
                ha.login(page, HOME, {}, 'expected', owner=True)
            page.locator.return_value.locator.return_value.fill.assert_not_called()

    def test_drawer_needs_original_visible_text_not_another_event(self):
        native = dict(originalRecorderEvent='t0', originalNotificationId='n0',
                      originalNotificationMessage='Original recorder event t0 notification n0')
        for displayed in (native['originalNotificationMessage'], 'Original recorder event t1 notification n1'):
            page = Mock()
            page.evaluate.return_value = ['n0']
            drawer = page.locator.return_value
            def locate(text, *, exact):
                node = Mock()
                if not exact or displayed != text:
                    node.wait_for.side_effect = TimeoutError
                return node
            drawer.get_by_text.side_effect = locate
            if displayed == native['originalNotificationMessage']:
                ha.visible_notification(page, native)
            else:
                with self.assertRaises(TimeoutError):
                    ha.visible_notification(page, native)
            page.locator.assert_called_once_with('hass-notification-drawer')
        for ids in ([], ['n1'], ['n0', 'n1']):
            page = Mock()  # locator would find the original text
            page.evaluate.return_value = ids
            with self.subTest(ids=ids), self.assertRaises(ha.a.Refused):
                ha.visible_notification(page, native)
        with self.assertRaises(ha.a.Refused):
            ha.visible_notification(Mock(), {**native, 'originalNotificationId': 'n1'})

    def test_result_label_is_not_a_readable_original_state(self):
        entity = 'input_boolean.private_result'
        original = {'states': [{'entityId': entity, 'state': 'on'}]}
        page = Mock()
        page.evaluate.return_value = [entity, 'on', 'Private automated result']
        ha.visible_result(page, original)
        for row in (None, [entity, 'off', 'Private automated result'],
                    ['other', 'on', 'Private automated result']):
            with self.subTest(row=row), self.assertRaises(ha.a.Refused):
                page.evaluate.return_value = row
                ha.visible_result(page, original)

    def test_denial_requires_permission_not_text_alone(self):
        for code, panel, ok in [('unauthorized', False, True), ('allowed', False, False),
                                ('connection_lost', False, False), ('unauthorized', True, False)]:
            page = Mock()
            page.locator.return_value.is_visible.return_value = panel
            page.evaluate.side_effect = [{'id': 'expected', 'is_admin': False, 'is_owner': False}, code]
            if ok:
                ha.denied_users(page, HOME, {'outsiderId': 'expected'})
            else:
                with self.subTest(code=code, panel=panel), self.assertRaises(ha.a.Refused):
                    ha.denied_users(page, HOME, {'outsiderId': 'expected'})

    @unittest.expectedFailure
    def test_current_transport_cannot_follow_required_private_issuer(self):
        # Isolate the actual A12 interceptor from private case/transport admission.
        host = 'home.p0.home.arpa'
        page = Mock()
        with patch.object(ha.a, 'case_host', return_value=host):
            ha.a.limit_browser(page, host, request={})
        rule = page.route.call_args.args[1]
        route = Mock()
        route.request.url = 'https://auth.p0.home.arpa/realms/p0v3/protocol/openid-connect/auth'
        rule(route)
        route.continue_.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
