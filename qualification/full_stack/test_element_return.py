"""Stock Element X return from its own browser, shared by chat and calls."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from failure_steps import client_step, step_exit

FILE = Path(__file__).resolve().parents[1]/'journeys/element/android.py'
spec = importlib.util.spec_from_file_location('element_phone', FILE)
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


def ui(package, *labels):
    return [dict(package=package, text=label) for label in labels]


class ReturnFromBrowser(unittest.TestCase):
    def test_chrome_splash_is_not_a_tab_and_certificate_error_is_terminal(self):
        phone=Mock()
        phone.nodes.side_effect=[ui('com.android.chrome',''),
                                 ui('com.android.chrome','Use without an account'),
                                 ui('com.android.chrome','View site information')]
        with patch.object(client.time,'sleep'):
            client.wait_chrome(phone,{client.host('auth')})
        phone.tap.assert_called_once_with('Use without an account')
        self.assertEqual(phone.nodes.call_count,3)
        phone.nodes.side_effect=[ui('com.android.chrome','Your connection is not private',client.host('auth'))]
        with self.assertRaisesRegex(RuntimeError,'refused HTTPS'):
            client.wait_chrome(phone,{client.host('auth')})
        self.assertEqual(phone.tap.call_count,1)

    def test_returns_from_known_launcher_once_after_tab_approval(self):
        phone = Mock(adb=['env'])
        phone.cmd.return_value = b'12345'
        launcher = ui('com.android.launcher3', 'Home')
        chrome = ui('com.android.chrome', 'Connection is secure', client.host('auth'))
        phone.nodes.side_effect = [chrome, launcher, launcher, launcher,
                                   ui(client.PKG, 'Choose how to receive notifications', 'Not now'),
                                   ui(client.PKG, 'Chats', 'Start chat')]
        process = Mock()
        process.poll.return_value = 0
        with patch.object(client.sp, 'Popen', return_value=process) as start, \
             patch.object(client, 'edit_field'), patch.object(client.time, 'sleep'), \
             patch.object(client.time, 'monotonic', side_effect=range(0, 240, 6)):
            client.home(phone, {})
        start.assert_called_once()
        self.assertEqual(phone.type.call_count, 1)
        self.assertEqual([args[0] for args, _ in phone.tap.call_args_list],
                         ['Sign in manually', 'Clear', 'Continue', 'Not now'])
        self.assertEqual(phone.shell.call_count, 2)
        self.assertIn('android.intent.category.LAUNCHER', phone.shell.call_args.args)
        self.assertEqual(phone.shell.call_args.args[-1], client.PKG+'/.MainActivity')

    def test_failed_consent_never_reopens_or_replays_signin(self):
        phone = Mock(adb=['env'])
        phone.cmd.return_value = b'12345'
        phone.nodes.side_effect = [ui('com.android.chrome', 'Connection is secure', client.host('auth')),
                                   ui('com.android.launcher3', 'Home')]
        process = Mock()
        process.poll.return_value = 34
        steps = []
        with patch.object(client.sp, 'Popen', return_value=process), patch.object(client, 'edit_field'):
            with self.assertRaisesRegex(RuntimeError, 'sign-in failed'):
                client.home(phone, {}, mark=steps.append)
        self.assertEqual(steps[-1], 'tab-consent')
        self.assertEqual(phone.shell.call_count, 1)
        self.assertEqual(phone.type.call_count, 1)

    def test_foreign_labels_cannot_supply_app_state_or_leak_text(self):
        for tree, label in [(ui('com.android.chrome', 'Chats', 'Start chat'), 'return-browser'),
                            (ui('other', 'private'), 'return-other'),
                            (ui(client.PKG, 'Confirm your digital identity'), 'return-verification')]:
            self.assertEqual(client.return_view(tree), label)
            for name, prefix in [('element', ''), ('livekit', 'phone-')]:
                case = name, 'stock-android'
                self.assertEqual(client_step(case, step_exit(case, prefix+label)), prefix+label)
