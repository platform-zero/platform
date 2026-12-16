"""Stock SeaDroid: exercise only the transition to the app's own Chrome tab."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import call, Mock, patch

from failure_steps import client_step, step_exit

HERE = Path(__file__).resolve().parents[1] / 'journeys/seafile'
spec = importlib.util.spec_from_file_location('seafile_phone', HERE/'android_vm.py')
phone = importlib.util.module_from_spec(spec)
with patch.object(sys, 'path', [str(HERE), *sys.path]):
    spec.loader.exec_module(phone)


def form(bounds='[20,300][700,400]', address='https://files.example'):
    base = {'package':phone.PKG, 'enabled':'true'}
    return [dict(base, **{'resource-id':'app:id/server_edit_text', 'text':address}),
            dict(base, **{'resource-id':'app:id/next_btn', 'bounds':bounds})]


class NativeSSO(unittest.TestCase):
    def test_reset_requires_two_separate_confirmations_and_never_retries(self):
        case=('seafile','stock-android')
        for stage in ('seadroid-reset','chrome-reset'):
            self.assertEqual(client_step(case,step_exit(case,stage)),stage)
        commands=[call('shell','-T','pm','clear',pkg,timeout=60)
                  for pkg in (phone.PKG,'com.android.chrome')]
        for index in (0,1):
            for failure in (b'',b'Failed',b'Success\nFailed',TimeoutError()):
                d=Mock();marks=[];d.cmd.side_effect=[b'Success\n']*index+[failure]
                with self.assertRaises((RuntimeError,TimeoutError)):
                    phone.account_form(d,mark=marks.append)
                self.assertEqual(marks,['seadroid-reset','chrome-reset'][:index+1])
                self.assertEqual(d.cmd.call_args_list,commands[:index+1])
                d.shell.assert_not_called()
        d=Mock();marks=[];d.cmd.return_value=b'Success\r\n';d.shell.return_value=b'Status: failed'
        with self.assertRaisesRegex(RuntimeError,'activity refused'):
            phone.account_form(d,mark=marks.append)
        self.assertEqual(marks,['seadroid-reset','chrome-reset','open'])
        self.assertEqual(d.cmd.call_args_list,commands)
        d.shell.assert_called_once()

    def test_resume_can_cross_missing_trees_without_another_launch_or_grant(self):
        d=Mock(adb=['env']);d.cmd.return_value=b'1234'
        grant=[{'resource-id':'android:id/permission_allow_button'}]
        missing=RuntimeError('Android accessibility tree unavailable')
        ready=[{'package':phone.PKG,'resource-id':'app:id/tabs_library'}]
        d.nodes.side_effect=[missing,grant,missing,grant,ready]
        with patch.object(phone,'account_form',return_value=(200,300)),patch.object(phone,'wait_chrome'), \
             patch.object(phone.sp,'run') as browser,patch.object(phone.time,'sleep'):
            phone.sso_login(d,{},'reader')
        browser.assert_called_once()
        self.assertEqual(d.shell.call_args_list,[call('input','tap',200,300)]+[call('input','keyevent','KEYCODE_APP_SWITCH')]*2)
        d.tap.assert_called_once_with('permission_allow_button')

    def test_keyboard_back_only_once_and_only_when_shown(self):
        d = Mock()
        d.shell.return_value=b''
        phone.hide_keyboard(d)
        self.assertEqual(d.shell.call_count, 1)
        d.shell.side_effect=[b'shown', b'', b'shown', b'']
        with patch.object(phone.time,'sleep'):
            phone.hide_keyboard(d)
        self.assertEqual(d.shell.call_args_list.count(call('input','keyevent',4)), 1)
        d.shell.side_effect=None
        d.shell.return_value=b'shown'
        with patch.object(phone.time,'monotonic',side_effect=[0,7]), self.assertRaisesRegex(RuntimeError, 'keyboard'):
            phone.hide_keyboard(d)
        self.assertEqual(d.shell.call_args_list.count(call('input','keyevent',4)), 2)

    def test_fresh_address_and_button_are_verified_in_two_settled_trees(self):
        d=Mock()
        d.nodes.side_effect=[form('[0,300][730,400]'), form('[20,290][700,390]'), form(),
                             RuntimeError('Android accessibility tree unavailable'), form(), form()]
        with patch.object(phone.time,'sleep'):
            self.assertEqual(phone.stable_next(d,'https://files.example'), (360,350))
        self.assertEqual(d.nodes.call_count, 6)
        for tree in (form(address='https://another.example'), form()+form()):
            d.nodes.side_effect=[form(), tree]
            with patch.object(phone.time,'sleep'), self.assertRaises(RuntimeError):
                phone.stable_next(d,'https://files.example')
        d.shell.assert_not_called()

    def test_outsider_absence_needs_a_native_listing_and_refuses_either_private_library(self):
        d=Mock()
        data={'down':'web-file','up':'phone-file'}
        empty=dict(package=phone.PKG,text='You have no libraries yet')
        d.nodes.side_effect=[[dict(empty,package='other')],RuntimeError('Android accessibility tree unavailable'),[empty]]
        with patch.object(phone.time,'sleep'):phone.outsider_listing(d,data)
        self.assertEqual(d.nodes.call_count,3)
        for name in data.values():
            d.nodes.side_effect=[[empty,dict(empty,text=name)]]
            with self.assertRaisesRegex(RuntimeError,'private library'):phone.outsider_listing(d,data)
        d.tap.assert_not_called()
        d.shell.assert_not_called()
        case=('seafile','stock-android')
        for key in ('outsider-listing','outsider-denial'):
            self.assertEqual(client_step(case,step_exit(case,key)),key)

    def test_first_run_lag_and_web_content_do_not_authorize_another_tap(self):
        d=Mock()
        def tree(label):return [dict(package='com.android.chrome',text=label)]
        d.nodes.side_effect=[tree('Use without an account'), tree('Continue without an account'),
                             tree('View site information')+tree('No thanks')]
        with patch.object(phone.time,'sleep'):
            phone.wait_chrome(d,{'files.example'})
        d.tap.assert_called_once_with('Use without an account')
        self.assertEqual(d.nodes.call_count,3)

    def test_chrome_refusal_never_repeats_next_or_launches_an_issuer(self):
        case=('seafile','stock-android')
        chrome='com.android.chrome'
        for stage,tree in [('chrome-native',form()),
                           ('chrome-trust',[dict(package=chrome,text='Privacy error')]),
                           ('chrome-setup',[dict(package=chrome,text='Use without an account')]),
                           ('chrome-no-tree',RuntimeError('Android accessibility tree unavailable'))]:
            d=Mock()
            d.nodes.side_effect=[tree,tree]
            with self.subTest(stage), patch.object(phone,'account_form',return_value=(360,350)), \
                 patch.object(phone.time,'monotonic',side_effect=[0,1,2,66]), patch.object(phone.time,'sleep'), \
                 patch.object(phone.sp,'run') as issuer, self.assertRaises(phone.ChromeRefusal) as denied:
                phone.sso_login(d,{},'outsider')
            self.assertEqual(denied.exception.stage,stage)
            d.shell.assert_called_once_with('input','tap',360,350)
            self.assertEqual(d.tap.call_count, int(stage=='chrome-setup'))
            d.cmd.assert_not_called()
            issuer.assert_not_called()
            code=step_exit(case, stage)
            self.assertTrue(40<=code<72)
            self.assertEqual(client_step(case,code),stage)
            self.assertEqual(step_exit(('seafile','web'),stage),1)
