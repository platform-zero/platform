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
    return [dict(base, **{'resource-id':phone.PKG+':id/server_edit_text', 'text':address}),
            dict(base, **{'resource-id':phone.PKG+':id/next_btn', 'bounds':bounds})]


class NativeSSO(unittest.TestCase):
    def test_reset_requires_two_separate_confirmations_and_never_retries(self):
        case=('seafile','stock-android')
        for stage in ('seadroid-reset','chrome-reset'):
            self.assertEqual(client_step(case,step_exit(case,stage)),stage)
        commands=[call('shell','-T','pm','clear',pkg,timeout=60)
                  for pkg in (phone.PKG,'org.chromium.chrome')]
        for index in (0,1):
            for failure in (b'',b'Failed',b'Success\nFailed',TimeoutError()):
                d=Mock();marks=[];d.cmd.side_effect=[b'Success\n']*index+[failure]
                with self.assertRaises((RuntimeError,TimeoutError)):
                    phone.account_form(d,mark=marks.append)
                self.assertEqual(marks,['seadroid-reset','chrome-reset'][:index+1])
                self.assertEqual(d.cmd.call_args_list,commands[:index+1])
                d.shell.assert_not_called()
        d=Mock();marks=[];d.cmd.return_value=b'Success\r\n';d.shell.return_value=b'Status: failed'
        with patch.object(phone,'initialize_chrome') as setup,self.assertRaisesRegex(RuntimeError,'activity refused'):
            phone.account_form(d,mark=marks.append)
        setup.assert_called_once()
        self.assertEqual(setup.call_args.args,(d,))
        self.assertEqual(marks,['seadroid-reset','chrome-reset','open'])
        self.assertEqual(d.cmd.call_args_list,commands)
        d.shell.assert_called_once()

    def test_resume_can_cross_missing_trees_without_another_launch_or_grant(self):
        d=Mock(adb=['env']);d.cmd.return_value=b'1234'
        controller='com.android.permissioncontroller'
        grant=[{'package':controller,'resource-id':controller+':id/permission_'+op+'_button',
                'enabled':'true','bounds':box} for op,box in [('allow','[10,20][70,80]'),('deny','[20,100][80,180]')]]
        missing=RuntimeError('Android accessibility tree unavailable')
        ready=[{'package':phone.PKG,'resource-id':'app:id/tabs_library'}]
        d.nodes.side_effect=[missing,grant,missing,grant,ready]
        with patch.object(phone,'account_form',return_value=(200,300)),patch.object(phone,'wait_chrome'), \
             patch.object(phone.sp,'run') as browser,patch.object(phone.time,'sleep'):
            phone.sso_login(d,{},'reader')
        browser.assert_called_once()
        self.assertEqual(browser.call_args.args[0],['node',HERE/'phone-sso.cjs','1234','reader'])
        d.cmd.assert_called_with('forward','--remove','tcp:1234')
        self.assertEqual(d.shell.call_args_list,[call('input','tap',200,300)]+[call('input','keyevent','KEYCODE_APP_SWITCH')]*2+
                         [call('input','tap',50,140)])
        d.tap.assert_not_called()
        for tree in (grant[:1],grant+grant,[dict(grant[1],enabled='false')]):
            with self.assertRaises(RuntimeError):phone.libraries(d,tree,False)
        self.assertEqual(phone.libraries(d,[dict(grant[1],package='other'),dict(ready[0],package='other')],False),(False,False))
        self.assertEqual(d.shell.call_count,4)

    def test_revocation_requires_a_settled_preview_and_new_file_specific_denial(self):
        import hashlib
        payload='a'*256+'\n'
        data={'file':'saved','uncached':'fresh','repo':'original','sha256':hashlib.sha256(payload.encode()).hexdigest()}
        def node(name,y):return dict(package=phone.PKG,text=name,enabled='true',bounds=f'[2,{y}][306,{y+40}]')
        listing=[node('saved',110),node('fresh',180)]
        body=dict(node(payload,90),**{'resource-id':phone.PKG+':id/textView'})
        preview=[node('saved',35),body]
        for fail in ('','cache','stale','grant','early','tap','outage','mixed','download'):
            d=Mock();marks=[];d.shell.return_value=b'123\n'
            ask=Mock(return_value={'revoked':fail!='grant'})
            moved=[listing[0],node('fresh',200)]
            final=list(reversed(moved))
            d.nodes.side_effect=[listing,[],preview,RuntimeError('Android accessibility tree unavailable'),
                                 preview,preview,listing,listing,listing,moved,final]
            if fail=='tap':d.tap.side_effect=TimeoutError('uncertain tap')
            after={'outage':set(),'mixed':{403,200}}.get(fail,{403})
            with (self.subTest(fail),patch.object(phone.time,'sleep'),
                  patch.object(phone,'file_status',side_effect=[{403} if fail=='stale' else set(),
                               {403} if fail=='early' else set(),after]),
                  patch.object(phone,'transferred',side_effect=[fail=='cache',None,fail=='download'])):
                if fail:
                    with self.assertRaises((RuntimeError,TimeoutError)):phone.revoke(d,data,'server',ask,marks.append)
                else:
                    self.assertEqual(phone.revoke(d,data,'server',ask,marks.append),403)
                    case=('seafile','stock-android')
                    self.assertEqual(marks,['revoke-grant','uncached-revocation','revoked-request'])
                    for stage in marks:self.assertEqual(client_step(case,step_exit(case,stage)),stage)
                self.assertEqual(d.shell.call_args_list.count(call('input','keyevent',4)),1)
                self.assertEqual(ask.call_count,int(fail not in ('cache','stale')))
                if fail in ('cache','stale','grant','early'):d.tap.assert_not_called()
                else:d.tap.assert_called_once_with('fresh',package=phone.PKG,nodes=final)
        for wrong in (dict(body,package='other'),dict(body,text=''),dict(body,**{'resource-id':'other'})):
            self.assertFalse(phone.rendered_preview([wrong],data['sha256']))
        self.assertTrue(phone.rendered_preview([dict(body,text=payload[:-1])],data['sha256']))
        for bad in ([body,body],[dict(body,text='b'*256)],[dict(body,text=payload+'\n')]):
            with self.assertRaises(RuntimeError):phone.rendered_preview(bad,data['sha256'])
        for tree in (listing*2,[listing[0],dict(listing[1],enabled='false')]):
            d=Mock();d.nodes.return_value=tree
            with self.assertRaises(RuntimeError):phone.reader_view(d,data,'open')
            d.tap.assert_not_called()
        d=Mock();d.nodes.return_value=listing
        with patch.object(phone.time,'monotonic',side_effect=[0,1,2,26]),patch.object(phone.time,'sleep'),self.assertRaises(RuntimeError):
            phone.reader_view(d,data,'open')
        d.tap.assert_not_called()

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
        # Device.nodes returns ElementTree nodes, not dictionaries.
        from xml.etree.ElementTree import Element
        d.nodes.side_effect=[[Element('node',n) for n in form()] for _ in range(2)]
        with patch.object(phone.time,'sleep'):
            self.assertEqual(phone.stable_next(d,'https://files.example'), (360,350))
        d.nodes.side_effect=[form(),form()]
        with patch.object(phone.time,'monotonic',side_effect=[0,1,2,25]),patch.object(phone.time,'sleep'),self.assertRaises(RuntimeError):
            phone.stable_next(d,'https://files.example')
        for tree in (form(address='https://another.example'), form()+form(), form()+[dict(form()[1],enabled='false')],
                     [form()[0],form()[1]|{'resource-id':'other:id/next_btn'}]):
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
        def tree(label):return [dict(package='org.chromium.chrome',text=label,enabled='true',clickable='true',
                                    bounds='[10,20][80,160]',**{'resource-id':'org.chromium.chrome:id/signin_fre_dismiss_button'})]
        d.nodes.side_effect=[tree('Use without an account'), tree('Continue without an account'),
                             tree('View site information')+tree('No thanks')]
        with patch.object(phone.time,'sleep'):
            phone.wait_chrome(d,{'files.example'})
        d.tap.assert_not_called();d.shell.assert_called_once_with('input','tap',45,90)
        self.assertEqual(d.nodes.call_count,3)

        from android_ui import offline_welcome
        welcome=tree('Welcome to Chrome')
        button=dict(tree('Continue')[0],clickable='true',**{'resource-id':'org.chromium.chrome:id/signin_fre_continue_button'})
        first=welcome+[button]
        self.assertIs(offline_welcome(first),button)
        for extra in [button,dict(button,text='Sign in'),{'package':'org.chromium.chrome','class':'android.webkit.WebView'},
                      dict(button,text='By continuing, you agree to the Terms of Service.'),dict(button,text='',checkable='true'),
                      dict(button,text='someone',**{'resource-id':'org.chromium.chrome:id/signin_fre_selected_account'})]:
            self.assertIsNone(offline_welcome(first+[extra]))
        for change in [{'resource-id':'other'},dict(package='other'),dict(enabled='false'),dict(clickable='false')]:
            self.assertIsNone(offline_welcome(welcome+[dict(button,**change)]))
        d.reset_mock();d.nodes.side_effect=[first+tree('By continuing, you agree to the Terms of Service.')]
        with self.assertRaises(phone.ChromeRefusal) as err:phone.wait_chrome(d,{'files.example'})
        self.assertEqual(err.exception.stage,'chrome-terms')
        d.shell.assert_not_called();d.tap.assert_not_called()
        d.reset_mock();d.nodes.side_effect=[first,first,tree('View site information')]
        with patch.object(phone.time,'sleep'):phone.wait_chrome(d,{'files.example'})
        d.shell.assert_called_once_with('input','tap',45,90)

    def test_chrome_refusal_never_repeats_next_or_launches_an_issuer(self):
        case=('seafile','stock-android')
        chrome='org.chromium.chrome'
        for stage,tree in [('chrome-native',form()),
                           ('chrome-trust',[dict(package=chrome,text='Privacy error')]),
                           ('chrome-setup',[dict(package=chrome,text='Use without an account',enabled='true',clickable='true',
                                                 bounds='[10,20][80,160]',**{'resource-id':chrome+':id/signin_fre_dismiss_button'})]),
                           ('chrome-no-tree',RuntimeError('Android accessibility tree unavailable'))]:
            d=Mock()
            d.nodes.side_effect=[tree,tree]
            with self.subTest(stage), patch.object(phone,'account_form',return_value=(360,350)), \
                 patch.object(phone.time,'monotonic',side_effect=[0,1,2,66]), patch.object(phone.time,'sleep'), \
                 patch.object(phone.sp,'run') as issuer, self.assertRaises(phone.ChromeRefusal) as denied:
                phone.sso_login(d,{},'outsider')
            self.assertEqual(denied.exception.stage,stage)
            self.assertEqual(d.shell.call_args_list,[call('input','tap',360,350)]+[call('input','tap',45,90)]*int(stage=='chrome-setup'))
            d.tap.assert_not_called()
            d.cmd.assert_not_called()
            issuer.assert_not_called()
            code=step_exit(case, stage)
            self.assertTrue(40<=code<72)
            self.assertEqual(client_step(case,code),stage)
            self.assertEqual(step_exit(('seafile','web'),stage),1)
