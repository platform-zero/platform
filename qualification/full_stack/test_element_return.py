"""Stock Element X return from its own browser, shared by chat and calls."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from failure_steps import client_step, step_exit

FILE = Path(__file__).resolve().parents[1]/'journeys/element/android.py'
spec = importlib.util.spec_from_file_location('element_phone', FILE)
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


def ui(package, *labels):
    return [dict(package=package, text=label) for label in labels]


def server(x=0,host=client.HOST):
    return [dict(package=client.PKG,text=host,enabled='true',bounds='[0,40][160,60]',**{'class':'android.widget.EditText'}),
            dict(package=client.PKG,text='Continue',enabled='true',bounds=f'[{x},80][200,110]')]


def focused():
    return [dict(server()[0],text='',focused='true')]


class ReturnFromBrowser(unittest.TestCase):
    def test_focus_has_to_return_before_typing_and_never_replays_tap(self):
        phone=Mock()
        idle=[dict(focused()[0],focused='false')]
        phone.nodes.side_effect=[idle,idle,focused()]
        with patch.object(client.time,'sleep'):
            client.focus_empty_field(phone,client.time.monotonic()+16)
        phone.shell.assert_called_once_with('input','tap',80,50)
        phone.reset_mock();phone.nodes.side_effect=[focused()]
        with patch.object(client.time,'monotonic',side_effect=[2,17]),self.assertRaises(RuntimeError):
            client.focus_empty_field(phone,16)
        phone.shell.assert_not_called()
        for tree,recovery in [(focused(),True),(server(),False),(focused()*2,False)]:
            phone.nodes.side_effect=[tree]
            with self.assertRaises(RuntimeError):client.focus_empty_field(phone,client.time.monotonic()+16,recovery=recovery)
        phone.shell.assert_not_called()
        phone.type.assert_not_called()

    def test_server_submission_requires_a_stable_control_on_the_original_host_form(self):
        phone=Mock();final=server(20)[::-1]
        phone.nodes.side_effect=[server(),server(20),final]
        phone.tap.side_effect=RuntimeError('uncertain action')
        with self.assertRaisesRegex(RuntimeError,'uncertain action'):client.submit_server(phone)
        phone.tap.assert_called_once_with('Continue',package=client.PKG,nodes=final)
        for bad in (server(host='other.invalid'),server()*2,server()+[server()[1]],server()[:1]):
            phone.reset_mock();phone.nodes.side_effect=[server(),bad]
            with self.assertRaises(RuntimeError):client.submit_server(phone)
            phone.tap.assert_not_called()
        phone.nodes.side_effect=[server(),server()]
        with patch.object(client.time,'monotonic',side_effect=[0,1,2,3,16]),self.assertRaises(RuntimeError):
            client.submit_server(phone)
        phone.tap.assert_not_called()

    def test_chrome_splash_is_not_a_tab_and_certificate_error_is_terminal(self):
        phone=Mock()
        phone.nodes.side_effect=[ui('com.android.chrome','View site information'),
                                 [dict(package='org.chromium.chrome',text='Use without an account',enabled='true',clickable='true',
                                       bounds='[10,20][80,160]',**{'resource-id':'org.chromium.chrome:id/signin_fre_dismiss_button'})],
                                 ui('org.chromium.chrome','View site information')]
        with patch.object(client.time,'sleep'):
            client.wait_chrome(phone,{client.host('auth')})
        phone.shell.assert_called_once_with('input','tap',45,90)
        self.assertEqual(phone.nodes.call_count,3)
        phone.nodes.side_effect=[ui('org.chromium.chrome','Your connection is not private',client.host('auth'))]
        with self.assertRaisesRegex(RuntimeError,'refused HTTPS'):
            client.wait_chrome(phone,{client.host('auth')})
        self.assertEqual(phone.shell.call_count,1);phone.tap.assert_not_called()
        for label,stage in [('View site information','chrome-security'),('Accept & continue','chrome-terms'),('Welcome to Chrome','chrome-welcome')]:
            phone.nodes.side_effect=[ui('org.chromium.chrome',label)]
            with patch.object(client.time,'monotonic',side_effect=[0,1,66]),patch.object(client.time,'sleep'), \
                    self.assertRaises(client.ChromeRefusal) as refused:
                client.wait_chrome(phone,{client.host('auth')},strict=True)
            self.assertEqual(refused.exception.stage,stage)
            for app in ('element','seafile','mastodon','livekit'):
                case=(app,'stock-android')
                code=step_exit(case,stage)
                self.assertEqual(client_step(case,code),stage)
                self.assertIsNone(client_step((app,'web'),code))
            self.assertEqual(phone.shell.call_count,1)

    def test_returns_from_known_launcher_once_after_tab_approval(self):
        phone = Mock(adb=['env'])
        phone.cmd.return_value = b'12345'
        launcher = ui('com.android.launcher3', 'Home')
        chrome = ui('org.chromium.chrome', 'Connection is secure', client.host('auth'))
        phone.nodes.side_effect = [focused(),server(),server(),chrome, launcher, launcher, launcher,
                                   ui(client.PKG, 'Choose how to receive notifications', 'Not now'),
                                   ui(client.PKG, 'Choose how to receive notifications', 'Not now'),
                                   ui(client.PKG, 'Chats', 'Start chat')]
        process = Mock()
        process.poll.return_value = 0
        with patch.object(client.sp, 'Popen', return_value=process) as start, \
             patch.object(client, 'edit_field'), patch.object(client.time, 'sleep'), \
             patch.object(client.time, 'monotonic', side_effect=range(0, 240, 3)):
            client.home(phone, {})
        start.assert_called_once()
        self.assertEqual(phone.type.call_count, 1)
        self.assertEqual([args[0] for args, _ in phone.tap.call_args_list],
                         ['Sign in manually', 'Clear', 'Continue', 'Not now'])
        self.assertEqual(phone.shell.call_count, 3)
        self.assertIn('android.intent.category.LAUNCHER', phone.shell.call_args.args)
        self.assertEqual(phone.shell.call_args.args[-1], client.PKG+'/.MainActivity')

    def test_failed_consent_never_reopens_or_replays_signin(self):
        phone = Mock(adb=['env'])
        phone.cmd.return_value = b'12345'
        phone.nodes.side_effect = [focused(),server(),server(),ui('org.chromium.chrome', 'Connection is secure', client.host('auth')),
                                   ui('com.android.launcher3', 'Home')]
        process = Mock()
        process.poll.return_value = 34
        steps = []
        with patch.object(client.sp, 'Popen', return_value=process), patch.object(client, 'edit_field'):
            with self.assertRaisesRegex(RuntimeError, 'sign-in failed'):
                client.home(phone, {}, mark=steps.append)
        self.assertEqual(steps[-1], 'tab-consent')
        self.assertEqual(phone.shell.call_count, 2)
        self.assertEqual(phone.type.call_count, 1)
        phone.cmd.assert_called_with('forward','--remove','tcp:12345')
        # A native screen must not mask a refused consent or failed TLS witness.
        process.wait.return_value=34
        phone.nodes.side_effect=[focused(),server(),server(),ui('org.chromium.chrome','View site information'),ui(client.PKG,'Chats','Start chat')]
        with patch.object(client.sp,'Popen',return_value=process),patch.object(client,'edit_field'), \
             self.assertRaisesRegex(RuntimeError,'authorization not confirmed'):
            client.home(phone,{},mark=steps.append)
        self.assertEqual(steps[-1],'tab-consent')
        phone.cmd.assert_called_with('forward','--remove','tcp:12345')
        phone.cmd.reset_mock()
        with patch.object(client.sp,'Popen',side_effect=OSError),self.assertRaises(OSError):
            with client.tab_process(phone,{},FILE):self.fail('driver did not start')
        phone.cmd.assert_called_with('forward','--remove','tcp:12345')

    def test_boot_failure_marks_the_last_startup_step_without_recommissioning(self):
        case=('element','stock-android')
        for step in ('emulator-adb','emulator-boot','emulator-exited','emulator-settings','emulator-install'):
            def fail(*_,mark,**kwargs):
                mark(step)
                raise RuntimeError('boot refused')
            steps=[]
            with self.subTest(step=step),patch.object(client,'commission_phone') as commission, \
                 patch.object(client,'device',side_effect=fail) as device,patch.object(client,'home') as login, \
                 self.assertRaisesRegex(RuntimeError,'boot refused'):
                client.run({},None,None,verify_device=True,mark=steps.append)
            self.assertEqual(steps,['issuer-enrollment','emulator-start',step])
            self.assertEqual(client_step(case,step_exit(case,step)),step)
            commission.assert_called_once();device.assert_called_once();login.assert_not_called()

    def test_recovery_never_sends_back_to_the_activity_without_an_ime(self):
        phone=Mock(adb=['env']);phone.cmd.return_value=b'12345';phone.shell.return_value=b''
        phone.nodes.side_effect=[focused(),server(),server(),ui('org.chromium.chrome','Connection is secure',client.host('auth')),
                                 ui(client.PKG,'Confirm your digital identity','Use recovery key'),focused()+ui(client.PKG,'Enter your recovery key'),
                                 ui(client.PKG,'Chats','Start chat')]
        process=Mock();process.poll.return_value=0
        with patch.object(client.sp,'Popen',return_value=process),patch.object(client,'edit_field'),patch.object(client.time,'sleep'):
            client.home(phone,{},device_key='synthetic')
        self.assertFalse(any(args[:2]==('input','keyevent') for args,_ in phone.shell.call_args_list))
        self.assertEqual(phone.type.call_count,2)

    def test_disposable_call_member_uses_one_private_first_device_handoff(self):
        with tempfile.TemporaryDirectory() as d:
            env={'PW_SITE':d,'PW_CASE_ROSTER':'call-phone'}
            key=Path(d)/'phone-device-key'
            def prepare(*args,**kw):
                self.assertEqual(args[0],['node',client.HERE/'phone-member.cjs'])
                self.assertEqual(kw['env'],env)
                key.write_text('a'*48);key.chmod(0o600)
            with patch.object(client.sp,'run',side_effect=prepare) as attempt:
                self.assertEqual(client.commission_phone(env,direct=False,verify_device=True),'a'*48)
                self.assertFalse(key.exists())
                with self.assertRaises(FileExistsError):client.commission_phone(env,direct=False,verify_device=True)
                attempt.assert_called_once()

    def test_invitation_requires_the_original_room_and_stable_unique_target(self):
        from android_ui import Device
        d=Device.__new__(Device);d.shell=Mock()
        name='original';alice='caller'
        room=ui(client.PKG,name,f'{alice} (@{alice}:{client.HOST}) invited you')
        hit=dict(package=client.PKG,text='Accept',enabled='true',bounds='[10,20][110,120]')
        other=dict(hit,package='foreign',bounds='[220,120][300,200]')
        stable=room+[hit,other]
        d.nodes=Mock(side_effect=[room+[dict(hit,bounds='[20,30][120,130]')],stable,list(reversed(stable)),
                                  ui(client.PKG,'Add attachment'),ui(client.PKG,'Add attachment',name)])
        client.accept_invitation(d,name,alice)
        d.shell.assert_called_once_with('input','tap',60,70)
        d.shell.reset_mock();d.nodes=Mock(side_effect=[stable,stable,ui(client.PKG,name,'Add attachment','Add attachment')])
        with self.assertRaisesRegex(RuntimeError,'ambiguous Element room'):client.accept_invitation(d,name,alice)
        d.shell.assert_called_once()
        for bad in (stable+[hit],room+[dict(hit,enabled='false')],room+[dict(hit,bounds='[-1,0][110,120]')]):
            d.shell.reset_mock();d.nodes=Mock(return_value=bad)
            with self.assertRaises(RuntimeError):client.accept_invitation(d,name,alice)
            d.shell.assert_not_called()
        d.nodes=Mock(return_value=stable)
        with patch.object(client.time,'monotonic',side_effect=[0,1,46]),self.assertRaises(RuntimeError):
            client.accept_invitation(d,'other',alice)
        d.shell.assert_not_called()
        with patch.object(client.time,'monotonic',side_effect=[0,1,2,45]),self.assertRaises(RuntimeError):
            client.accept_invitation(d,name,alice)
        d.shell.assert_not_called()
        d.shell.side_effect=RuntimeError('ambiguous tap')
        with self.assertRaisesRegex(RuntimeError,'ambiguous tap'):client.accept_invitation(d,name,alice)
        d.shell.assert_called_once()

    def test_no_device_creation_after_uncertain_issuer_or_existing_state(self):
        with tempfile.TemporaryDirectory() as d:
            env={'PW_SITE':d}
            with patch.object(client.sp,'run',side_effect=TimeoutError) as attempt:
                with self.assertRaises(TimeoutError):client.commission_phone(env,direct=False,verify_device=True)
                with self.assertRaises(FileExistsError):client.commission_phone(env,direct=False,verify_device=True)
                attempt.assert_called_once()
        with tempfile.TemporaryDirectory() as d, patch.object(client.sp,'run') as attempt:
            (Path(d)/'member-b-enrolled.json').touch()
            with self.assertRaisesRegex(RuntimeError,'repeated'):
                client.commission_phone({'PW_SITE':d},direct=False,verify_device=True)
            attempt.assert_not_called()

    def test_composer_focus_uses_the_quoted_tree_and_rejects_an_unusable_target(self):
        phone=Mock()
        field={'package':client.PKG,'class':'android.widget.EditText','bounds':'[110,820][480,960]','enabled':'true'}
        for bad in ([field,field], [field|{'enabled':'false'}], [field|{'bounds':'[-1,90][590,190]'}],
                    [field|{'package':'other'}], [field|{'bounds':'[1,2][800,4]'}]):
            with self.assertRaises(RuntimeError):client.edit_field(phone,bad)
        client.edit_field(phone,[field|{'focused':'true'}])
        phone.shell.assert_not_called()
        client.edit_field(phone,[field])
        phone.shell.assert_called_once_with('input','tap',295,890)
        phone.nodes.assert_not_called()

    def test_reply_progress_is_case_bound_and_cannot_supply_browser_evidence(self):
        import os
        case=('element','stock-android')
        def observe(data,marks):
            read,write=os.pipe()
            with os.fdopen(write,'wb') as stream:stream.write(data)
            with os.fdopen(read,'rb',buffering=0) as stream:
                return client.stage(Mock(stdout=stream),'received',2,mark=marks.append)
        marks=[]
        diagnostic=b'STEP reply-event\nSTEP reply-sync untrusted\nSTEP call-join\nSTEP reply-denial\n'
        with self.assertRaisesRegex(RuntimeError,'missing browser evidence'):observe(diagnostic,marks)
        self.assertEqual(marks,['reply-event','reply-denial'])
        for step in marks:
            self.assertEqual(client_step(case,step_exit(case,step)),step)
            self.assertEqual(step_exit(('livekit','stock-android'),step),1)
        with self.assertRaisesRegex(RuntimeError,'out-of-order'):observe(b'PAIR {"phase":"sent"}\n',[])
        self.assertEqual(observe(diagnostic+b'PAIR {"phase":"received"}\n',[]),{'phase':'received'})

    def test_timeline_description_is_only_an_alias_for_its_own_contained_text(self):
        import xml.etree.ElementTree as ET
        def bubble():
            attrs={'package':client.PKG,'enabled':'true','bounds':'[20,210][400,290]'}
            box=ET.Element('node',attrs|{'class':'android.view.View','content-desc':'question'})
            body=ET.SubElement(box,'node',attrs|{'class':'android.widget.TextView','text':'question',
                                                'bounds':'[50,220][330,260]'})
            return box,body
        box,body=bubble()
        other,second=bubble()
        count=lambda rows:client.message_nodes(rows,'question')
        self.assertEqual(count([box,body]),[body])
        inv={'name':'room','hello':'question','reply':'answer','author':'member'}
        room=ui(client.PKG,'room','member')
        phone=Mock()
        for pair in ([box,body],[body,box]):
            phone.nodes.side_effect=[room,room+ui('foreign','question'),room+pair]
            client.wait_for_proposal(phone,inv)
            phone.find.assert_not_called();phone.shell.assert_not_called()
        for bad in (room+[box,body,other,second],room+[box,second],room+[body]+ui(client.PKG,'answer'),
                    room+[dict(body.attrib,**{'class':'android.widget.EditText'})]):
            phone.nodes.side_effect=[bad,room+[box,body]]
            with self.assertRaises(RuntimeError):client.wait_for_proposal(phone,inv)
            phone.shell.assert_not_called()
        for trees,ticks in (([room[:1]+[body],room[1:]+[body]],[0,1,2,45]),([room+[body]],[0,1,45])):
            phone.nodes.side_effect=trees
            with patch.object(client.time,'monotonic',side_effect=ticks),self.assertRaises(RuntimeError):
                client.wait_for_proposal(phone,inv)
        self.assertEqual(count([box,body,other,second]),[body,second])
        self.assertEqual(count([box,second]),[box,second])
        for change in [{'bounds':'[5,220][330,260]'},{'class':'android.widget.EditText'},
                       {'content-desc':'question'}]:
            box,body=bubble();body.attrib.update(change)
            self.assertEqual(count([box,body]),[box,body])
        box,body=bubble();box.append(second)
        self.assertEqual(len(count([box,body,second])),3)
        box,body=bubble();room=room+[box,body]
        phone=Mock();phone.nodes.side_effect=[room,room,room+ui(client.PKG,'In reply to member','question','Close')]
        with patch.object(client,'edit_field'):client.quote_proposal(phone,inv)
        phone.shell.assert_called_once_with('input','swipe',190,240,400,240,320)
        phone=Mock();phone.nodes.return_value=room+[other,second]
        with self.assertRaises(RuntimeError):client.quote_proposal(phone,inv)
        phone.shell.assert_not_called()

    def test_swipe_only_the_original_proposal_once_and_require_the_native_quote(self):
        inv={'name':'room','hello':'question','reply':'answer','author':'member'}
        body={'package':client.PKG,'text':'question','enabled':'true','bounds':'[50,220][330,260]'}
        room=ui(client.PKG,'room','member')+[body]
        quote=room+ui(client.PKG,'In reply to member','question','Close')
        for bad,reason in [(room+[body],'proposal-ambiguous'),(room+ui(client.PKG,'answer'),'proposal-context'),
                           (quote,'proposal-context'),(room[:1]+[body],'proposal-context'),
                           (room[:2]+[body|{'enabled':'false'}],'proposal-geometry')]:
            phone=Mock();phone.nodes.side_effect=[room,bad];marks=[]
            with self.assertRaises(RuntimeError):client.quote_proposal(phone,inv,mark=marks.append)
            self.assertEqual(marks,['reply-proposal',reason])
            phone.shell.assert_not_called()
        for after in [room,room+ui(client.PKG,'Close','question','In reply to someone'),quote+ui(client.PKG,'answer')]:
            phone=Mock();phone.nodes.side_effect=[room,room,after,quote]
            marks=[]
            with self.assertRaises(RuntimeError):client.send_once(phone,inv,mark=marks.append)
            self.assertEqual(marks,['reply-proposal','reply-preview'])
            phone.shell.assert_called_once_with('input','swipe',190,240,400,240,320)
            phone.type.assert_not_called()
        moving=room[:2]+[body|{'bounds':'[54,220][334,260]'}]
        phone=Mock();phone.nodes.side_effect=[room,moving,room,moving]
        with self.assertRaisesRegex(RuntimeError,'unsettled'):client.quote_proposal(phone,inv)
        phone.shell.assert_not_called()
        phone=Mock();phone.nodes.side_effect=[room,room]
        with patch.object(client.time,'monotonic',side_effect=[0,16]),self.assertRaisesRegex(RuntimeError,'stale'):
            client.quote_proposal(phone,inv)
        phone.shell.assert_not_called()
        phone=Mock();phone.nodes.side_effect=[moving,room,room,quote]
        with patch.object(client,'edit_field') as field:client.quote_proposal(phone,inv)
        field.assert_called_once_with(phone,quote)
        phone.shell.assert_called_once_with('input','swipe',190,240,400,240,320)

    def test_send_requires_a_stable_target_and_unique_draft_and_never_replays(self):
        inv={'name':'room','hello':'question','reply':'answer','author':'member'}
        draft=ui(client.PKG,'room','question','In reply to member','question','Close')+[
            {'package':client.PKG,'text':'answer','class':'android.widget.EditText'}]
        send={'package':client.PKG,'content-desc':'Send message','enabled':'true','bounds':'[610,801][710,901]'}
        good=draft+[send]
        for changed in (draft, good+[send], good+ui(client.PKG,'answer'), draft+[send|{'enabled':'false'}],
                        good[1:],
                        ui(client.PKG,'room','question','answer')+[send]):
            phone=Mock();phone.nodes.side_effect=[good,changed]
            with patch.object(client,'quote_proposal'),patch.object(client,'hide_keyboard'),self.assertRaises(RuntimeError):
                client.send_once(phone,inv)
            phone.shell.assert_not_called();phone.tap.assert_not_called();phone.type.assert_called_once_with('answer')
        moving=draft+[send|{'bounds':'[610,803][710,903]'}]
        phone=Mock();phone.nodes.side_effect=[good,moving,good,moving]
        with patch.object(client,'quote_proposal'),patch.object(client,'hide_keyboard'),self.assertRaisesRegex(RuntimeError,'unsettled'):
            client.send_once(phone,inv)
        phone.shell.assert_not_called();phone.type.assert_called_once_with('answer')
        phone=Mock();phone.nodes.side_effect=[good,good]
        with patch.object(client,'quote_proposal'),patch.object(client,'hide_keyboard'), \
             patch.object(client.time,'monotonic',side_effect=[0,16]),self.assertRaisesRegex(RuntimeError,'stale'):
            client.send_once(phone,inv)
        phone.shell.assert_not_called()
        phone=Mock();phone.nodes.side_effect=[moving,good,good];phone.shell.side_effect=RuntimeError('uncertain tap')
        with patch.object(client,'quote_proposal'),patch.object(client,'hide_keyboard') as hide,self.assertRaisesRegex(RuntimeError,'uncertain'):
            marks=[]
            client.send_once(phone,inv,mark=marks.append)
        self.assertEqual(marks,['reply-draft'])
        phone.shell.assert_called_once_with('input','tap',660,851)
        phone.tap.assert_not_called();phone.type.assert_called_once_with('answer');hide.assert_called_once_with(phone)

    def test_one_received_reply_is_required_before_capture_without_sending_again(self):
        inv={'name':'room','hello':'question','reply':'answer','author':'member'}
        phone=Mock()
        for extra in ([],ui(client.PKG,'answer','answer'),ui('other','answer'),
                      [dict(package=client.PKG,text='answer',**{'class':'android.widget.EditText'})]):
            phone.nodes.return_value=ui(client.PKG,'room','question')+extra
            with self.assertRaisesRegex(RuntimeError,'one visible'):client.reply_checkpoint(phone,inv)
        case=('element','stock-android')
        good=ui(client.PKG,'room','question','In reply to member','question','answer')
        for bad,reason in [(good+ui(client.PKG,'answer'),'reply-duplicate'), (good[:-1],'reply-missing'),
                           (good+ui(client.PKG,'Close'),'reply-checkpoint'), (good[:2]+good[3:],'reply-checkpoint'),
                           (good[1:],'reply-checkpoint')]:
            for i in (0,1):
                steps=[];phone.nodes.side_effect=[good]*i+[bad,good,good]
                with self.assertRaises(RuntimeError):client.reply_checkpoint(phone,inv,mark=steps.append)
                self.assertEqual(steps[-1],reason)
                self.assertEqual(client_step(case,step_exit(case,reason)),reason)
        phone.review.assert_not_called()
        phone.nodes.side_effect=[good,good]
        client.reply_checkpoint(phone,inv)
        phone.review.assert_called_once_with(client.PKG)
        phone.tap.assert_not_called();phone.type.assert_not_called();phone.shell.assert_not_called()

    def test_foreign_labels_cannot_supply_app_state_or_leak_text(self):
        for tree, label in [(ui('org.chromium.chrome', 'Chats', 'Start chat'), 'return-browser'),
                            (ui('other', 'private'), 'return-other'),
                            (ui(client.PKG, 'Confirm your digital identity'), 'return-verification')]:
            self.assertEqual(client.return_view(tree), label)
            case = 'element', 'stock-android'
            expected='issuer-return' if label=='return-other' else label
            self.assertEqual(client.signin_stage(label),expected)
            self.assertEqual(client_step(case, step_exit(case,expected)),expected)

    def test_bounded_quote_failure_stages(self):
        from failure_steps import RETURN_VIEWS, TAB
        case=('element','stock-android')
        for stage in RETURN_VIEWS+TAB+('tab-password','tab-otp','tab-redirect','tab-origin','tab-closed','tab-refused',
                                       'reply-proposal','reply-preview','reply-draft','reply-and-denial',
                                       'proposal-context','proposal-ambiguous','proposal-geometry'):
            mapped=client.signin_stage(stage)
            self.assertEqual(client_step(case,step_exit(case,mapped)),mapped)
