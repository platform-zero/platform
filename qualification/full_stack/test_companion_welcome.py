"""Companion launch recovery and read-only navigation; never replay a device grant or action."""
import importlib.util
from pathlib import Path
import sys
import unittest
from contextlib import nullcontext
from unittest.mock import Mock, patch

from failure_steps import client_step, step_exit

ROOT=Path(__file__).resolve().parents[1]/'journeys'
sys.path.insert(0,str(ROOT.parent/'journey_core'))
spec=importlib.util.spec_from_file_location('p0_ha_welcome_unit',ROOT/'homeassistant/android.py')
client=importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


class Navigated(Exception):
    pass


def widget(package,text):
    return dict(package=package,text=text,enabled='true',bounds='[0,0][80,60]')


class Phone:
    def __init__(self,trees):
        self.trees=iter(trees);self.calls=[]

    def nodes(self):
        tree=next(self.trees,[widget('com.android.systemui','')])
        if isinstance(tree,Exception):raise tree
        return tree

    def shell(self,*args):
        self.calls.append(args)
        if args[:2]==('am','start'): return b'Status: ok\r\n'
        return b''


class Welcome(unittest.TestCase):
    def test_reopens_from_stock_launcher_once_before_first_app_tap(self):
        launcher=widget('com.android.launcher3','')
        welcome=widget(client.PKG,'Connect to my Home\u00a0Assistant server')
        d=Phone([[launcher],[welcome]])
        stages=[]
        def mark(step):
            stages.append(step)
            if step=='discovery':raise Navigated
        with patch.object(client.time,'monotonic',side_effect=iter(range(0,1300,6))), patch.object(client.time,'sleep'):
            with self.assertRaises(Navigated):client.onboard(d,None,mark=mark)
        self.assertEqual(stages,['welcome-launch','welcome','welcome-foreground-relaunch','welcome','discovery'])
        self.assertEqual(d.calls[0],d.calls[1])
        self.assertIn('android.intent.action.MAIN',d.calls[0]);self.assertIn('android.intent.category.LAUNCHER',d.calls[0])
        self.assertEqual(d.calls[2:], [('input','tap',40,30)])

    def test_address_and_device_challenge_need_current_unambiguous_controls(self):
        app=client.PKG
        intro=[[widget(app,label)] for label in ('Connect to my Home Assistant server','Enter address manually')]
        field=widget(app,'')|{'class':'android.widget.EditText','resource-id':app+':id/address'}
        focused=field|{'focused':'true'}
        url=client.SSO_URL
        challenge=[widget(app,url+'/auth/oidc/device'),widget(app,'123456')]
        for trees,typed,submitted,authorized in [
            ([[focused|{'resource-id':'foreign'}]],False,False,False),
            ([[focused],[focused|{'text':url+'.invalid'}]],True,False,False),
            ([[focused],[focused|{'text':url}],challenge+[widget(app,'654321')]],True,True,False),
            ([[field],[focused],[focused|{'text':url}],challenge,challenge],True,True,True)]:
            d=Phone(intro+[[field]]+trees);d.type=Mock();approve=Mock(side_effect=RuntimeError('uncertain'))
            with patch.object(client.time,'monotonic',side_effect=range(300)),patch.object(client.time,'sleep'):
                with self.assertRaises(RuntimeError):client.onboard(d,None,approve)
            self.assertEqual(d.type.call_count,int(typed))
            if typed:d.type.assert_called_with(url)
            self.assertEqual(d.calls.count(('input','keyevent',66)),int(submitted))
            self.assertEqual(approve.call_count,int(authorized))
            if authorized:approve.assert_called_with('123456')

    def test_profile_uses_shipped_sidebar_and_requires_both_labels(self):
        home=[widget(client.PKG,'Sidebar toggle')]
        member=widget(client.PKG,'House phone resident')
        member['bounds']='[0,300][80,360]'
        moving=dict(member,bounds='[0,300][20,360]')
        d=Phone([home,home,[moving],[member],[member],[member,widget(client.PKG,'Log out')]])
        with patch.object(client.time,'sleep'):
            client.check_resident(d,'House phone resident')
        self.assertEqual(d.calls,[('input','tap',40,30),('input','tap',40,330)])

    def test_read_only_deep_link_only_if_dashboard_remains(self):
        home=[widget(client.PKG,'Overview'),widget(client.PKG,'Sidebar toggle')]
        member=widget(client.PKG,'House phone resident')
        d=Phone([home,home,home,[member,widget(client.PKG,'Log out')]])
        with patch.object(client.time,'monotonic',side_effect=iter(range(0,200,4))),patch.object(client.time,'sleep'):
            client.check_resident(d,'House phone resident')
        self.assertEqual(len(d.calls),1)
        self.assertIn('homeassistant://navigate/profile',d.calls[0])

    def test_phone_dashboard_selected_before_any_switch_and_only_one_tap(self):
        def item(text, top, **attrs):
            return dict(widget(client.PKG,text),bounds=f'[0,{top}][80,{top+40}]',**attrs)
        menu=item('Sidebar toggle',10)
        dashboard=[item('House controls',110),item('Hall switch',200),item('Porch lamp',300)]
        off=[*dashboard,*(item('',y,checkable='true',checked='false') for y in (200,300))]
        on=[*dashboard,*(item('',y,checkable='true',checked='true') for y in (200,300))]
        moving=[*off[:-2],dict(off[-2],bounds='[0,201][80,239]'),off[-1]]
        missing=RuntimeError('Android accessibility tree unavailable')
        d=Phone([[menu,*off],[item('Web house controls',40),item('Phone house controls',90)],
                 moving,off,missing,off,off,[*off[:-1],on[-1]],missing,on,missing,on])
        stages=[]
        with patch.object(client.time,'sleep'):
            client.trigger(d,'phone-controls','Phone house controls',mark=stages.append)
        self.assertEqual(stages[-3:],['phone-trigger','phone-transition','phone-resume'])
        self.assertIsNone(next(d.trees,None))
        self.assertEqual([args for args in d.calls if args[:2]==('input','tap')],
                         [('input','tap',40,30),('input','tap',40,110),('input','tap',40,220)])

    def test_missing_transition_or_uncertain_tap_never_replays_the_switch(self):
        def row(text,top):
            label=dict(widget(client.PKG,text),bounds=f'[0,{top}][100,{top+40}]')
            return [label,dict(label,text='',checkable='true',checked='false')]
        off=[widget(client.PKG,'House controls'),*row('Hall switch',200),*row('Porch lamp',300)]
        on=[dict(n,checked='true') for n in off]
        menu=[widget(client.PKG,'Sidebar toggle')]
        dashboard=[widget(client.PKG,'Phone house controls')]
        for failure in ('phone-trigger','phone-transition','phone-resume'):
            elements=[menu,dashboard,off,off]
            if failure=='phone-resume':elements.append(on)
            d=Phone([*elements,[dict(n,package='other') for n in on],on[:-1]])
            original=d.shell
            def shell(*args):
                result=original(*args)
                if args==('input','tap',50,220) and failure=='phone-trigger':raise RuntimeError('no adb receipt')
                return result
            d.shell=shell
            stages=[];uncertain=Mock()
            with self.subTest(failure=failure),patch.object(client.time,'sleep'), \
                 patch.object(client.time,'monotonic',side_effect=range(0,200,3)),self.assertRaises(RuntimeError):
                client.trigger(d,'phone-controls','Phone house controls',mark=stages.append,uncertain=uncertain)
            self.assertEqual(d.calls.count(('input','tap',50,220)),1)
            uncertain.assert_called_once_with();self.assertEqual(stages[-1],failure)
        case=('homeassistant','stock-android')
        for step in ('phone-trigger','phone-transition','phone-resume','phone-recorded','dashboard-controls'):
            code=step_exit(case,step);self.assertIn(code,range(40,72));self.assertEqual(client_step(case,code),step)

    def test_sso_lost_phone_response_requests_only_readback_and_never_passes(self):
        for confirmed in (False,True):
            proc=Mock();proc.poll.return_value=None
            proc.stdout.readline.side_effect=['READY resident\n','CONFIRMED device\n']
            def fail(d,member,approve,**kwargs):
                if confirmed:approve('123456')
                raise RuntimeError('no hierarchy')
            with patch.object(client.sp,'Popen',return_value=proc),patch.object(client.select,'select',return_value=([1],[],[])), \
                 patch.object(client,'onboard',side_effect=fail),patch.object(client,'stop'),patch.object(client,'device'), \
                 self.assertRaisesRegex(RuntimeError,'no hierarchy'):
                client.paired({'PW_HA_MODE':'sso','PW_CASE_ROSTER':'home-phone'},None,None)
            self.assertEqual(proc.stdin.write.call_count,int(confirmed))
            proc.stdin.close.assert_called_once();proc.wait.assert_called_once();proc.communicate.assert_not_called()
        def failed_trigger(*_,uncertain,**kwargs):
            uncertain()
            raise RuntimeError('uncertain switch')
        for result,expected in [('RECORDED transition\n','phone-recorded'),('','dashboard-navigation')]:
            stages=[];phone=Mock();proc=Mock(returncode=0)
            proc.stdout.readline.return_value='READY resident\n';proc.communicate.return_value=(result,None)
            with patch.object(client.sp,'Popen',return_value=proc),patch.object(client.select,'select',return_value=([1],[],[])), \
                 patch.object(client,'onboard'),patch.object(client,'check_resident'),patch.object(client,'stop'), \
                 patch.object(client,'device',return_value=nullcontext(phone)),patch.object(client,'trigger',side_effect=failed_trigger) as trigger, \
                 self.assertRaisesRegex(RuntimeError,'uncertain switch'):
                client.paired({'PW_HA_MODE':'sso','PW_CASE_ROSTER':'home-phone'},None,None,mark=stages.append)
            trigger.assert_called_once();phone.review.assert_not_called()
            proc.communicate.assert_called_once_with('phone-uncertain\n',timeout=75)
            self.assertEqual(stages[-1],expected)

    def test_ambiguous_or_unsettled_rows_never_authorize_a_switch(self):
        def row(text,top):
            label=dict(widget(client.PKG,text),bounds=f'[0,{top}][100,{top+40}]')
            return [label,dict(label,text='',checkable='true',checked='false')]
        off=[widget(client.PKG,'House controls'),*row('Hall switch',200),*row('Porch lamp',300)]
        for extra in ([off[-1]],[off[1]],[off[2]]):self.assertIsNone(client.controls(off+extra))
        d=Phone([[widget(client.PKG,'Sidebar toggle')],[widget(client.PKG,'Phone house controls')],
                 off,[*off[:-1],dict(off[-1],checked='true')],off,[*off,off[2]]])
        uncertain=Mock()
        with patch.object(client.time,'sleep'),patch.object(client.time,'monotonic',side_effect=range(0,200,3)), \
             self.assertRaisesRegex(RuntimeError,'settled unchecked'):
            client.trigger(d,'phone-controls','Phone house controls',uncertain=uncertain)
        self.assertEqual(len(d.calls),2);uncertain.assert_not_called()

    def test_profile_does_not_accept_wrong_member_or_foreign_ui_or_tap_signout(self):
        for pkg,title,issue in [(client.PKG,'House observer','profile-unconfirmed-member'),
                                ('other','House phone resident','profile-not-foreground')]:
            d=Phone([[widget(pkg,title),widget(pkg,'Log out')]]*12)
            stages=[]
            with patch.object(client.time,'monotonic',side_effect=iter(range(0,200,6))),patch.object(client.time,'sleep'):
                with self.assertRaisesRegex(RuntimeError,'not visible'):
                    client.check_resident(d,'House phone resident',mark=stages.append)
            self.assertEqual(stages[-1],issue)
            self.assertEqual(d.calls,[])

    def test_wont_reopen_through_unrecognized_system_screen(self):
        d=Phone([]);stages=[]
        with patch.object(client.time,'monotonic',side_effect=iter(range(0,1300,20))), patch.object(client.time,'sleep'):
            with self.assertRaisesRegex(RuntimeError,'did not complete welcome'):client.onboard(d,None,mark=stages.append)
        self.assertEqual(stages,['welcome-launch','welcome','welcome-system-ui'])
        self.assertEqual(sum(call[:2]==('am','start') for call in d.calls),1)
        self.assertFalse(any(call[:2]==('input','tap') for call in d.calls))
