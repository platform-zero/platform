"""Companion launch recovery and read-only navigation; never replay a device grant or action."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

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
        return next(self.trees,[widget('com.android.systemui','')])

    def shell(self,*args):
        self.calls.append(args)
        if args[:2]==('am','start'): return b'Status: ok\r\n'
        return b''


class Welcome(unittest.TestCase):
    def test_reopens_from_stock_launcher_once_before_first_app_tap(self):
        launcher=widget('com.google.android.apps.nexuslauncher','')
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

    def test_profile_uses_shipped_sidebar_and_requires_both_labels(self):
        home=[widget(client.PKG,'Overview'),widget(client.PKG,'Sidebar toggle')]
        member=widget(client.PKG,'House phone resident')
        member['bounds']='[0,300][80,360]'
        d=Phone([home,[member],[member],[member,widget(client.PKG,'Log out')]])
        with patch.object(client.time,'sleep'):
            client.check_resident(d,'House phone resident')
        self.assertEqual(d.calls,[('input','tap',40,30),('input','tap',40,330)])

    def test_read_only_deep_link_only_if_dashboard_remains(self):
        home=[widget(client.PKG,'Overview')]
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
        off=item('',200,checkable='true',checked='false')
        on=item('',300,checkable='true',checked='true')
        d=Phone([[menu,*dashboard,off],[item('Web house controls',40),item('Phone house controls',90)],
                 [*dashboard,off],[*dashboard,on],[*dashboard,on]])
        with patch.object(client.time,'sleep'):
            client.trigger(d,'phone-controls','Phone house controls')
        self.assertEqual([args for args in d.calls if args[:2]==('input','tap')],
                         [('input','tap',40,30),('input','tap',40,110),('input','tap',40,220)])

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
