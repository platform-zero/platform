"""Fixed phone prompts only; no app, permission or call is actually opened."""
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import Mock, call, patch

HERE = Path(__file__).resolve().parents[1]/'journeys/livekit'
with patch.object(sys,'path',[str(HERE),*sys.path]), patch.dict(sys.modules):
    sys.modules.pop('android',None)
    phone = runpy.run_path(str(HERE/'phone.py'))
PKG = phone['PKG']
SYSTEM = 'com.google.android.permissioncontroller'


def node(label, x, package=PKG):
    return dict(package=package, text=label, bounds=f'[{x},100][{x+20},140]', enabled='true')


def permission(text, x):
    return [node(text,0,SYSTEM),node('While using the app',x,SYSTEM)]


banner = [node('room',0),node('Join',20)]


def answer(d,**kwargs):
    return phone['answer'](d,'room','alice',**kwargs)
mic = permission('Allow Element X to record audio?',40)
camera = permission('Allow Element X to take pictures and record video?',60)
lobby = [node('Join call',80)]


class CallAdmission(unittest.TestCase):
    def test_distinct_lobby_stages_and_bounded_shared_signin_mapping(self):
        from failure_steps import client_step, step_exit, TAB, RETURN_VIEWS
        case=('livekit','stock-android')
        d=Mock();stages=[]
        d.nodes.side_effect=[banner,banner,permission('Allow \u2068Element\u00a0X\u2069 to record audio?',40),camera,lobby]
        with patch('time.sleep'):answer(d,mark=stages.append)
        self.assertEqual(stages,['call-permissions','call-join','call-connected'])
        for stage in TAB+RETURN_VIEWS:
            expected = ('phone-issuer-return' if stage in ('return-other','return-no-tree','return-chats')
                        else 'phone-'+stage)
            self.assertEqual(phone['signin_stage'](stage),expected)
            stages.append(expected)
        for label in stages:
            self.assertEqual(client_step(case,step_exit(case,label)),label)

    def test_separate_or_similarly_named_requester_is_not_element(self):
        for prompt in [permission('Allow other to record audio?',40)+[node('Element X',0,SYSTEM)],
                       permission('Allow Element X Clone to record audio?',40)]:
            d=Mock();d.nodes.side_effect=[banner,banner,prompt]
            with self.assertRaises(RuntimeError):answer(d)
            self.assertEqual(d.shell.call_count,1)

    def test_single_tap_per_permission_even_if_the_previous_tree_is_still_visible(self):
        d=Mock()
        d.nodes.side_effect=[[node('Join',10,'other')],banner,banner,mic,mic,camera,camera,lobby]
        with patch('time.sleep'):answer(d)
        self.assertEqual(d.shell.call_args_list,[call('input','tap',x,120) for x in (30,50,70,90)])
        d.find.assert_called_once_with('End call',timeout=45)
        d.tap.assert_not_called()

    def test_foreign_ambiguous_disabled_or_unsettled_prompts_are_not_grants(self):
        for trees,count in (([banner*2],0),([banner,permission('Allow other to record audio?',40)],1),
                ([banner,permission('Allow Element X to record audio and take pictures and video?',40)],1),
                ([banner,mic*2],1),([banner,mic,lobby],2),([banner,camera,mic,lobby*2],3),
                ([banner,camera,mic,[node('Join call',80)|{'enabled':'false'}]],3),
                ([banner,camera,mic,[node('Join call',715)]],3)):
            d=Mock();d.nodes.side_effect=[trees[0],*trees]
            with patch('time.sleep'),self.assertRaises(RuntimeError):answer(d)
            self.assertEqual(d.shell.call_count,count)
            d.find.assert_not_called();d.tap.assert_not_called()

    def test_toolbar_and_active_group_card_require_exact_room_caller_and_geometry(self):
        group=node('Group call in progress',0)|{'bounds':'[30,420][360,460]'}
        sender=node('alice started a call',0)|{'bounds':'[30,470][400,500]'}
        join=node('Join',0)|{'bounds':'[530,440][660,490]'}
        both=banner+[group,sender,join]
        d=Mock();d.nodes.side_effect=[both,both,mic,camera,lobby]
        with patch('time.sleep'):answer(d)
        self.assertEqual(d.shell.call_args_list,[call('input','tap',x,120) for x in (30,50,70,90)])
        for changed in (banner+[join],both+[join],both[1:],both+[node('Join',55)],
                        banner+[group,sender|{'text':'eve started a call'},join],
                        banner+[group,sender,join|{'enabled':'false'}],
                        banner+[group,sender,node('Join',300)], [node('room',0),node('Join',50)]):
            d=Mock();d.nodes.side_effect=[both,changed]
            with self.assertRaises(RuntimeError):answer(d)
            d.shell.assert_not_called()

    def test_uncertain_action_is_never_resubmitted(self):
        for i in range(4):
            d=Mock();d.nodes.side_effect=[banner,banner,mic,camera,lobby]*2
            d.shell.side_effect=[None]*i+[RuntimeError('uncertain')]
            with patch('time.sleep'),self.assertRaisesRegex(RuntimeError,'uncertain'):answer(d)
            self.assertEqual(d.shell.call_count,i+1)
            d.find.assert_not_called();d.tap.assert_not_called()
