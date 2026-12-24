"""Fixed phone prompts only; no app, permission or call is actually opened."""
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import Mock, call, patch
from xml.etree.ElementTree import Element, SubElement

HERE = Path(__file__).resolve().parents[1]/'journeys/livekit'
with patch.object(sys,'path',[str(HERE),*sys.path]), patch.dict(sys.modules):
    sys.modules.pop('android',None)
    phone = runpy.run_path(str(HERE/'phone.py'))
PKG = phone['PKG']
SYSTEM = 'com.android.permissioncontroller'


def node(label, x, package=PKG):
    return dict(package=package, text=label, bounds=f'[{x},100][{x+20},140]', enabled='true')


def permission(text, x):
    return [node(text,0,SYSTEM),node('While using the app',x,SYSTEM)|{
        'resource-id':SYSTEM+':id/permission_allow_foreground_only_button'}]


banner = [node('room',0),node('Join',20)]


def answer(d,**kwargs):
    return phone['answer'](d,'room','alice',**kwargs)
mic = permission('Allow Element X to record audio?',40)
camera = permission('Allow Element X to take pictures and record video?',60)
lobby = [node('Join call',80)]


def toolbar():
    view=Element('node',{'package':PKG,'class':'android.webkit.WebView'})
    for label,x in [('Mute microphone',10),('Stop video',40),('End call',90)]:
        role={'class':'android.widget.Button'} if label=='End call' else {'class':'android.widget.ToggleButton','checked':'true'}
        SubElement(view,'node',node(label,x)|role|{'clickable':'true'})
    return view


active=list(toolbar().iter('node'))


class CallAdmission(unittest.TestCase):
    def test_audio_projection_rejects_changed_sdk_and_excludes_camera_rpc(self):
        import hashlib
        schema=runpy.run_path(str(HERE/'phone_media.py'))['audio_schema']
        source=Mock()
        source.read_bytes.return_value=b'''syntax = "proto3";
package android.emulation.control;
import "google/protobuf/empty.proto";
service EmulatorController {
    rpc streamAudio(AudioFormat) returns (stream AudioPacket) {}
    rpc getCamera(Camera) returns (Camera) {}
    rpc injectAudio(stream AudioPacket) returns (google.protobuf.Empty) {}
    rpc getMicrophoneState(google.protobuf.Empty) returns (MicrophoneState) {}
}
message Camera { optional uint32 id = 1; }
message AudioFormat {}
message AudioPacket { bytes audio = 3; }
message MicrophoneState { bool realAudioEnabled = 1; }
message SmsMessage {}'''
        with self.assertRaises(ValueError):schema(source)
        with patch.object(hashlib,'sha256') as digest:
            digest.return_value.hexdigest.return_value='9a4b0f704b0d4cdda652f89fbd50bb3d54da3d46ec8efe6e8b2a2a135ef10e69'
            projected=schema(source)
            digest.assert_called_once_with(source.read_bytes.return_value)
        self.assertEqual(projected.count('rpc '),3)
        self.assertIn('bytes audio = 3;',projected)
        self.assertIn('bool realAudioEnabled = 1;',projected)
        self.assertNotIn('Camera',projected)
        self.assertNotIn('SmsMessage',projected)

    def test_distinct_lobby_stages_and_bounded_shared_signin_mapping(self):
        from failure_steps import client_step, step_exit, TAB, RETURN_VIEWS
        case=('livekit','stock-android')
        d=Mock();stages=[]
        d.nodes.side_effect=[banner,banner,permission('Allow \u2068Element\u00a0X\u2069 to record audio?',40),camera,lobby,active]
        with patch('time.sleep'):answer(d,mark=stages.append)
        self.assertEqual(stages,['call-permissions','call-request','call-request','call-lobby-controls','call-join','call-connected'])
        for stage in TAB+RETURN_VIEWS+('tab-redirect','tab-origin','tab-closed','tab-refused','tab-password','tab-otp'):
            expected = ('phone-issuer-return' if stage in ('return-other','return-no-tree','return-chats')
                        else 'phone-'+stage)
            self.assertEqual(phone['signin_stage'](stage),expected)
            stages.append(expected)
        from failure_steps import MEDIA_STAGES
        for label in stages+list(MEDIA_STAGES):
            self.assertEqual(client_step(case,step_exit(case,label)),label)
        d=Mock();d.nodes.side_effect=[banner,banner,RuntimeError('Android accessibility tree unavailable'),mic,lobby,camera,lobby,active]
        with patch('time.sleep'):answer(d)
        self.assertEqual(d.shell.call_count,4)
        d=Mock();d.nodes.side_effect=[banner,banner,lobby,lobby,lobby,mic,camera,active,active]
        with patch('time.sleep'):answer(d)
        self.assertEqual(d.shell.call_args_list,[call('input','tap',x,120) for x in (30,90,50,70)])
        d=Mock();d.nodes.side_effect=[banner,banner,lobby,lobby,[node('End call',90)]]
        with patch('time.sleep'),patch('time.monotonic',side_effect=[0,1,2,3,4,5,80]),self.assertRaises(RuntimeError):answer(d)
        self.assertEqual(d.shell.call_count,2);d.find.assert_not_called()

    def test_separate_or_similarly_named_requester_is_not_element(self):
        for prompt in [permission('Allow other to record audio?',40)+[node('Element X',0,SYSTEM)],
                       permission('Allow Element X Clone to record audio?',40)]:
            d=Mock();d.nodes.side_effect=[banner,banner,prompt]
            with self.assertRaises(RuntimeError):answer(d)
            self.assertEqual(d.shell.call_count,1)

    def test_single_tap_per_permission_even_if_the_previous_tree_is_still_visible(self):
        d=Mock()
        optional=[node('Allow Element X to send you notifications?',0,SYSTEM),
                  node('Don’t allow',100,SYSTEM)|{'resource-id':SYSTEM+':id/permission_deny_button'},
                  node('Allow',120,SYSTEM)]
        d.nodes.side_effect=[[node('Join',10,'other')],banner,banner,optional,optional,mic,mic,camera,camera,lobby,active]
        with patch('time.sleep'):answer(d)
        self.assertEqual(d.shell.call_args_list,[call('input','tap',x,120) for x in (30,110,50,70,90)])
        d.find.assert_not_called()
        d.tap.assert_not_called()

    def test_end_call_binds_one_action_and_its_descendant_not_a_sibling(self):
        target=phone['end_control']
        text={'class':'android.widget.TextView','clickable':'false','focusable':'false'}
        view=toolbar();button=view[-1]
        SubElement(button,'node',node('End call',90)|text)
        nested=list(view.iter('node'))
        view=toolbar();SubElement(view,'node',node('End call',90)|text)
        overlap=list(view.iter('node'))
        view=toolbar();view.set('clickable','true')
        SubElement(view,'node',node('End call',150)|text)
        portal=list(view.iter('node'))
        expected=(90,100,110,140)
        for tree in (active,nested,portal):
            self.assertEqual(target(tree),(expected,None))
            self.assertEqual(target(tree[::-1]),(expected,None))
        host=Element('node',{'package':PKG,'class':'android.webkit.WebView'})
        row=toolbar();row.set('class','android.view.View');host.append(row)
        floating=SubElement(host,'node',{'package':PKG,'class':'android.view.View','clickable':'true','focusable':'false'})
        SubElement(floating,'node',node('End call',150)|text)
        self.assertEqual(target(list(host.iter('node'))),(expected,None))
        for control,key,value in [(row[0],'enabled','false'),(row[1],'checked','false'),(row[0],'class','android.widget.Button'),
                                  (row[1],'bounds','[50,250][70,290]'),
                                  (row[0],'bounds',row[1].get('bounds')),(floating,'class','android.widget.Button'),
                                  (floating,'focusable','true')]:
            old=control.get(key);control.set(key,value)
            self.assertIsNone(target(list(host.iter('node')))[0]);control.set(key,old)
        for key,value in [('class','android.widget.Button'),('clickable','true'),('enabled','false'),('focusable','true')]:
            view=toolbar();SubElement(view,'node',node('End call',150)|text|{key:value})
            self.assertIsNone(target(list(view.iter('node')))[0])
        view=toolbar();group=SubElement(view,'node',{'clickable':'true'})
        SubElement(group,'node',node('End call',150)|text)
        missing=toolbar();missing.remove(missing[0])
        for bad in (overlap,active*2,active[1:],list(view.iter('node')),list(missing.iter('node')),
                    [node('End call',0,'other')],[],active+[portal[-1]]):
            self.assertIsNone(target(bad)[0])
        d=Mock();mark=Mock()
        d.nodes.side_effect=[overlap,active,overlap,nested,portal]
        d.shell.side_effect=RuntimeError('uncertain gesture')
        with self.assertRaisesRegex(RuntimeError,'uncertain gesture'):phone['connected'](d,mark,hangup=True)
        d.shell.assert_called_once_with('input','tap',100,120)
        d.reset_mock();d.nodes.side_effect=None
        for tree,issue in [(overlap,'call-end-overlay'),(portal,'call-end-unusable')]:
            d.nodes.return_value=tree;mark.reset_mock()
            with patch('time.monotonic',side_effect=[0,1,2,3,17]),self.assertRaises(RuntimeError):
                phone['connected'](d,mark,hangup=True)
            mark.assert_called_once_with(issue);d.shell.assert_not_called()

    def test_foreign_ambiguous_disabled_or_unsettled_prompts_are_not_grants(self):
        for trees,count in (([banner*2],0),([banner,permission('Allow other to record audio?',40)],1),
                ([banner,permission('Allow Element X to record audio and take pictures and video?',40)],1),
                ([banner,[mic[0],mic[1]|{'resource-id':SYSTEM+':id/permission_allow_always_button'}]],1),
                ([banner,mic*2],1),([banner,mic,lobby,RuntimeError('missing camera')],2),([banner,camera,mic,lobby*2],3),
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
        d=Mock();d.nodes.side_effect=[both,both,mic,camera,lobby,active]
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
