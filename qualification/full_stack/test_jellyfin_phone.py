"""Stock Jellyfin server selection and Quick Connect are one-shot actions."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, call, patch

from failure_steps import client_step, step_exit

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('jellyfin_phone', ROOT/'journeys/jellyfin/android.py')
client = importlib.util.module_from_spec(spec)
with patch.object(sys, 'path', [str(ROOT/'journey_core'), *sys.path]):
    spec.loader.exec_module(client)


def node(text, **kw):
    return dict(package=client.PKG, text=text, enabled='true', bounds='[20,400][220,460]') | kw


FIELD = node('', **{'class':'android.widget.EditText', 'focused':'true'})
ADDRESS = FIELD | {'text':'Server address\n'+client.ORIGIN}
CONNECT = node('Connect', bounds='[120,520][260,600]')
CASE = ('jellyfin', 'stock-android')


class ServerEntry(unittest.TestCase):
    def test_phone_folder_is_roster_bound_not_return_only(self):
        controls=[node('Field Clock'),node('Phone screening'),node('Quick Connect')]
        self.assertEqual(client.library_controls(controls,[]),1+16+32+64)
        self.assertEqual(client.library_controls(controls+[node('private fixture'),node('123456')],[]),1+16+32+64)
        self.assertEqual(client.library_controls([], [node('deny')]),2)
        for code in ('123456','987654'):
            self.assertEqual(client.login_controls([node(code),node('private fixture')],code),3)
            self.assertEqual(client.login_controls([node('000001')],code),5)
            self.assertEqual(client.login_controls([node('Code expired'),node('OK',clickable='true')],code),16+16384)
        class AtLibrary(Exception): pass
        for roster,returning,expected in [('media-phone',False,'phone screening'),
                                          ('media-phone',True,'phone screening'),
                                          ('media-web',False,None),('',False,None)]:
            env={'PW_JELLYFIN_MODE':'sso','PW_CASE_ROSTER':roster}
            if returning:env['PW_CA_RETURN_PHONE']='jellyfin.phone-play'
            proc=Mock();proc.stdout.readline.return_value='READY library\n'
            with self.subTest(roster=roster,returning=returning), patch.object(client.sp,'Popen',return_value=proc), \
                 patch.object(client.select,'select',return_value=([proc.stdout],[],[])),patch.object(client,'stop'), \
                 patch.object(client,'device'),patch.object(client,'play',side_effect=AtLibrary) as play:
                with self.assertRaises(AtLibrary):client.paired(env,None,None)
                self.assertEqual(play.call_args.kwargs['folder'],expected)

    def test_stable_one_shot_connect_and_no_fallback_on_uncertain_submission(self):
        for controls, action in [([CONNECT],call('input','tap',190,560)),([],call('input','keyevent',66))]:
            phone=Mock(); phone.nodes.return_value=[ADDRESS,*controls]
            phone.shell.side_effect=RuntimeError('uncertain')
            with self.assertRaisesRegex(RuntimeError,'uncertain'):
                client.submit_server(phone,FIELD,Mock())
            phone.type.assert_called_once_with(client.ORIGIN)
            self.assertEqual(phone.shell.call_args_list,[action])
            self.assertEqual(phone.nodes.call_count,2)

        from xml.etree.ElementTree import Element
        # Device.nodes returns Element nodes, not attribute dictionaries.
        phone=Mock();unfocused=Element('node',FIELD|{'focused':'false'})
        phone.nodes.side_effect=[[unfocused],[unfocused],[Element('node',FIELD)],
                                 [Element('node',ADDRESS),Element('node',CONNECT)],
                                 [Element('node',ADDRESS),Element('node',CONNECT)]]
        client.submit_server(phone,FIELD|{'bounds':'[0,0][0,0]'},Mock())
        self.assertEqual(phone.shell.call_args_list,[call('input','tap',120,430),call('input','tap',190,560)])
        phone.type.assert_called_once_with(client.ORIGIN)
        phone=Mock()
        with self.assertRaises(RuntimeError):client.submit_server(phone,FIELD,Mock(),deadline=0)
        phone.type.assert_not_called();phone.shell.assert_not_called()

    def test_wrong_or_unsettled_address_or_button_never_submits(self):
        for bad in ([ADDRESS,ADDRESS,CONNECT],[ADDRESS,CONNECT,CONNECT],[ADDRESS],
                    [ADDRESS,CONNECT|{'enabled':'false'}],[ADDRESS|{'focused':'false'}],
                    [ADDRESS,CONNECT|{'bounds':'[120,522][260,602]'}],
                    [ADDRESS|{'text':client.ORIGIN+'.invalid'},CONNECT],
                    [ADDRESS|{'text':client.ORIGIN+'\nhttps://other.invalid'},CONNECT]):
            phone=Mock();phone.nodes.side_effect=[[ADDRESS,CONNECT],bad]
            with self.assertRaises(RuntimeError):client.submit_server(phone,FIELD,Mock())
            phone.shell.assert_not_called()
            phone.type.assert_called_once_with(client.ORIGIN)

    def test_only_app_challenge_and_one_approval_even_on_error(self):
        other=node('123456',package='other')
        quick=node('Use Quick Connect')
        folder=node('Phone screening');film=node('Field Clock');choose=client.library_action
        self.assertEqual(choose([folder],'library','phone screening'),('collection',folder))
        self.assertIsNone(choose([folder],'collection','phone screening'))
        self.assertIsNone(choose([node('Web screening'),film|{'package':'other'}],'library','phone screening'))
        self.assertEqual(choose([folder,film],'library','phone screening'),('detail',film))
        with self.assertRaises(RuntimeError):choose([film,film],'collection','phone screening')
        link=film|{'clickable':'true'};caption=film|{'clickable':'false'}
        for tree in ([caption,link],[link,caption]):
            self.assertEqual(choose(tree,'collection','phone screening'),('detail',link))
        poster=node('',**{'content-desc':'Field Clock','clickable':'true','bounds':'[20,180][220,390]'})
        for tree in ([poster,link],[link,poster]):
            self.assertEqual(choose(tree,'library','phone screening'),('detail',link))
        self.assertEqual(choose([link,link,folder],'library','phone screening'),('collection',folder))
        with self.assertRaises(RuntimeError):choose([link,link],'collection','phone screening')
        self.assertTrue(client.signed_out([node('Log in with Quick Connect')]))
        self.assertTrue(client.signed_out([FIELD|{'password':'false'},CONNECT]))
        self.assertFalse(client.signed_out([FIELD|{'password':'true'},CONNECT]))
        self.assertFalse(client.signed_out([node('Sign Out'),quick]))
        self.assertIsNone(client.quick_connect([quick|{'package':'other'}]))
        with self.assertRaises(RuntimeError):client.quick_connect([quick,quick])
        for codes,approved in [([other,node('654321')],True),([node('654321'),node('654321')],False)]:
            phone=Mock();phone.shell.return_value=b'Status: ok\n'
            phone.nodes.side_effect=[[FIELD],[ADDRESS,CONNECT],[ADDRESS,CONNECT],[quick],codes]
            approve=Mock(side_effect=RuntimeError('uncertain'))
            with patch.object(client.time,'sleep'), self.assertRaises(RuntimeError):
                client.play(phone,None,approve)
            if approved:approve.assert_called_once_with('654321')
            else:approve.assert_not_called()
            self.assertEqual(phone.shell.call_args_list[1:],[call('input','tap',190,560),call('input','tap',120,430)])

    def test_expired_challenge_and_stale_signin_do_not_submit(self):
        quick=node('Use Quick Connect')
        modal=[quick,node('Quick Connect'),node('654321'),node('Got it'),node('Sign in'),
               node('OK',clickable='true'),node('',password='true',**{'class':'android.webkit.WebView'})]
        self.assertEqual(client.library_controls(modal,[]),11285)
        self.assertEqual(client.login_controls(modal,'654321'),49155)
        # Reproduce the old selector failure without inferring a unique tap.
        with self.assertRaisesRegex(RuntimeError,'ambiguous'):client.quick_connect(modal)
        self.assertTrue(client.pending_login(modal,'654321'))
        with self.assertRaisesRegex(RuntimeError,'challenge refused'):
            client.pending_login(modal+[node('Code expired')],'654321')
        with self.assertRaisesRegex(RuntimeError,'changed device challenge'):
            client.pending_login(modal,'999999')
        phone=Mock();phone.shell.return_value=b'Status: ok\n';approve=Mock()
        film=node('Field Clock')
        phone.nodes.side_effect=[[FIELD],[ADDRESS,CONNECT],[ADDRESS,CONNECT],[quick],[node('654321')],
                                 modal,modal,[film],[film],RuntimeError('reached film')]
        with patch.object(client.time,'sleep'),patch.object(client,'tap_node') as tap, self.assertRaisesRegex(RuntimeError,'reached film'):
            client.play(phone,None,approve,folder='phone screening')
        approve.assert_called_once_with('654321')
        self.assertEqual(tap.call_args_list[-1],call(phone,film,client.PKG))
        self.assertFalse(any(args.args[1] in modal[1:] for args in tap.call_args_list))
        proc=Mock();proc.poll.return_value=None;proc.stdout.readline.side_effect=['READY library\n','CONFIRMED device\n']
        def failed_phone(d,person,approve,**kwargs):
            approve('654321');raise RuntimeError('failed phone')
        with patch.object(client.sp,'Popen',return_value=proc),patch.object(client,'device'),patch.object(client,'stop'), \
             patch.object(client.select,'select',return_value=([proc.stdout],[],[])),patch.object(client,'play',side_effect=failed_phone), \
             self.assertRaisesRegex(RuntimeError,'failed phone'):
            client.paired({'PW_JELLYFIN_MODE':'sso'},None,None)
        proc.stdin.write.assert_called_once_with('pair 654321\n');proc.stdin.close.assert_called_once()
        proc.wait.assert_called_once();proc.communicate.assert_not_called()
        for late in (False,True):
            clock=[0];phone=Mock();phone.shell.return_value=b'Status: ok\n'
            phone.nodes.side_effect=[[FIELD],[ADDRESS,CONNECT],[ADDRESS,CONNECT],[quick],[node('654321')],
                                     [quick,node('Continue')],RuntimeError('end')]
            def mark(step):
                if late and step=='issuer-approval':clock[0]=151
            approve=Mock()
            with patch.object(client.time,'sleep'),patch.object(client.time,'monotonic',side_effect=lambda:clock[0]), \
                    self.assertRaisesRegex(RuntimeError,'late device approval' if late else '^end$'):
                client.play(phone,None,approve,mark=mark)
            self.assertEqual(approve.call_count,0 if late else 1)
            self.assertEqual(phone.shell.call_args_list[1:],[call('input','tap',190,560),call('input','tap',120,430)])

    def test_no_retry_and_only_fixed_error_codes_on_server_refusal(self):
        for text,kind in [('Unable to resolve host','dns'),('Certificate error','tls'),
                          ('Connect timed out','timeout'),('Unable to reach server','unreachable')]:
            failure=node(text+' private value')
            self.assertIsNone(client.server_refusal([failure|{'package':'other'}]))
            phone=Mock();phone.shell.return_value=b'Status: ok\n'
            phone.nodes.side_effect=[[FIELD],[ADDRESS,CONNECT],[ADDRESS,CONNECT],[failure,CONNECT,node('Continue')]]
            marks=[]
            with patch.object(client.time,'sleep'), self.assertRaisesRegex(RuntimeError,'refused the server'):
                client.play(phone,None,Mock(),mark=marks.append)
            self.assertEqual(marks[-1],'phone-server-'+kind)
            self.assertEqual(client_step(CASE,step_exit(CASE,marks[-1])),marks[-1])
            self.assertEqual(phone.shell.call_args_list[1:],[call('input','tap',190,560)])
