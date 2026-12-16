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
    def test_stable_one_shot_connect_and_no_fallback_on_uncertain_submission(self):
        for controls, action in [([CONNECT],call('input','tap',190,560)),([],call('input','keyevent',66))]:
            phone=Mock(); phone.nodes.return_value=[ADDRESS,*controls]
            phone.shell.side_effect=RuntimeError('uncertain')
            with self.assertRaisesRegex(RuntimeError,'uncertain'):
                client.submit_server(phone,FIELD,Mock())
            phone.type.assert_called_once_with(client.ORIGIN)
            self.assertEqual(phone.shell.call_args_list,[action])
            self.assertEqual(phone.nodes.call_count,2)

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
