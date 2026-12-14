import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import AsyncMock, Mock, patch
from urllib.parse import urlsplit
from uuid import uuid4

nb=runpy.run_path(str(Path(__file__).resolve().parents[1]/'clients/notebook.py'))


def message(kind,channel='iopub',parent='request',**content):
    return dict(parent_header={'msg_id':parent},header={'msg_type':kind},channel=channel,content=content)


def response(status,body):
    result=Mock(status=status)
    result.headers.get_content_type.return_value='application/json'
    result.read.return_value=json.dumps(body).encode()
    return result


class Notebook(unittest.TestCase):
    def test_requires_idle_and_correlated_reply(self):
        rows=[message('status',parent='other',execution_state='idle'),
              message('stream',name='stdout',text='42\n'),
              message('execute_reply',channel='shell',status='ok',execution_count=1)]
        self.assertIsNone(nb['reply'](rows,'request'))
        rows.append(message('status',execution_state='idle'))
        self.assertEqual(nb['reply'](rows,'request'),(1,[dict(output_type='stream',name='stdout',text='42\n')]))
        with self.assertRaises(ValueError): nb['reply'](rows+[message('display_data')],'request')
        with self.assertRaises(RuntimeError): nb['reply'](rows+[rows[2]],'request')

    @patch('http.client.HTTPSConnection')
    def test_ambiguous_execution_never_replayed(self,connect):
        kernel=str(uuid4())
        client=connect.return_value
        client.getresponse.side_effect=[response(200,{'name':'member'}),response(201,{'id':kernel}),response(204,None)]
        exchange=AsyncMock(side_effect=TimeoutError())
        with patch.dict(nb['run'].__globals__,execute=exchange),self.assertRaises(TimeoutError):
            nb['run'](urlsplit('https://hub.invalid'),None,{'Authorization':'token test'},'member',{'code':'print(42)'})
        exchange.assert_awaited_once()
        self.assertEqual([call.args[:2] for call in client.request.call_args_list],[('GET','/hub/api/user'),
            ('POST','/user/member/api/kernels'),('DELETE','/user/member/api/kernels/'+kernel)])
