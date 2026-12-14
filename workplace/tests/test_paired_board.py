"""Private wire and attribution controls, not a VM witness."""
import json
import os
import socket
import time
from paired_board import finish
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
from uuid import uuid4

from board_link import execute


class BoardLink(unittest.TestCase):
    def setUp(self):
        self.subject={'issuer':'https://issuer.invalid','sub':'test-lane'}
        self.owner={**self.subject,'sub':'owner'}
        self.lane=str(uuid4())
        self.binding={'lane':self.lane,'owner':self.owner,'actor':self.subject}
        self.row={**self.owner,'enabled':True,'name':'fixture','uid':10000}
        self.request=dict(name='research',lane=self.lane,actor=self.subject,account='123',
                          args=['comment','1','Checked by native client abcdef00'],token='test-placeholder')

    def run_board(self,actor='123',members=None,**overrides):
        def result(data,rc=0):
            return subprocess.CompletedProcess([],rc,stdout=json.dumps(data).encode())
        label=subprocess.CompletedProcess([],0,stdout=(self.lane+' '+'f'*64).encode())
        if members is None: members=[{'cardId':'1','userId':actor}]
        outputs=[label,result({'result':{'item':{'id':actor}}}),
                 result({'result':{'item':{'id':'1'},'included':{'cardMemberships':members}}}),
                 result({'result':{'item':{'userId':actor,'text':'not a log field'}}})]
        with patch.object(Path,'is_file',return_value=True), patch.object(Path,'read_bytes',side_effect=[
                json.dumps(self.binding).encode(),json.dumps([self.row]).encode()]), \
                patch('subprocess.run',side_effect=outputs) as run:
            self.run_mock=run
            return execute({**self.request,**overrides})

    def test_search_is_bound_to_one_actor_and_one_term(self):
        import base64
        account=str(uuid4())
        payload=json.dumps(dict(iss='https://auth.p0.home.arpa/realms/p0v3',azp='p0-search-research',sub=account))
        token='test.'+base64.urlsafe_b64encode(payload.encode()).decode()+'.unsigned'
        request={**self.request,'token':token,'account':account,'args':['Debian documentation']}
        def call(**overrides):
            label=subprocess.CompletedProcess([],0,stdout=(self.lane+' '+'f'*64).encode())
            refusal=subprocess.CompletedProcess([],1,stdout=b'{"status":401}')
            with patch.object(Path,'is_file',return_value=True), patch.object(Path,'read_bytes',side_effect=[
                    json.dumps(self.binding).encode(),json.dumps([self.row]).encode()]), \
                    patch('subprocess.run',side_effect=[label,refusal]) as run:
                self.run_mock=run
                return execute({**request,**overrides},search=True)
        self.assertEqual(call(),{'status':401})
        self.assertEqual(self.run_mock.call_count,2)
        invocation=self.run_mock.call_args
        self.assertEqual(invocation.args[0][-2:],['searxng','Debian documentation'])
        self.assertNotIn(token,' '.join(invocation.args[0]))
        self.assertEqual(json.loads(invocation.kwargs['input'])['origin'],'https://websearch.p0.home.arpa')
        for change in (dict(name='parked'),dict(account=str(uuid4())),dict(args=['other'])):
            with self.assertRaises((PermissionError,ValueError)): call(**change)
            self.run_mock.assert_not_called()

    def test_wire_exits_after_final_reply(self):
        script = '''
        const setup=require(process.argv[1]);
        let id=0;
        (async()=>{
          const items=[];
          const session=await setup(async(_,user)=>{
            if(!user)return {items};
            items.push({...user,id:String(++id)});return {item:items.at(-1)};
          });
          session.issued(session.editor,'fixture');
          const reply=await session.native('fixture','show','123');
          if(reply.status!==404)throw Error('last reply missing');
          session.close();
        })();'''
        host,client=socket.socketpair()
        with host,client,host.makefile('rb') as reader:
            host.settimeout(5)
            env=dict(os.environ,PW_BOARD_WIRE=str(client.fileno()),PW_BOARD_LANES='paired-disposable')
            proc=subprocess.Popen(['node','-e',script,Path(__file__).with_name('board-link.cjs')],
                                  env=env,pass_fds=(client.fileno(),))
            try:
                client.close()
                for name,lane,uid in [('research',self.lane,'1'),('parked',str(uuid4()),'2')]:
                    host.sendall(json.dumps(dict(name=name,lane=lane)).encode()+b'\n')
                    self.assertEqual(json.loads(reader.readline()),dict(name=name,id=uid))
                self.assertEqual(json.loads(reader.readline())['args'],['show','123'])
                host.sendall(b'{"status":404}\n')
                finish(host,proc,time.monotonic()+5)
                self.assertEqual(proc.returncode,0)
            finally:
                if proc.poll() is None:
                    proc.kill();proc.wait()

    def test_one_write(self):
        self.assertEqual(self.run_board(),{'result':{'item':{'userId':'123'}}})
        self.assertEqual(self.run_mock.call_count,4)
        inspect,who,assignment,write=self.run_mock.call_args_list
        self.assertEqual(assignment.args[0][-2:],['show','1'])
        self.assertIsNone(inspect.kwargs['input'])
        self.assertEqual(who.args[0][-1],'whoami')
        self.assertEqual(write.args[0][-3:],self.request['args'])
        for call in (who,assignment,write):
            self.assertNotIn(self.request['token'],' '.join(call.args[0]))
            self.assertEqual(json.loads(call.kwargs['input'])['token'],self.request['token'])

    def test_assignment_required_even_for_editor(self):
        for rows in ([],[dict(cardId='2',userId='123')],[dict(cardId='1',userId='other')],
                     [dict(cardId='1',userId='123')]*2):
            for args in (self.request['args'],['move','1','2','--position','65536']):
                with self.assertRaises(PermissionError): self.run_board(members=rows,args=args)
                self.assertEqual(self.run_mock.call_count,3)
                self.assertEqual(self.run_mock.call_args.args[0][-2:],['show','1'])

    def test_mismatch_before_mutation(self):
        with self.assertRaises(PermissionError): self.run_board('456')
        self.assertEqual(self.run_mock.call_count,2)
        with self.assertRaises(PermissionError): self.run_board(lane=str(uuid4()))
        self.run_mock.assert_not_called()
        with self.assertRaises(ValueError): self.run_board(args=['comment','1','other'])
        self.run_mock.assert_not_called()
