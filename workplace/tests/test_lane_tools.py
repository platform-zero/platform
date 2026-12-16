"""No model, site or application account required for these adapter checks."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'clients'))
import lane
import board_link


class Tools(unittest.TestCase):
    def test_shared_handoff_never_relabels_an_earlier_checkpoint(self):
        from types import SimpleNamespace
        from native import run_client
        with tempfile.TemporaryDirectory() as temp,patch('native.subprocess.run') as client:
            checkpoint=Path(temp)/'review.png'
            site=SimpleNamespace(review_image=None)
            seen=[]
            def collect(site,case,index,directory):
                seen.append((case[0],checkpoint.read_text()))
                site.review_image={'file':case[0]}
            checkpoint.write_text('stale')
            with self.assertRaisesRegex(RuntimeError,'stale'):
                run_client('stalwart',{'PW_SITE':temp},site,6,collect)
            client.assert_not_called()
            checkpoint.unlink()
            for index,app in enumerate(('stalwart','sogo'),6):
                client.side_effect=lambda *a,**kw: checkpoint.write_text(app)
                run_client(app,{'PW_SITE':temp},site,index,collect)
                self.assertFalse(checkpoint.exists())
            self.assertEqual(seen,[('stalwart','stalwart'),('sogo','sogo')])

    def test_lease(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,P0_LANE_ID='research'),patch('lane.time.time',return_value=1000):
            root=Path(t); actor=root/'identity'; path=root/'forgejo.issue.json'
            who=dict(issuer='https://issuer.invalid',sub='lane-subject',lane='research')
            actor.write_text(json.dumps(who))
            grant=dict(service='forgejo',origin='https://forgejo.example.invalid',token='example-grant')
            record=dict(grant=grant,expires=1060,action='issue',actor=who)
            def read(): return lane.lease('forgejo','issue',actor=actor,directory=root)
            path.write_text(json.dumps(record)); path.chmod(0o600)
            self.assertEqual(read(),grant)
            path.chmod(0o640)
            with self.assertRaises(PermissionError): read()
            path.chmod(0o600)
            for change in (dict(expires=1000),dict(expires=4601),dict(action='comment'),dict(grant=dict(grant,service='planka')),
                           dict(actor=dict(who,sub='owner')),dict(actor=dict(who,lane='parked'))):
                path.write_text(json.dumps(dict(record,**change)))
                with self.assertRaises(PermissionError): read()
            path.unlink();path.symlink_to(actor)
            with self.assertRaises(OSError): read()

    def test_display(self):
        grant=dict(token='example-bearer',key='example-store-key')
        result={'result':[{'name':'a','access_token':'no','authorization':'no','apiKey':'no'}]}
        self.assertEqual(lane.display(result,grant),{'result':[{'name':'a'}]})
        for secret in grant.values():
            with self.assertRaises(ValueError): lane.display({'result':'reflected '+secret},grant)

    def test_real_driver_socket(self):
        # Exercise the Node driver and Python adapter on a private inherited FD.
        # Only the CLI transaction is doubled. No network or browser fallback.
        script="""const run=require('./native.cjs')('matrix');
        run({token:'synthetic',key:'store',device:'one'},'react',{room:'space',key:'👍'}).then(r=>{
          if(r.result.event!=='observed')process.exitCode=1;
        });"""
        host,child=socket.socketpair()
        with host,child:
            host.settimeout(8)
            env=dict(PATH=os.environ['PATH'],PW_JOURNEY_SITE='scoped-arpa',PW_WEB_PORT='35351',P0_NATIVE_LANE_FD=str(child.fileno()))
            proc=subprocess.Popen(['node','-e',script],env=env,cwd=HERE,pass_fds=(child.fileno(),),stdout=subprocess.DEVNULL)
            child.close()
            try:
                with host.makefile('rb') as pipe:
                    item=json.loads(pipe.readline(60001))
                    self.assertEqual(item['grant']['origin'],'https://matrix.p0.home.arpa')
                    self.assertEqual(item['grant']['key'],'store')
                    self.assertEqual(item['body']['key'],'👍')
                    host.sendall(b'{"result":{"event":"observed"}}\n')
                    self.assertEqual(proc.wait(timeout=8),0)
                    self.assertEqual(pipe.read(1),b'')
            finally:
                if proc.poll() is None: proc.kill();proc.wait()

    def test_native_routes(self):
        compile(board_link.LANE_CALL,'lane','exec')
        with patch('board_link.target') as target:
            for name,service,origin,username,verb in [('parked','forgejo','https://forgejo.p0.home.arpa','user','issue'),
                    ('research','forgejo','https://auth.p0.home.arpa','user','issue'),
                    ('research','stalwart','imaps://mail:2993','bob@p0.home.arpa','inbox'),
                    ('parked','stalwart','smtps://mail:2465','bob@p0.home.arpa','send')]:
                grant=dict(service=service,origin=origin,username=username)
                with self.assertRaises(PermissionError): board_link.native(dict(name=name,grant=grant,args=[verb]))
            target.assert_not_called()
