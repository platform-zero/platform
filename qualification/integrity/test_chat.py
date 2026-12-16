"""Synthetic recovery checks. Never logs messages, private material or store passwords."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess as sp
import tempfile
import unittest

import chat
import generation as g


@unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'), 'needs age')
class Chat(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = self.root/'identity'
        sp.run(['age-keygen','-o',self.key],check=True,stderr=sp.DEVNULL)
        recipient = sp.check_output(['age-keygen','-y',self.key],text=True).strip()
        fixture = chat.Fixture(recipient)
        self.text = 'Review requested '+secrets.token_hex(8)
        rand = lambda:base64.b64encode(os.urandom(32)).decode().rstrip('=')
        peer = dict(curve=rand(),signing=rand(),user='@chatalice:matrix.p0.home.arpa',id='ALICE')
        self.binding = dict(device='ABCDEF0123456789',user='@chatbob:matrix.p0.home.arpa',origin='https://matrix.p0.home.arpa')
        grant = dict(service='matrix',username=self.binding['user'],origin=self.binding['origin'],device=self.binding['device'],
                     token='synthetic-bearer',key='not-used',peer=peer)
        fixture.provision(dict(grant=grant,args=['init']))
        with self.assertRaises(g.Invalid):fixture.provision(dict(grant=grant,args=['init']))
        request = dict(grant=grant,args=['read'],body=dict(expected=self.text,room='!room',event='$'+secrets.token_urlsafe(32)))
        fixture.provision(request)
        sealed = self.root/'device.age'
        reply = dict(result=dict(text=self.text))
        fixture.witness(request,reply,sealed)
        with self.assertRaises(g.Invalid):fixture.witness(request,reply,sealed)
        self.expected = chat.open_fixture(sealed,self.key,g.digest(sealed))
        self.assertNotIn('synthetic-bearer',json.dumps(self.expected))
        self.assertNotIn(self.text,json.dumps(self.expected))
        self.assertTrue(self.expected['password']==grant['key'])

    def test_sealed(self):
        self.assertEqual(self.expected['digest'],hashlib.sha256(self.text.encode()).hexdigest())

    def test_real_olm_no_login_or_store_writes(self):
        try:
            import olm
            from restore_device import verify
        except ImportError:
            self.skipTest('needs python-olm')
        account = olm.Account()
        session = olm.OutboundGroupSession()
        saved = olm.InboundGroupSession(session.session_key)
        data = dict(room_id='!room',type='m.room.message',content=dict(body=self.text,msgtype='m.text'))
        payload = session.encrypt(json.dumps(data))
        peer = self.expected['peer']
        event = dict(type='m.room.encrypted',sender=peer['user'],room_id='!room',
                     content=dict(algorithm='m.megolm.v1.aes-sha2',sender_key=peer['curve'],device_id=peer['id'],
                                  session_id=session.id,ciphertext=payload))
        b = self.binding
        (self.root/'binding.json').write_text(json.dumps(dict(identity=account.identity_keys,binding=b)))
        path = self.root/f"{b['user']}_{b['device']}.db"
        db = sqlite3.connect(path)
        password = self.expected['password']
        with db:
            db.execute('CREATE TABLE accounts(id,account,user_id,device_id)')
            db.execute('INSERT INTO accounts VALUES(1,?,?,?)',(account.pickle(password),b['user'],b['device']))
            db.execute('CREATE TABLE megolminboundsessions(account_id,room_id,session_id,session,fp_key,sender_key)')
            db.execute('INSERT INTO megolminboundsessions VALUES(1,?,?,?,?,?)',('!room',session.id,saved.pickle(password),peer['signing'],peer['curve']))
        db.close()
        before = g.digest(path)
        row = dict(expected=self.expected,event=event)
        self.assertEqual(verify(self.root,row),self.expected['digest'])
        for changed in [dict(digest='a'*64),dict(room='!other'),dict(peer=dict(peer,signing='untrusted'))]:
            with self.assertRaises(AssertionError):verify(self.root,dict(row,expected=dict(self.expected,**changed)))
        self.assertEqual(g.digest(path),before)
