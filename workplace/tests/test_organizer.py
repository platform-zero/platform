import argparse
import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

try:
    import vobject
except ImportError:
    vobject=None

cli=runpy.run_path(str(Path(__file__).resolve().parents[1]/'clients/p0'))


@unittest.skipUnless(vobject,'requires Debian python3-vobject')
class Organizer(unittest.TestCase):
    event={'title':'One; private, appointment','start':'2027-03-10T10:00:00Z','end':'2027-03-10T11:00:00Z'}
    contact={'given':'Alex','family':'Sample','email':'sample@example.invalid'}

    def send(self,action,fields,status=201):
        parser=argparse.ArgumentParser()
        cli['commands'](parser)
        args=parser.parse_args(['sogo',action])
        grant=dict(service='sogo',origin='https://dav.invalid',username='project',token='placeholder')
        with patch('http.client.HTTPSConnection') as conn,patch('sys.stdin') as source:
            source.buffer=io.BytesIO(json.dumps(fields).encode())
            self.request=conn.return_value.request
            conn.return_value.getresponse.return_value.status=status
            result=cli['invoke'](args,grant)
            self.request.assert_called_once()
            method,path,data,headers=self.request.call_args.args
            self.assertEqual(method,'PUT')
            self.assertEqual(headers['If-None-Match'],'*')
            self.assertTrue(headers['Authorization'].startswith('Basic '))
            if status==201:
                kind='Calendar' if action=='event' else 'Contacts'
                self.assertEqual(path,'/SOGo/dav/project/'+kind+'/personal/'+result['result']['resource'])
            return result,vobject.readOne(data.decode())

    def test_private(self):
        _,calendar=self.send('event',self.event)
        self.assertEqual(calendar.vevent.summary.value,self.event['title'])
        self.assertNotIn('attendee',calendar.vevent.contents)
        self.assertEqual(calendar.vevent.contents['class'][0].value,'PRIVATE')
        _,card=self.send('contact',self.contact)
        self.assertEqual(card.fn.value,'Alex Sample')
        self.assertEqual(card.email.value,self.contact['email'])

    def test_no_retry_or_invitations(self):
        self.assertEqual(self.send('event',self.event,412)[0]['error'],'write-uncertain')
        for change in ({'attendee':'test@example.invalid'},{'end':self.event['start']},{'title':'x\nATTENDEE:x'}):
            with self.assertRaises(ValueError):
                self.send('event',{**self.event,**change})
            self.request.assert_not_called()
