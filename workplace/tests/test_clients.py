"""Offline protocol checks, not proof of service configuration or authentication."""
import argparse
import contextlib
import io
import json
import runpy
from pathlib import Path
import unittest
from unittest.mock import patch

cli = runpy.run_path(str(Path(__file__).resolve().parents[1]/'clients/p0'))


def args(command):
    parser=argparse.ArgumentParser()
    cli['commands'](parser)
    return parser.parse_args(command.split())


class Clients(unittest.TestCase):
    def test_reads(self):
        cases = {'planka list 45':'/api/lists/45/cards',
                 'matrix whoami':'/_matrix/client/v3/account/whoami',
                 'searxng Debian':'/search?q=Debian&format=json',
                 'jupyterhub whoami':'/hub/api/user',
                 'grafana dashboard board1':'/api/dashboards/uid/board1',
                 'jellyfin search Otter':'/Items?SearchTerm=Otter',
                 'forgejo issues research docs':'/api/v1/repos/research/docs/issues',
                 'wikijs search c7641e8b-c547-48ab-bd01-984643d8e323 Otter':
                     '/_api/sites/c7641e8b-c547-48ab-bd01-984643d8e323/pages/search?query=Otter',
                 'donetick list':'/api/v1/chores/', 'firefly-iii accounts':'/api/v1/accounts',
                 'seafile libraries':'/api2/repos/', 'homeassistant state switch.virtual':'/api/states/switch.virtual',
                 'mastodon notifications':'/api/v1/notifications'}
        for cmd, path in cases.items():
            with self.subTest(command=cmd):
                self.assertEqual(cli['operation'](args(cmd)),('GET',path,None))

    def test_wrong_grant_and_unsafe_resource(self):
        for service,origin in [('wiki','https://test.invalid'),('planka','http://test.invalid'),
                               ('planka','https://test.invalid/path'),('planka','https://x@test.invalid')]:
            with self.assertRaises(ValueError):
                cli['invoke'](args('planka show 1'),dict(service=service,origin=origin,token='dummy'))
        with contextlib.redirect_stderr(io.StringIO()):
            for text in ('forgejo issues .. secret','planka show 1/../../','grafana dashboard https://test.invalid'):
                with self.assertRaises(SystemExit):
                    args(text)

    @patch('http.client.HTTPSConnection')
    def test_ledger_json_api(self,connect):
        grant=dict(service='firefly-iii',origin='https://ledger.invalid',token='dummy')
        reply=connect.return_value.getresponse.return_value
        reply.status=200;reply.read.return_value=b'{"data":[]}'
        for media in ['application/json','application/vnd.api+json','text/html','application/problem+json']:
            reply.headers.get_content_type.return_value=media
            result=cli['invoke'](args('firefly-iii accounts'),grant)
            self.assertEqual('result' in result,media in ('application/json','application/vnd.api+json'))
        reply.headers.get_content_type.return_value='application/vnd.api+json'
        self.assertNotIn('result',cli['invoke'](args('planka show 1'),dict(grant,service='planka')))

    @patch('http.client.HTTPSConnection')
    def test_no_write_replay_or_redirect(self, connect):
        grant=dict(service='planka', origin='https://planka.invalid',token='dummy')
        for code in [301,307,401,403,404,500,502]:
            connect.reset_mock()
            connection=connect.return_value
            connection.getresponse.return_value.status=code
            out=cli['invoke'](args('planka move 1 2 --position 100'),grant)
            self.assertEqual(out['status'],code)
            self.assertEqual(connection.request.call_count,1)
            request=connection.request.call_args.args
            self.assertEqual(request[:2],('PATCH','/api/cards/1'))
            self.assertEqual(request[3]['X-API-Key'],'dummy')
            self.assertEqual(out['error'],'denied-or-absent' if code in (401,403,404) else 'write-uncertain')

    @patch('http.client.HTTPSConnection')
    def test_dav(self, connect):
        reply = connect.return_value.getresponse.return_value
        reply.status=207
        reply.read.return_value=(b'<multistatus xmlns="DAV:"><response><propstat><status>HTTP/1.1 200 OK</status>'
                                 b'<prop><displayname>Team</displayname></prop></propstat></response></multistatus>')
        grant=dict(service='sogo',origin='https://dav.invalid',username='project',token='dummy')
        self.assertEqual(cli['invoke'](args('sogo calendars'),grant),{'result':['Team']})
        self.assertEqual(connect.return_value.request.call_args.args[:2],('PROPFIND','/SOGo/dav/project/Calendar/'))

    @patch('smtplib.SMTP_SSL')
    def test_local_submission(self, connect):
        connection=connect.return_value.__enter__.return_value
        connection.send_message.return_value={}
        grant=dict(service='stalwart',origin='smtps://mail.invalid',username='writer@site.invalid',token='dummy')
        with patch('sys.stdin') as source:
            for recipient in ('other@remote.invalid','second@site.invalid,third@site.invalid','second@site.invalid'):
                source.buffer=io.BytesIO(json.dumps(dict(recipient=recipient,subject='Independent review',text='Private proof')).encode())
                if recipient!='second@site.invalid':
                    with self.assertRaises(ValueError): cli['invoke'](args('stalwart send'),grant)
                    connect.assert_not_called()
                else:
                    result=cli['invoke'](args('stalwart send'),grant)
            self.assertTrue(result['result']['accepted'])
            connection.login.assert_called_once_with('writer@site.invalid','dummy')
            self.assertEqual(connection.send_message.call_count,1)
            self.assertEqual(connection.send_message.call_args.kwargs,dict(from_addr=grant['username'],to_addrs=['second@site.invalid']))

    @patch('http.client.HTTPSConnection')
    def test_virtual_only(self,connection):
        grant=dict(service='homeassistant',origin='https://home.invalid',token='test',helpers=['input_boolean.hall_switch'])
        for wrong in ('switch.door','input_boolean.other'):
            with self.assertRaises(PermissionError):
                cli['invoke'](args('homeassistant virtual '+wrong+' on'),grant)
        with self.assertRaises(ValueError):
            cli['invoke'](args('homeassistant virtual switch.door on'),dict(grant,helpers=['switch.door']))
        connection.assert_not_called()
        self.assertEqual(cli['operation'](args('homeassistant virtual input_boolean.hall_switch on')),
                         ('POST','/api/services/input_boolean/turn_on',{'entity_id':'input_boolean.hall_switch'}))

    def test_constrained_documents(self):
        op=cli['operation']
        wiki=args('wikijs draft 426211e7-b600-4659-91c1-11395c72cbb3')
        page=dict(path='handbook/research',title='Research',content='Review')
        self.assertEqual(op(wiki,page)[2]['publishState'],'draft')
        rendered=op(wiki,dict(page,content='**Review** <script>bad</script> ![x](https://other.invalid/a)'))[2]
        self.assertIn('<strong>Review</strong>',rendered['render'])
        self.assertNotIn('<script>',rendered['render']);self.assertNotIn('<img',rendered['render'])
        for invalid in (dict(page,path='../private'),dict(page,publishState='published'),dict(page,render='untrusted')):
            with self.assertRaises(ValueError): op(wiki,invalid)
        message=args('mastodon direct')
        self.assertEqual(op(message,dict(recipient='bob',text='Review'))[2],dict(status='@bob Review',visibility='direct'))
        with self.assertRaises(ValueError): op(message,dict(recipient='bob',text='@other'))
        dashboard=args('grafana create projects')
        draft=dict(title='Query',panels=[{'type':'timeseries'}])
        self.assertFalse(op(dashboard,draft)[2]['overwrite'])
        self.assertNotIn('folderUid',op(args('grafana create @root'),draft)[2])
        with self.assertRaises(ValueError): op(dashboard,dict(draft,uid='existing'))
        query=args('grafana query metrics')
        body={'from':1000,'to':2000,'expression':'up'}
        self.assertEqual(op(query,body)[2]['queries'][0]['datasource']['uid'],'metrics')
        with self.assertRaises(ValueError): op(query,dict(body,to=90000000))
        expense=args('firefly-iii expense 45')
        entry=dict(date='2026-12-15T01:00:00+11:00',destination='Cafe',description='Lunch',amount='1.50',currency='AUD')
        self.assertTrue(op(expense,entry)[2]['error_if_duplicate_hash'])
        for wrong in ('NaN','0','-1',1.50):
            with self.assertRaises(ValueError): op(expense,dict(entry,amount=wrong))

    @patch('http.client.HTTPSConnection')
    def test_external_completion_no_fallback(self,connect):
        grant=dict(service='donetick',origin='https://tasks.invalid',token='placeholder')
        conn=connect.return_value
        conn.getresponse.return_value.status=403
        self.assertEqual(cli['invoke'](args('donetick complete 12'),grant)['status'],403)
        conn.request.assert_called_once()
        self.assertEqual(conn.request.call_args.args[:3],('POST','/eapi/v1/chore/12/complete',None))
        self.assertEqual(cli['operation'](args('donetick tasks')),('GET','/eapi/v1/chore',None))

    @patch('http.client.HTTPSConnection')
    def test_scoped_publication(self,connect):
        site='426211e7-b600-4659-91c1-11395c72cbb3'
        grant=dict(service='wikijs',origin='https://wiki.invalid',token='placeholder')
        publish=args('wikijs publish '+site)
        for denied in (grant,dict(grant,publishSite='another')):
            with self.assertRaises(PermissionError): cli['invoke'](publish,denied)
        connect.assert_not_called()
        self.assertEqual(cli['operation'](publish,dict(path='handbook/test',title='Test',content='Review'))[2]['publishState'],'published')

    @patch('http.client.HTTPSConnection')
    def test_direct_session_is_not_an_external_token(self,connect):
        grant=dict(service='donetick',origin='https://tasks.invalid',token='placeholder')
        session=dict(grant,auth='session')
        daily=args('donetick daily 12');fields={'title':'Water basil','due':'2027-01-08T12:00:00Z'}
        method,path,task=cli['operation'](daily,fields)
        self.assertEqual((method,path,task['assignedTo'],task['assignees']),('POST','/api/v1/chores/',12,[{'userId':12}]))
        for invalid in (dict(fields,due='tomorrow'),dict(fields,completedBy=12),dict(fields,notification=True)):
            with self.assertRaises(ValueError): cli['operation'](daily,invalid)
        for action,credentials in [('do 12',grant),('daily 12',grant),('complete 12',session),('tasks',session)]:
            with self.assertRaises(PermissionError): cli['invoke'](args('donetick '+action),credentials)
        connect.assert_not_called()
        conn=connect.return_value
        conn.getresponse.return_value.status=403
        self.assertEqual(cli['invoke'](args('donetick do 12'),session)['status'],403)
        conn.request.assert_called_once()
        method,path,body,headers=conn.request.call_args.args
        self.assertEqual((method,path,body),('POST','/api/v1/chores/12/do',b'{}'))
        self.assertNotIn('secretkey',headers)
        self.assertEqual(headers['Authorization'],'Bearer placeholder')

    def test_issue_writer(self):
        self.assertEqual(cli['operation'](args('forgejo comment pilot draft 1 Reviewed')),
                         ('POST','/api/v1/repos/pilot/draft/issues/1/comments',{'body':'Reviewed'}))

    @patch('http.client.HTTPSConnection')
    def test_single_origin_upload(self,connect):
        grant=dict(service='seafile',origin='https://files.invalid',token='dummy')
        draft=args('seafile draft c7641e8b-c547-48ab-bd01-984643d8e323 note.txt')
        connection=connect.return_value
        reply=connection.getresponse.return_value
        reply.status=200
        reply.headers.get_content_type.return_value='application/json'
        path='/seafhttp/upload-api/'+'b'*32
        with patch('sys.stdin') as stdin:
            for invalid in ('https://other.invalid'+path,'https://files.invalid/api2/','https://files.invalid'+path+'?redirect=other'):
                connection.reset_mock()
                stdin.buffer=io.BytesIO(b'{"text":"Review"}')
                reply.read.return_value=json.dumps(invalid).encode()
                with self.assertRaises(ValueError): cli['invoke'](draft,grant)
                connection.request.assert_called_once()
            connection.reset_mock()
            stdin.buffer=io.BytesIO(b'{"text":"Review"}')
            item=dict(name='note.txt',size=6,id='a'*40)
            reply.read.side_effect=[json.dumps(grant['origin']+path).encode(),json.dumps([item]).encode()]
            self.assertEqual(cli['invoke'](draft,grant),{'result':item})
            get,post=connection.request.call_args_list
            self.assertEqual(get.kwargs['headers']['Authorization'],'Token dummy')
            self.assertEqual(post.args[:2],('POST',path+'?ret-json=1'))
            self.assertNotIn('Authorization',post.args[3])
            self.assertIn(b'name="replace"\r\n\r\n0\r\n',post.args[2])

    @patch('imaplib.IMAP4_SSL')
    def test_inbox(self, connect):
        connection=connect.return_value.__enter__.return_value
        connection.status.return_value=('OK',[b'INBOX (UNSEEN 2 MESSAGES 7)'])
        grant=dict(service='stalwart',origin='imaps://mail.invalid',username='project',token='dummy')
        self.assertEqual(cli['invoke'](args('stalwart inbox'),grant),{'result':{'messages':7,'unseen':2}})
        connection.login.assert_called_once_with('project','dummy')

    @patch('imaplib.IMAP4_SSL')
    def test_imap_receipt_never_marks_read(self,connect):
        conn=connect.return_value.__enter__.return_value
        conn.status.return_value=('OK',[b'INBOX (MESSAGES 1 UNSEEN 1)'])
        conn.select.return_value=('OK',[b'1'])
        conn.uid.side_effect=[('OK',[b'9']),('OK',[(b'1 (UID 9',b'Message-ID: <1.2@test.invalid>\r\n\r\n'),b')'])]
        grant=dict(service='stalwart',origin='imaps://mail.invalid',username='reader',token='dummy')
        command=args('stalwart inbox --message-id <1.2@test.invalid>')
        self.assertEqual(cli['invoke'](command,grant)['result'],dict(messages=1,unseen=1,matched=True))
        conn.select.assert_called_once_with('INBOX',readonly=True)
        self.assertEqual(conn.uid.call_args_list[0].args,('SEARCH',None,'HEADER','Message-ID','"1.2@test.invalid"'))
        self.assertEqual(conn.uid.call_args.args,('FETCH',b'9','(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])'))
        missing=('OK',[b''])
        candidate=('OK',[b'9'])
        valid=('OK',[(b'1 (UID 9',b'Message-ID: <1.2@test.invalid>\r\n\r\n'),b')'])
        conn.uid.side_effect=[missing,candidate,valid]
        self.assertTrue(cli['invoke'](command,grant)['result']['matched'])
        self.assertEqual(conn.uid.call_args_list[-2].args,('SEARCH',None,'ALL'))
        conn.uid.side_effect=[missing,candidate,('OK',[(b'1 (UID 9',b'Message-ID: <other@test.invalid>\r\n\r\n'),b')'])]
        self.assertFalse(cli['invoke'](command,grant)['result']['matched'])
        conn.uid.side_effect=[missing,missing]
        with self.assertRaises(ValueError): cli['invoke'](command,grant)
        conn.status.return_value=('OK',[b'INBOX (MESSAGES 2 UNSEEN 2)'])
        conn.uid.side_effect=[missing,('OK',[b'9 10']),valid,valid]
        with self.assertRaises(ValueError): cli['invoke'](command,grant)
        conn.uid.side_effect=[('OK',[b'1 2'])]
        with self.assertRaises(ValueError): cli['invoke'](command,grant)
        conn.uid.side_effect=[('OK',[b'1']),('OK',[(b'1 (UID 1',b'Message-ID: <other@test.invalid>\r\n\r\n')])]
        with self.assertRaises(ValueError): cli['invoke'](command,grant)
        command.message_id='<1@test.invalid>\r\nLOGOUT'
        connect.reset_mock()
        with self.assertRaises(ValueError): cli['invoke'](command,grant)
        connect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
