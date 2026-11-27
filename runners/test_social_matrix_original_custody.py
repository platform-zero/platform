#!/usr/bin/env python3
"""Pure original reader custody fixtures: no browser, login, issuer or native operations."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

RUNNERS = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('matrix_qualified', RUNNERS / 'matrix_qualified.py')
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)


class OriginalReaderCustodyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='social-original-reader-')
        self.addCleanup(self.temp.cleanup)
        self.custody = Path(self.temp.name)
        self.custody.chmod(0o700)
        self.invocation = {'invocationId': 'case-00000000-0000-4000-8000-000000000000'}
        self.state = {'users': {'owner': {'subject': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'},
                                'reader': {'subject': 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'}}}
        self.room = '!ABCDEFGH12:matrix.datamancy.net'
        self.token = self.custody / (self.invocation['invocationId'] + '-original-reader-session.token')
        self.attempt = self.token.with_name(self.token.name + '.intent.json')
        self.refresh = self.token.with_name(self.token.name + '.refresh')
        self.reader = b'R' * 64
        self.renewal = b'S' * 64
        self.observed = {'oracle': {'room': self.room},
                         'ownerSessionSha256': hashlib.sha256(b'O' * 64).hexdigest(),
                         'ownerSessionRefreshSha256': hashlib.sha256(b'P' * 64).hexdigest(),
                         'ownerSessionMasSubject': 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
                         'ownerSessionUpstreamSubject': self.state['users']['owner']['subject'],
                         'ownerSessionDeviceId': 'OWNERDEVICE1',
                         'readerSessionSha256': hashlib.sha256(self.reader).hexdigest(),
                         'readerSessionRefreshSha256': hashlib.sha256(self.renewal).hexdigest(),
                         'readerSessionUserId': '@reader:matrix.datamancy.net',
                         'readerSessionRoomId': self.room,
                         'readerSessionUpstreamSubject': self.state['users']['reader']['subject'],
                         'readerSessionMasSubject': 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
                         'readerSessionDeviceId': 'READERDEV1',
                         'readerSessionDeviceCount': 2,
                         'readerSessionClientId': '01J00000000000000000000001'}
        intent = {'invocationId': self.invocation['invocationId'],
                  'clientId': '01J00000000000000000000001',
                  'issuer': 'https://matrix-auth.datamancy.net/',
                  'readerUserId': '@reader:matrix.datamancy.net', 'roomId': self.room}
        for path, data in ((self.token, self.reader), (self.refresh, self.renewal),
                           (self.attempt, json.dumps(intent).encode())):
            path.write_bytes(data)
            path.chmod(0o600)

    def test_original_reader_result_only_binds_private_file_hashes(self):
        proof = matrix.original_reader_session(self.custody, self.invocation, self.observed, self.state)
        self.assertEqual(proof['privateTokenSha256'], hashlib.sha256(self.reader).hexdigest())
        self.assertEqual(proof['privateRefreshSha256'], hashlib.sha256(self.renewal).hexdigest())
        self.assertEqual(proof['roomId'], self.room)
        self.assertNotIn('R' * 64, json.dumps(proof))
        self.assertNotIn('S' * 64, json.dumps(proof))

    def test_rejects_foreign_room_subject_device_or_changed_secret(self):
        for field, bad in (('readerSessionRoomId', '!foreignroom:matrix.datamancy.net'),
                           ('readerSessionUpstreamSubject', self.state['users']['owner']['subject']),
                           ('readerSessionDeviceId', 'OWNERDEVICE1'),
                           ('readerSessionMasSubject', self.observed['ownerSessionMasSubject']),
                           ('readerSessionSha256', '0' * 64)):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    matrix.original_reader_session(self.custody, self.invocation,
                                                   dict(self.observed, **{field: bad}), self.state)
        self.refresh.write_bytes(b'Q' * 64)
        with self.assertRaises(ValueError):
            matrix.original_reader_session(self.custody, self.invocation, self.observed, self.state)

    def test_partial_or_foreign_intent_cannot_be_acknowledged(self):
        intent = json.loads(self.attempt.read_text())
        intent['issuer'] = 'https://foreign.invalid/'
        self.attempt.write_text(json.dumps(intent))
        with self.assertRaises(ValueError):
            matrix.original_reader_session(self.custody, self.invocation, self.observed, self.state)
        self.attempt.unlink()
        with self.assertRaises(OSError):
            matrix.original_reader_session(self.custody, self.invocation, self.observed, self.state)

    def test_java_issues_reader_once_after_original_readback_and_never_on_restore(self):
        source = (RUNNERS.parent / 'scripts' / 'MatrixIdentityBrowserProbe.java').read_text()
        reader = source[source.index('static JsonObject originalReaderSession('):
                        source.index('static void qualified(JsonObject input)')]
        self.assertLess(reader.index('writePrivateNew(tokenFile.resolveSibling'),
                        reader.index('authorize(page,"reader",nonce)'))
        self.assertIn('(!input.has("sourceOracle")||input.get("sourceOracle").isJsonNull())', reader)
        self.assertIn('writePrivateNew(refreshFile,renewal)', reader)
        self.assertIn('writePrivateNew(tokenFile,raw)', reader)
        self.assertIn('get("device_id")', reader)
        self.assertIn('getAsJsonObject("reader").get("subject")', reader)
        self.assertIn('readerSessionRoomId', reader)
        self.assertNotRegex(reader, re.compile(r'(?m)^\s*System\.out\.println\('))
        self.assertIn('readerSession=ownerSession==null?null:originalReaderSession(browser,input,oracle)', source)
        self.assertIn('if(readerSession!=null)for(var entry:readerSession.entrySet())out.add', source)
        python = (RUNNERS / 'matrix_qualified.py').read_text()
        self.assertIn("field.startswith(('ownerSession', 'readerSession'))", python)
        self.assertIn("observed['readerSessionMasSubject'] == native_subjects['reader']", python)
        self.assertIn("'readerSessionRefreshSha256': reader_session['privateRefreshSha256']", python)
        self.assertIn("client_key = private_file(context['originalClientMediaKeyFile'])", python)


if __name__ == '__main__':
    unittest.main()
