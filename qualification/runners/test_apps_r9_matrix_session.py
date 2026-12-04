#!/usr/bin/python3
"""Pure original Matrix owner-session custody checks; no login, issuer or native effects."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

RUNNERS = Path(__file__).resolve().parent
sys.path.insert(0, str(RUNNERS))
spec = importlib.util.spec_from_file_location('matrix_qualified', RUNNERS / 'matrix_qualified.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class OriginalMatrixSessionTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='apps-matrix-session-')
        self.addCleanup(self.temp.cleanup)
        self.custody = Path(self.temp.name)
        self.custody.chmod(0o700)
        self.invocation = {'invocationId': 'case-00000000-0000-4000-8000-000000000000'}
        self.token = self.custody / (self.invocation['invocationId'] + '-original-owner-session.token')
        self.access = b'A' * 64  # Pure fixture bytes; not an authentication credential.
        self.refresh = b'B' * 64
        self.state = {'users': {'owner': {'subject': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'}}}
        intent = {'invocationId': self.invocation['invocationId'],
                  'clientId': '01J00000000000000000000001',
                  'issuer': 'https://matrix-auth.datamancy.net/',
                  'ownerUserId': '@owner:matrix.datamancy.net'}
        for file, value in ((self.token, self.access),
                            (self.token.with_name(self.token.name + '.refresh'), self.refresh),
                            (self.token.with_name(self.token.name + '.intent.json'), json.dumps(intent).encode())):
            file.write_bytes(value)
            file.chmod(0o600)
        self.observed = {'ownerSessionSha256': hashlib.sha256(self.access).hexdigest(),
                         'ownerSessionRefreshSha256': hashlib.sha256(self.refresh).hexdigest(),
                         'ownerSessionUserId': '@owner:matrix.datamancy.net',
                         'ownerSessionMasSubject': 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
                         'ownerSessionUpstreamSubject': self.state['users']['owner']['subject'],
                         'ownerSessionClientId': '01J00000000000000000000001',
                         'ownerSessionDeviceCount': 2}

    def test_private_original_pkce_pair_requires_intent_and_independent_refresh(self):
        self.assertEqual(module.original_owner_session(self.custody, self.invocation, self.observed, self.state), self.token)
        wrong = dict(self.observed, ownerSessionRefreshSha256='0' * 64)
        with self.assertRaises(ValueError):
            module.original_owner_session(self.custody, self.invocation, wrong, self.state)
        wrong = dict(self.observed, ownerSessionMasSubject='unknown')
        with self.assertRaises(ValueError):
            module.original_owner_session(self.custody, self.invocation, wrong, self.state)
        self.token.with_name(self.token.name + '.intent.json').unlink()
        with self.assertRaises((OSError, ValueError)):
            module.original_owner_session(self.custody, self.invocation, self.observed, self.state)


if __name__ == '__main__':
    unittest.main()
