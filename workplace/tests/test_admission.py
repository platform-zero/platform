import base64
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'guest'))
import admission
import accounts


def ssh_key():
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()


class Admission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.private.public_key()))
        key.update(kid='disposable', alg='RS256', use='sig')
        cls.policy = dict(issuer='https://test.invalid/realms/site', client='ssh', acr='2', jwks={'keys':[key]})

    def setUp(self):
        self.key = ssh_key()
        self.challenge = secrets.token_hex(32)
        now = int(time.time())
        self.claims = dict(sub='a', iss=self.policy['issuer'], aud='ssh', azp='ssh',
                           auth_time=now, iat=now, exp=now+400, acr='2', groups=['/workspace-users'],
                           nonce=admission.nonce(self.key, self.challenge))

    def test_admission_wire_preserves_workload_operation(self):
        from bound_ssh import Access
        from unittest.mock import Mock
        access=Access(self.policy,None)
        access.channel=Mock()
        access.channel.readline.return_value=b'{"delivered":true}\n'
        result=access.request('workload',operation='return',name='research')
        self.assertEqual(result,{'delivered':True})
        access.channel.write.assert_called_once()
        self.assertEqual(json.loads(access.channel.write.call_args.args[0]),
                         ['workload',{'name':'research','operation':'return'}])

    def auth(self, *, expected_subject=None, **changes):
        token = jwt.encode(self.claims | changes, self.private, algorithm='RS256', headers={'kid':'disposable'})
        return admission.authenticate(self.policy, token, self.key, self.challenge,expected_subject=expected_subject)

    def test_grant_denials(self):
        self.assertEqual(self.auth(expected_subject='a')[1],'a')
        with self.assertRaises(admission.NotMember):self.auth(expected_subject='a',groups=[])
        for groups in ([],['/workspace-users']):
            with self.assertRaisesRegex(PermissionError,'wrong commissioned subject'):
                self.auth(expected_subject='other',groups=groups)
        for changes in [dict(iss='https://another.invalid'),dict(aud=['ssh','other']),dict(azp='other'),
                        dict(acr='1'),dict(groups=['/agents']),dict(groups='/workspace-users'),dict(exp=1),
                        dict(auth_time=1), dict(nonce=admission.nonce(ssh_key(),self.challenge)),
                        dict(nonce=admission.nonce(self.key,secrets.token_hex(32)))]:
            with self.subTest(fields=list(changes)), self.assertRaises((jwt.InvalidTokenError, PermissionError)):
                self.auth(**changes)

    def test_binding(self):
        issuer, subject, expiry = self.auth()
        self.assertLessEqual(expiry-time.time(), 300)
        row, fresh = admission.allocate([], issuer, subject)
        self.assertTrue(fresh)
        self.assertEqual((row,False),admission.allocate([row],issuer,subject))
        other, fresh = admission.allocate([row],issuer+'-different',subject)
        self.assertTrue(fresh)
        self.assertNotEqual(row['name'],other['name'])
        self.assertNotEqual(row['uid'],other['uid'])
        with self.assertRaises(PermissionError):
            admission.allocate([row | {'enabled':False}],issuer,subject)
        with self.assertRaises(ValueError):
            accounts.validate([row,other | {'uid':row['uid']}])

    def test_signing_requires_private_service_credential(self):
        import os
        from unittest.mock import patch
        from enroll import signing_credential
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(PermissionError):
                signing_credential()
            os.environ['CREDENTIALS_DIRECTORY'] = td
            source = Path(td)/'disposable_ca'
            source.touch(mode=0o400)
            key = Path(td)/'workplace-ssh-ca'
            with self.assertRaises(PermissionError):
                signing_credential()
            key.symlink_to(source)
            with self.assertRaises(PermissionError):
                signing_credential()
            source.replace(key)
            self.assertEqual(signing_credential(), key)
            key.chmod(0o644)
            with self.assertRaises(PermissionError):
                signing_credential()

    def test_ssh_certificate(self):
        issuer, subject, expiry = self.auth()
        row, _ = admission.allocate([],issuer,subject)
        with tempfile.TemporaryDirectory() as td:
            ca = Path(td)/'disposable'
            subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',ca],check=True)
            cert = admission.sign(ca,row,self.key,expiry)
            info = subprocess.run(['ssh-keygen','-Lf','-'],input=cert,capture_output=True,text=True,check=True).stdout
            self.assertIn(accounts.principal(issuer,subject),info)
            self.assertIn('permit-pty',info)
            self.assertNotIn('forwarding',info)
            with self.assertRaises(ValueError):
                admission.sign(ca,row,self.key+' extra',expiry)


if __name__ == '__main__':
    unittest.main()
