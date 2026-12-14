import json
from pathlib import Path
import runpy
import tempfile
import time
import unittest
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
import jwt

actor=runpy.run_path(str(Path(__file__).resolve().parents[1]/'actor.py'))


class Actors(unittest.TestCase):
    def test_access_proof(self):
        secret=generate_private_key(public_exponent=65537,key_size=2048)
        public=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(secret.public_key()))
        public.update(kid='example',use='sig',alg='RS256')
        now=int(time.time())
        policy={'issuer':'https://identity.invalid','client':'ssh','jwks':{'keys':[public]}}
        claims=dict(iss=policy['issuer'],sub='independent',iat=now,exp=now+90,
                    typ='Bearer',azp='board',aud='workplace-identity')
        def verify(**changes):
            proof=jwt.encode({**claims,**changes},secret,algorithm='RS256',headers={'kid':'example'})
            return actor['identify'](policy,'board',proof)
        self.assertEqual(verify(),{'issuer':policy['issuer'],'sub':'independent'})
        for changes in [dict(iss='https://else.invalid'),dict(azp='ssh'),dict(aud='ssh'),dict(typ='ID'),
                        dict(iat=now-70),dict(exp=now+600)]:
            with self.assertRaises((jwt.InvalidTokenError,PermissionError)):
                verify(**changes)

    def test_read_only_identity_projection(self):
        publish=runpy.run_path(str(Path(__file__).resolve().parents[1]/'guest/projection.py'))['publish']
        with tempfile.TemporaryDirectory() as root:
            directory=Path(root)/str(uuid4())
            directory.mkdir(mode=0o700)
            record=dict(issuer='https://identity.invalid',sub='independent',lane=directory.name)
            for bad in [dict(record,token='unused'),dict(record,lane=str(uuid4())),dict(record,sub='')]:
                with self.assertRaises((PermissionError,ValueError)): publish(directory,bad)
            self.assertFalse(list(directory.iterdir()))
            publish(directory,record)
            path=directory/'identity.json'
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            self.assertEqual(json.loads(path.read_bytes()),record)
            publish(directory,dict(lane=directory.name,withdraw=True))
            self.assertFalse(list(directory.iterdir()))

    def test_return_is_not_enrollment(self):
        with tempfile.TemporaryDirectory() as root:
            lane=str(uuid4())
            owner={'issuer':'https://id.invalid','sub':'person'}
            principal={**owner,'sub':'lane'}
            def save(uid,subject,returning=False):
                actor['bind'](root,uid,owner,subject,returning=returning)
            with self.assertRaises(FileNotFoundError): save(lane,principal,True)
            with self.assertRaises(PermissionError): save(lane,owner)
            save(lane,principal)
            save(lane,principal,True)
            with self.assertRaises(PermissionError): save(str(uuid4()),principal)
            with self.assertRaises(PermissionError): save(lane,{**principal,'sub':'other'},True)
