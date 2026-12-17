from dataclasses import replace
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError as exc:
    raise unittest.SkipTest('requires observer cryptography environment') from exc
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from attest import Binding,accept,verify,seal,encode,require


class Signed(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.binding=Binding('1'*64,'2'*64,'3'*64,'4'*64,'watchdog',
                             self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw),'5'*64,120)
        self.now=1800000000
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.inbox=Path(d.name)
        (self.inbox/'binding').write_text(hashlib.sha256(encode(self.binding.context())).hexdigest()+'\n')
        (self.inbox/'head').write_text('0'*19+'\n')

    @staticmethod
    def validate(data):
        require(data=={'heartbeat':'present'})

    def signed(self,seq=1):
        return seal(self.binding,self.key,seq,self.now,{'heartbeat':'present'},self.validate)

    def ingest(self,seq):
        return accept(self.binding,self.signed(seq),self.now,self.validate,self.inbox)

    def test_mismatched_context(self):
        for field in ('epoch','policy','site','release','inventory','source'):
            with self.assertRaises(ValueError):
                verify(replace(self.binding,**{field:'browser' if field=='source' else 'a'*64}),self.signed(),self.now,self.validate)

    def test_signatures_age_and_schema(self):
        with self.assertRaises(InvalidSignature):
            verify(self.binding,self.signed().replace(b'present',b'missing'),self.now,self.validate)
        for now in (self.now-1,self.now+121):
            with self.assertRaises(ValueError):verify(self.binding,self.signed(),now,self.validate)
        with self.assertRaises(ValueError):
            seal(self.binding,self.key,1,self.now,{'secret':'not allowed'},self.validate)

    def test_durable_replay_gate(self):
        self.ingest(1)
        for seq in (1,3):
            with self.assertRaises(ValueError):self.ingest(seq)
        self.ingest(2)
        (self.inbox/f'{2:019d}').unlink()
        for seq in (2,3):
            with self.assertRaises(ValueError):self.ingest(seq)
