import copy
from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError as exc:
    raise unittest.SkipTest('requires observer cryptography environment') from exc
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from attest import Binding,seal
from correlate import join,validate_client,contract,report
from inventory import fingerprint
import history


def controls(inv,coverage,data):
    count=0
    for source in ('workplace','android','browser'):
        cases=contract(coverage,source)
        rows={key:dict(outcome='observed',witnesses=row['requires' if source=='workplace' else 'witnesses'])
              for key,row in cases.items()}
        validate_client(coverage,source,{'run':'a'*64,'checks':rows})
        for state in ('observed','failed','missing','uncertain','observed'):
            observed={} if state=='missing' else {key:dict(row,outcome=state) for key,row in rows.items()}
            result=report(inv,coverage,data,source,observed)
            for item in result['checks'].values():
                if item['behavior']!=state or item['cause']!='undetermined':
                    raise AssertionError('incorrect behavior classification')
            count+=len(result['checks'])
    return count


class Correlation(unittest.TestCase):
    def setUp(self):
        self.inv=dict(units={'app':dict(lifecycle='daemon',requires=['db']),
                             'db':dict(lifecycle='daemon',requires=[])},volumes={})
        self.coverage=dict(inventory=fingerprint(self.inv),products={'app':dict(units=['app'],providers=[]),
                           'db':dict(units=['db'],providers=[])},providers={'db':{}},native={},
                           journeys={'app.test':dict(service='app',client='web',witnesses=['denial','readback'])})
        self.now=1800000000
        self.data=dict(schema=1,inventory=fingerprint(self.inv),boot='c'*64,tick=1,utc=self.now,durationMs=1,
                       units={'app':['ready',0],'db':['missing',None]},missingVolumes=[],freeBytes=100,freeInodes=100)
        self.keys=[Ed25519PrivateKey.generate() for _ in range(2)]
        self.server,self.client=[Binding('1'*64,'2'*64,fingerprint(self.inv),fingerprint(self.coverage),source,
                                  key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw),'5'*64,120)
                                 for source,key in zip(('services','browser'),self.keys)]
        self.sample=seal(self.server,self.keys[0],1,self.now,self.data,lambda p:history.validate(self.inv,p))

    def test_sources_and_gaps(self):
        self.assertEqual(controls(self.inv,self.coverage,self.data),5)
        payload=dict(run='8'*64,checks={'app.test':dict(outcome='observed',witnesses=['readback','denial'])})
        validate=lambda p:validate_client(self.coverage,'browser',p)
        signed=seal(self.client,self.keys[1],1,self.now,payload,validate)
        for obs,state in ((signed,'observed'),(None,'missing')):
            result=join(self.inv,self.coverage,self.server,self.sample,self.client,obs,self.now)
            row=result['checks']['app.test']
            self.assertEqual(row['behavior'],state)
            self.assertEqual(row['dependencyConsumers'],{'db':['app']})
        with self.assertRaises(ValueError):
            join(self.inv,self.coverage,self.server,self.sample,replace(self.client,site='6'*64),signed,self.now)
        with self.assertRaises(ValueError):validate_client(self.coverage,'android',payload)
        payload['checks']['app.test']['witnesses'].pop()
        with self.assertRaises(ValueError):validate(payload)
