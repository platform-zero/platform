#!/usr/bin/env python3
"""Offline broker-side projection and recovery checks; no VM, lease or browser."""
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

Q = Path(__file__).resolve().parents[1]
b = SimpleNamespace(**runpy.run_path(str(Q/'runners/guest_prometheus_broker.py')))
idc = b.load('guest_keycloak_browser')
POLICY = 'a'*64
CA = b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n'
CADDY = CA.replace(b'YQ==',b'Yg==')
UUID = '00000000-0000-4000-8000-000000000001'
OWNER = '00000000-0000-4000-8000-000000000002'
VISITOR = '00000000-0000-4000-8000-000000000003'
LEAF = 'b'*64
MAIL = 'c'*64
MAIL_CA = 'd'*64


class Custody(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); k=self.root/'keycloak'; k.mkdir(mode=0o700)
        s=dict(schemaVersion=1,disposable=True,ownerLogin='labowner',ownerEmail='labowner@p0.invalid',subject=OWNER,caSha256=b.sha(CA))
        self.write(self.root/'site-custody.json',dict(site=s,siteId=UUID,policySha256=POLICY,leafDerSha256=LEAF))
        self.write(k/'site.json',s); self.write(k/'identity-ca.pem',CA)
        intent=idc.intent_for(s,'first-use',True); pin=self.write(k/'first-use.intent.json',intent)
        self.write(k/'first-use.result.json',idc.result_for(intent,pin))
        self.write(k/'enrolled-totp.json',dict(seed='A'*32,firstUseIntentSha256=pin))
        self.write(k/'replacement.txt',b'e'*64+b'\n')
        mail=self.write(k/'owner-mail.intent.json',dict(firstUseIntentSha256=pin,ownerSubject=OWNER,leafSha256=MAIL,
                        caSha256=MAIL_CA,action='receive-and-redeem-once'))
        self.write(k/'owner-mail.result.json',dict(intentSha256=mail,sameSubjectNativeAccountReturn=True,ownerInboxVerificationRedeemed=True))
        self.pins=(b'P',0,(LEAF+'\n'+'1'*64+'\n'+'2'*64+'\n').encode()+CADDY)
        self.header=('\n'.join((VISITOR,MAIL,MAIL_CA,b.transport.CONFIG))+'\n').encode()

    @staticmethod
    def write(path, value):
        data=value if isinstance(value,bytes) else b.raw(value)
        with path.open('xb') as out: out.write(data)
        path.chmod(0o600)
        return b.sha(data)

    def project(self):
        slots=b'5'*64+b'\n'+b'6'*64+b'\n'
        self.assertEqual(b.accept(self.root,'first-use',POLICY,self.pins,(b'Q',0,self.header+slots),self.write),slots.splitlines())
        self.assertEqual(b.accept(self.root,'reboot',POLICY,self.pins,(b'Q',0,self.header),self.write),[])

    def test_distinct_frame_and_immutable_recovery(self):
        for op in (b'N',b'J',b'B'):
            with self.assertRaises(ValueError): b.accept(self.root,'first-use',POLICY,self.pins,(op,0,self.header),self.write)
        self.project()
        for frame in (self.header+b'5'*64+b'\n',self.header.replace(VISITOR.encode(),OWNER.encode()),
                      self.header.replace(MAIL.encode(),b'7'*64)):
            with self.assertRaises(ValueError): b.accept(self.root,'restore',POLICY,self.pins,(b'Q',0,frame),self.write)
        with self.assertRaises(ValueError): b.accept(self.root,'first-use',POLICY,self.pins,(b'Q',0,self.header+b'5'*64+b'\n'+b'6'*64+b'\n'),self.write)

    def test_owner_and_recovery_reopened_before_broker_sends(self):
        self.project()
        p,owner,trust=b.checked_inputs(self.root,POLICY)
        original=b.sha(b.private(self.root/'site-custody.json')); init='8'*64; casepin='9'*64
        folder=self.root/'prometheus-custody';folder.mkdir(mode=0o700)
        record=folder/'excluded-enrolled.json'
        enrolled=self.write(record,dict(subject=VISITOR,installIntent=init,password='f'*64,seed='B'*32))
        rows=[[role,p['actors'][role]['subject'],p['actors'][role]['login'],p['actors'][role]['email']] for role in ('operator','excluded')]
        binding=b.core.pin([b.core.KEY,b.core.ORIGIN,UUID,casepin,owner,trust,*rows])
        end=1800000000; samples=[[end-30,str(end-60)],[end-15,str(end-60)]]
        window=dict(end=end,series=b.core.SERIES,samples=samples,sha256=b.core.pin([b.core.ORIGIN,f'{b.core.SERIES}[60s] @ {end}',samples]))
        records={'case-intent.json':casepin,'first-use-intent.json':init,'restore-intent.json':'0'*64}
        records[b.core.WINDOW]=self.write(self.root/b.core.WINDOW,dict(binding=binding,installIntent=init,window=window))
        records['prometheus-excluded-custody.json']=self.write(self.root/'prometheus-excluded-custody.json',dict(installIntent=init,enrolledSha256=enrolled))
        records['install-result.json']=self.write(self.root/'install-result.json',dict(case=b.core.KEY,phase='INSTALL',siteOracleSha256=original,
                     phaseIntentSha256=init,originalPrometheusWindowSha256=records[b.core.WINDOW]))
        case=SimpleNamespace(binding=dict(case=b.core.KEY,privateOwnerDelivery=True,policySha256=POLICY),index=2,
                             original=original,records=records,root=self.root,pending=records['restore-intent.json'],unchanged=Mock())
        self.assertEqual(b.recovery_inputs(case,self.root),(p,owner,trust))
        for path, replacement in ((record,b'{}'),(self.root/'metrics-caddy.pem',CA), (self.root/'keycloak'/'owner-mail.result.json',b'{}')):
            prior=path.read_bytes();path.write_bytes(replacement)
            channel=Mock()
            with self.assertRaises(ValueError): b.serve(case,'restore',self.root,channel)
            self.assertFalse(channel.mock_calls)
            path.write_bytes(prior)
        self.assertEqual(b.recovery_inputs(case,self.root),(p,owner,trust))


if __name__ == '__main__':
    unittest.main()
