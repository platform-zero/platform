import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
from exposure import Assessment,compare


class Exposure(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.root=Path(d.name)
        self.now=1800000000
        self.bom=self.put('inventory.cdx.json',dict(bomFormat='CycloneDX',components=[{'name':'test'}]))
        target=dict(Class='os-pkgs',Type='debian',Packages=[dict(Name='test',Version='1+deb13u1')],
                    Vulnerabilities=[dict(VulnerabilityID='TEST-001',PkgName='test',InstalledVersion='1+deb13u1')])
        self.doc=dict(SchemaVersion=2,Metadata={'OS':dict(Family='debian',Name='13')},Results=[target,target])
        self.reference=self.put('direct.json',self.doc)

    def put(self,name,doc):
        raw=json.dumps(doc).encode()
        (self.root/name).write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def assess(self,age=0,refresh=True):
        return Assessment('1'*64,'2'*64,'3'*64,self.bom,self.reference,self.put('reassessed.json',self.doc),
                          self.now-age,self.now,refresh,'4'*64,'5'*64)

    def test_advisory_vs_occurrence_and_refresh(self):
        result=compare(self.assess(),self.root,self.now)
        self.assertEqual((result['advisoryCount'],result['occurrences']),(1,2))
        self.assertTrue(result['agreement']);self.assertFalse(result['updateAuthorized'])
        result=compare(self.assess(86401,False),self.root,self.now+3601)
        self.assertEqual(result['gaps'],['refresh-failed','check-overdue','feed-stale'])
        self.assertTrue(result['agreement'])
        self.assertFalse(result['eligibleForReview'])

    def test_debian_revision_serialization_not_backport_erasure(self):
        pkg=self.doc['Results'][0]['Packages'][0]
        pkg.update(Version='2.75',Release='10+deb13u1+b3',Epoch=1,SrcEpoch=1)
        self.reference=self.put('direct.json',self.doc)
        pkg['Version']+='-'+pkg.pop('Release')
        self.assertTrue(compare(self.assess(),self.root,self.now)['agreement'])
        for field,value in (('Version','2.75-10'),('SrcEpoch',0),('Epoch',0)):
            saved=pkg[field];pkg[field]=value
            self.assertFalse(compare(self.assess(),self.root,self.now)['agreement'])
            pkg[field]=saved

    def test_changed_package_and_tampering(self):
        self.doc['Results'][0]['Packages'][0]['Version']='2'
        binding=self.assess()
        self.assertIn('packages-differ',compare(binding,self.root,self.now)['gaps'])
        self.put('reassessed.json',{})
        with self.assertRaises(ValueError):compare(binding,self.root,self.now)
