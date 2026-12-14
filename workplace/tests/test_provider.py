"""No provider contact, model execution, or access to operator credentials."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
lease=runpy.run_path(str(ROOT/'guest/provider.py'))['lease']
environment=runpy.run_path(str(ROOT/'clients/p0-model'))['environment']


class Provider(unittest.TestCase):
    def setUp(self):
        self.account=dict(issuer='https://id.invalid',sub='one',enabled=True)
        self.request=dict(issuer='https://id.invalid',subject='one',provider='amazon-bedrock',
                          expires=2000,region='us-east-1',bearer='ABSK'+'x'*40)

    def test_binding_and_minimal_projection(self):
        projection=lease(self.account,self.request,1000)
        self.assertEqual(set(projection),{'expires','region','provider','bearer'})
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'synthetic'
            p.write_text(json.dumps(projection))
            self.assertEqual(environment(p,1100),dict(AWS_EC2_METADATA_DISABLED='true',
                AWS_REGION='us-east-1',AWS_BEARER_TOKEN_BEDROCK=self.request['bearer']))
            with self.assertRaises(ValueError): environment(p,2001)

    def test_cross_account_and_excess_material(self):
        for change in (dict(subject='other'),dict(issuer='https://else.invalid'),dict(refresh='not allowed'),
                       dict(provider='other'),dict(expires=6000),dict(expires=999),dict(region='http://else.invalid'),
                       dict(bearer='invalid'),dict(expires=True)):
            with self.subTest(field=list(change)):
                with self.assertRaises((PermissionError,ValueError)):
                    lease(self.account,{**self.request,**change},1000)
        with self.assertRaises(PermissionError):
            lease({**self.account,'enabled':False},self.request,1000)
