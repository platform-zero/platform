import sys
import unittest
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'journey_core'))
from plan import plan,diagnostic,required_cases,read,inventory


class Profiles(unittest.TestCase):
    def test_unscored_and_explicit(self):
        cases=read(HERE/'scoped.json')
        self.assertEqual(3,len(cases))
        self.assertEqual(32,len(required_cases(True)))
        self.assertNotIn('openbao',inventory()[1])
        for profile in ('small-sso','integrated-sso','integrated-domain'):
            base=plan(profile)
            self.assertEqual(len(base['selected']),32)
            self.assertIn('openbao',base['providersNotScored'])
            for key,item in cases.items():
                scoped=plan(profile,[key])
                row,=scoped['selected']
                self.assertEqual(row['route'],'private')
                self.assertEqual(row['privateHosts'],['bao'])
                self.assertFalse(row['scored'])
                self.assertEqual(row['status'],'custody-required')
                self.assertEqual(scoped['selection']['disposableOpenBao'],item['fixture'])
                self.assertIn('v3/openbao/r1',scoped['selection']['fragments'])
                self.assertEqual(bool(scoped['selection'].get('fullStack')),profile!='small-sso')
                if profile=='integrated-domain': self.assertEqual(scoped['domainProjection'],'not-admitted')
                self.assertEqual(scoped['providersNotScored']['openbao']['status'],'contract-only')
                with self.assertRaises(ValueError): diagnostic(profile,[key])
                with self.assertRaises(ValueError): plan(profile,[key],reads=True)
                with self.assertRaises(ValueError): plan(profile,[key],route='public')
            self.assertEqual(base,plan(profile))

    def test_not_a_direct_public_repeat_or_suite_action(self):
        key='openbao.version-secret'
        for profile in ('live-repeat','small-direct'):
            with self.assertRaises(ValueError): plan(profile,[key])
        for ids in ([key,key],[key,'openbao.cli-version-secret'],[key,'keycloak.return-to-consumer'],['openbao.restore']):
            with self.assertRaises(ValueError): plan('integrated-sso',ids)
        with self.assertRaises(ValueError): plan('small-sso',[key],site='isolated-test')


if __name__=='__main__': unittest.main()
