import unittest
from unittest.mock import Mock
from dashboard_grants import create


class DashboardGrants(unittest.TestCase):
    def test_retire_only_original(self):
        first='glsa_'+'a'*32
        second='glsa_'+'b'*32
        def call(method,path,body=None,*,bearer=None):
            if path=='/api/serviceaccounts':
                self.assertEqual(body['role'],'Editor')
                return {**body,'login':'service','id':2,'uid':'actor-abc'}
            if path=='/api/dashboards/uid/p0-vm-load':
                self.assertEqual(method,'GET')
                self.assertIn(bearer,(first,second))
                return {'dashboard':{'uid':'p0-vm-load'}}
            if method=='DELETE':
                self.assertEqual(path,'/api/serviceaccounts/2/tokens/13');return {}
            self.assertEqual(path,'/api/serviceaccounts/2/tokens')
            self.assertEqual(body['secondsToLive'],600)
            return {'id':13,'key':first} if body['name']=='first' else {'id':17,'key':second}
        request=Mock(side_effect=call)
        result=create(request)
        self.assertEqual(request.call_count,6)
        self.assertEqual(result['uid'],'actor-abc')
        self.assertEqual((result['retired'],result['active']),(first,second))

    def test_no_replay(self):
        request=Mock(side_effect=TimeoutError)
        with self.assertRaises(TimeoutError): create(request)
        request.assert_called_once()
