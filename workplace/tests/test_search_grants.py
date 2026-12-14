import base64
import json
import time
import unittest
from unittest.mock import Mock
from uuid import uuid4
from search_grants import issue, HOST, REALM


class SearchAccounts(unittest.TestCase):
    def setUp(self):
        self.realm={'clients':[],'users':[]}
        for i,name in enumerate(('parked','research')):
            key='p0-search-'+name
            self.realm['clients'].append(dict(clientId=key,secret=str(i)*64,serviceAccountsEnabled=True,
                publicClient=False,standardFlowEnabled=False,directAccessGrantsEnabled=False,
                implicitFlowEnabled=False,fullScopeAllowed=False))
            self.realm['users'].append(dict(serviceAccountClientId=key,id=str(uuid4()),enabled=True,
                                            groups=['/search-readers'] if i else []))

    def reply(self,key,secret,**changes):
        user,=[u for u in self.realm['users'] if u['serviceAccountClientId']==key]
        now=int(time.time())
        claims=dict(iss='https://'+HOST+REALM,sub=user['id'],azp=key,iat=now,exp=now+120,
                    groups=[g[1:] for g in user['groups']],aud='p0-search-native')
        encoded=base64.urlsafe_b64encode(json.dumps({**claims,**changes}).encode()).decode()
        return dict(token_type='Bearer',expires_in=120,access_token='fixture.'+encoded+'.unsigned')

    def test_no_exchange_for_mixed_accounts(self):
        send=Mock()
        self.realm['users'][1]['id']=self.realm['users'][0]['id']
        with self.assertRaises(PermissionError): issue(self.realm,send)
        send.assert_not_called()

    def test_distinct_subjects_no_secret_projection(self):
        send=Mock(side_effect=self.reply);result=issue(self.realm,send)
        self.assertEqual(send.call_count,2)
        self.assertNotEqual(result['research']['sub'],result['parked']['sub'])
        for item in result.values(): self.assertEqual(set(item),{'token','sub'})

    def test_wrong_target_or_scope_no_retry(self):
        for change in (dict(iss='https://else.invalid'),dict(aud='wrong'),dict(azp='other'),
                       dict(sub='other'),dict(groups=['search-readers']),dict(exp=1)):
            send=Mock(side_effect=lambda *args:self.reply(*args,**change))
            with self.assertRaises(PermissionError): issue(self.realm,send)
            self.assertEqual(send.call_count,1)
