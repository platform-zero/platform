"""Offline tests of composing templates. Never open a guest or mint credentials."""
import copy
import unittest

from compose import Conflict, mail, obj, realm


def user(n):
    return dict(id='sub-'+n, username=n, email=n+'@test.invalid', groups=[], emailVerified=False)


class ComposeTest(unittest.TestCase):
    def setUp(self):
        self.base = dict(verifyEmail=True, groups=[], clients=[dict(clientId='self', scope='minimal')], users=[user('operator')])

    def profile(self, n):
        x = copy.deepcopy(self.base)
        x['users'].append(user(n))
        return x

    def test_preserves_distinct_users_and_exact_client_replacements(self):
        a, b = self.profile('writer'), self.profile('outsider')
        for p in (a,b):
            p['clients'][0]['scope'] = 'self-verified'
        got = realm(self.base, [a,b]); self.assertEqual(got, realm(self.base, [b,a]))
        self.assertEqual(got['clients'], a['clients'])
        self.assertEqual({u['username'] for u in got['users']}, {'operator','writer','outsider'})
        self.assertEqual(self.base['clients'][0]['scope'], 'minimal')

    def test_cannot_union_roles_to_make_conflicts_disappear(self):
        a, b = self.profile('writer'), self.profile('writer')
        b['users'][-1]['groups'] = ['/editors']
        with self.assertRaises(Conflict): realm(self.base, [a,b])
        with self.assertRaises(Conflict): realm(self.base, [a,a])

    def test_cannot_rebind_or_upgrade_operator(self):
        a = self.profile('actor'); a['users'][0]['groups'] = ['/admins']
        with self.assertRaises(Conflict): realm(self.base, [a])
        a = self.profile('actor'); a['users'][1]['email'] = a['users'][0]['email']
        with self.assertRaises(Conflict): realm(self.base, [a])

    def test_cannot_silently_change_global_or_client_policy(self):
        a, b = self.profile('one'), self.profile('two')
        a['clients'][0]['scope'] = 'client-a'; b['clients'][0]['scope'] = 'client-b'
        with self.assertRaises(Conflict): realm(self.base, [a,b])
        b['verifyEmail'] = False
        with self.assertRaises(Conflict): realm(self.base, [b])

    def test_mail_permissions_remain_account_local(self):
        gate = dict(method='x:MtaStageRcpt/set', arguments={'allowRelaying':False})
        def create(entries): return dict(method='x:Account/set', arguments={'create':entries})
        shared = {'mailbox':dict(name='owner',rights=['emailReceive'])}
        drafts = {'writer':dict(name='draft',rights=['imapAppend'])}
        send = {'sender':dict(name='local',rights=['emailSend'])}
        base = [gate,create(shared)]
        seed = mail(base,[base+[create(drafts)], [gate,create(shared|send)]])
        self.assertEqual(seed, [gate,create(shared|drafts|send)])
        for bad in ([gate,create({'mailbox':dict(name='owner', rights=['emailSend'])})],
                    [gate|{'arguments':{'allowRelaying':True}},create(shared)],
                    base+[create({'other':dict(name='owner',rights=[])})]):
            with self.assertRaises(Conflict): mail(base,[bad])

    def test_duplicate_json_fields_are_not_last_writer_wins(self):
        with self.assertRaises(Conflict): obj('{"users":[],"users":[]}')
