"""Offline RPC contract tests for the shipped initializer; no native evidence."""
from copy import deepcopy
from io import BytesIO
import json
from types import SimpleNamespace
import unittest

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

spec = spec_from_file_location('seafile_roster', Path(__file__).resolve().parents[5] / 'compiler/src/main/resources/runtime/seafile-commission-owner.py')
candidate = module_from_spec(spec)
spec.loader.exec_module(candidate)


class Native:
    """Only the three ordinary CCNet operations in scope; no data/share/reset API."""
    def __init__(self):
        self.users, self.passwords = {}, {}
        self.calls = []  # operation + synthetic identity only, never a password
        self.wrong_id, self.bad_field, self.uncertain = {}, {}, False

    def get_emailuser(self, email):
        self.calls.append(('lookup', email))
        return self.users.get(email)

    def add_emailuser(self, email, password, staff, active):
        self.calls.append(('add', email))
        if (staff, active) != (0, 1) or email in self.users:
            return -1
        row = self.users[email] = SimpleNamespace(email=email, id=self.wrong_id.get(email, len(self.users)+1),
                                                  is_staff=staff, is_active=active)
        self.passwords[email] = password
        for attr, val in self.bad_field.items():
            setattr(row, attr, val)
        if self.uncertain:
            raise OSError('synthetic lost acknowledgement')
        return 0

    def validate_emailuser(self, email, password):
        self.calls.append(('authenticate', email))
        return 0 if password == self.passwords.get(email) else -1


class Controls(unittest.TestCase):
    def setUp(self):
        self.cfg = {'schema': candidate.SCHEMA}
        for i, role in enumerate(candidate.ROLES, 1):
            self.cfg[role] = {'email': role + ('@p0.invalid' if i == 1 else '@p0.home.arpa'), 'password': f'{i:064x}'}
        self.api = Native()

    def test_case_profile_uses_only_ordinary_distinct_users_and_rejects_other_profiles(self):
        from unittest.mock import patch
        cast = {role: {'email': name + ('@p0.invalid' if role == 'owner' else '@p0.home.arpa'),
                       'password': f'{i:064x}'} for i, (role, name) in enumerate(candidate.CASE_LOGINS.items(), 1)}
        config = {'schema': 'p0-seafile-case-actors-v1', **cast}
        with self.assertRaises(SystemExit):
            candidate.initialize(self.api, config)
        with patch.object(candidate, 'DISJOINT_FILES', True):
            for bad in (self.cfg, self.cfg['owner'], {**config, 'extra': {}},
                        {**config, 'office-writer': cast['owner']},
                        {**config, 'files-phone-outsider': {**cast['files-phone-outsider'], 'password':cast['reader']['password']}}):
                with self.assertRaises(SystemExit):
                    candidate.initialize(self.api, bad)
                self.assertFalse(self.api.calls)
            candidate.initialize(self.api, candidate.load_config(BytesIO(json.dumps(config).encode())))
        self.assertEqual(set(self.api.users), {v['email'] for v in cast.values()})
        self.assertEqual(len({r.id for r in self.api.users.values()}), 10)
        self.assertTrue(all((r.is_staff, r.is_active) == (0, 1) for r in self.api.users.values()))

    def test_full_build_accepts_an_explicit_operator_and_no_mixed_roster(self):
        from unittest.mock import patch
        owner={**self.cfg['owner'],'email':'testowner@p0.invalid'}
        profile=dict(schema='p0-seafile-operator-only-v1',owner=owner)
        with self.assertRaises(SystemExit):
            candidate.initialize(self.api, profile)
        with patch.object(candidate,'DISJOINT_FILES',True):
            for invalid in (owner, {**profile,'reader':self.cfg['reader']},
                            {**profile,'owner':{**owner,'staff':True}}, {**profile,'schema':'unknown'},
                            {**profile,'owner':{**owner,'email':'site-owner@example.invalid'}}):
                with self.assertRaises(SystemExit):
                    candidate.initialize(self.api,invalid)
                self.assertFalse(self.api.calls)
            candidate.initialize(self.api,profile)
        self.assertEqual(set(self.api.users),{owner['email']})
        self.assertEqual(self.api.users[owner['email']].is_staff,0)

    def test_legacy_single_owner_shape_alone_keeps_original_email_rules(self):
        owner = {**self.cfg['owner'], 'email':'local-owner@example.invalid'}
        candidate.initialize(self.api, owner)
        self.assertEqual([op for op, _ in self.api.calls], ['lookup','add','lookup','authenticate'])
        self.assertEqual(self.api.users[owner['email']].is_staff, 0)

    def test_roster_validated_and_collision_checked_before_any_add_then_all_authenticated(self):
        candidate.initialize(self.api, candidate.load_config(BytesIO(json.dumps(self.cfg).encode())))
        emails = [self.cfg[r]['email'] for r in candidate.ROLES]
        self.assertEqual(self.api.calls, [('lookup', e) for e in emails] +
                         [(op, e) for e in emails for op in ('add','lookup','authenticate')])
        self.assertEqual(len(set(row.id for row in self.api.users.values())), 3)
        self.assertTrue(all(self.api.passwords[self.cfg[r]['email']] == self.cfg[r]['password'] for r in candidate.ROLES))
        self.assertTrue(all(row.email == e and (row.is_staff,row.is_active) == (0,1) for e,row in self.api.users.items()))

    def test_all_descriptor_failures_refused_before_any_lookup(self):
        for bad in ({'owner': self.cfg['owner']}, {**self.cfg,'schema':1}, {**self.cfg,'users':[]},
                    {**self.cfg,'outsider':{'email':self.cfg['outsider']['email']}},
                    *({**self.cfg,'outsider':{**self.cfg['outsider'],**diff}} for diff in (
                      {'email': 'reader@p0.home.arpa'}, {'email':'owner@p0.home.arpa'}, {'email':'third@example.invalid'},
                      {'email':'root@p0.home.arpa'}, {'password':self.cfg['owner']['password']}, {'password':'bad'},
                      {'subject':'unexpected'}, {'is_staff':True})),
                    {**self.cfg,'owner':{**self.cfg['owner'],'email':'owner@p0.home.arpa'}}):
            with self.assertRaises(SystemExit):
                candidate.initialize(self.api,bad)
            self.assertFalse(self.api.calls)

    def test_wire_decoder_rejects_duplicate_missing_and_oversize_inputs(self):
        for b in [b'{"schema":1,"schema":2}', b'{"reader":{"email":"a","email":"b"}}',b' '*2049,
                  b'\x00{}', b'{}trailing', b'invalid', b'\xff']:
            with self.assertRaises(SystemExit):
                candidate.initialize(self.api,candidate.load_config(BytesIO(b)))
            self.assertFalse(self.api.calls)

    def test_preflight_refuses_late_collision_even_if_earlier_users_would_be_new(self):
        email = self.cfg['outsider']['email']
        self.api.users[email] = object()
        with self.assertRaisesRegex(SystemExit,'Existing Seafile user retained'):
            candidate.initialize(self.api,self.cfg)
        self.assertEqual([op for op,_ in self.api.calls],['lookup']*3)
        self.assertEqual(set(self.api.users),{email})

    def test_partial_or_uncertain_is_not_resumed_or_compensated(self):
        self.api.uncertain = True
        with self.assertRaisesRegex(SystemExit,'uncertain'):
            candidate.initialize(self.api,self.cfg)
        self.assertEqual(len(self.api.users),1)
        # Independent collision barrier, not an instruction to replay an outer intent.
        self.api.calls.clear()
        with self.assertRaisesRegex(SystemExit,'Existing Seafile user retained'):
            candidate.initialize(self.api,self.cfg)
        self.assertEqual([op for op,_ in self.api.calls],['lookup'])

    def test_native_readbacks_must_be_distinct_active_nonstaff_and_usable(self):
        for diff in [{'email':'wrong'}, {'id':0}, {'is_active':0}, {'is_staff':1}, {'id':True}]:
            api=Native();api.bad_field=diff
            with self.assertRaisesRegex(SystemExit,'readback failed'):
                candidate.initialize(api,self.cfg)
            self.assertEqual(len(api.users),1)
        api=Native();api.wrong_id[self.cfg['reader']['email']]=1
        with self.assertRaisesRegex(SystemExit,'readback failed'):
            candidate.initialize(api,self.cfg)
        self.assertEqual(len(api.users),2)
        api=Native();api.validate_emailuser=lambda *_: -1
        with self.assertRaisesRegex(SystemExit,'readback failed'):
            candidate.initialize(api,self.cfg)
        self.assertEqual(len(api.users),1)

    def test_refused_write_or_missing_server_row_fails_without_another_attempt(self):
        self.api.add_emailuser=lambda *_: -1
        with self.assertRaisesRegex(SystemExit,'creation failed'):
            candidate.initialize(self.api,self.cfg)
        self.assertFalse(self.api.users)
        api=Native();lookup=api.get_emailuser
        last=self.cfg['outsider']['email']
        api.get_emailuser=lambda e: None if e==last else lookup(e)
        with self.assertRaisesRegex(SystemExit,'readback failed'):
            candidate.initialize(api,self.cfg)
        self.assertEqual([e for op,e in api.calls if op=='add'],[self.cfg[r]['email'] for r in candidate.ROLES])
        self.assertFalse(('authenticate',last) in api.calls)

    def test_completed_roster_not_reissued_even_with_changed_passwords(self):
        candidate.initialize(self.api,self.cfg)
        newer=deepcopy(self.cfg);newer['owner']['password']='f'*64
        self.api.calls.clear()
        with self.assertRaisesRegex(SystemExit,'Existing Seafile user retained'):
            candidate.initialize(self.api,newer)
        self.assertTrue(self.api.passwords[self.cfg['owner']['email']]==self.cfg['owner']['password'])
        self.assertFalse(any(op=='add' for op,_ in self.api.calls))


if __name__ == '__main__':
    unittest.main()
