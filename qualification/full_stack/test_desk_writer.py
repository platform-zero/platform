"""Installer contract tests; no native database, seeded Customer, or client receipt."""
import os
import runpy
import sys
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import MagicMock, call, patch
from uuid import uuid4


SOURCE = Path(__file__).resolve().parents[2] / 'compiler/src/main/resources/runtime/erpnext_desk_writer.py'
commission = runpy.run_path(str(SOURCE))['commission_customer_writer']
ROLE = 'P0v3 Customer Creator'
EMAIL = 'deskwriter@p0.home.arpa'


def require(ok, message):
    if not ok:
        raise ValueError(message)


class CustomerWriter(unittest.TestCase):
    def setUp(self):
        self.owner, self.visitor, self.writer = (str(uuid4()) for _ in range(3))
        self.people = [(self.owner, 'labowner@p0.home.arpa'), (self.visitor, 'deskvisitor@p0.home.arpa')]
        self.env = {'ERP_DESK_FIXTURE': 'workshop-v1', 'ERP_OWNER_SUB': self.owner,
                    'ERP_VISITOR_SUB': self.visitor, 'ERP_CUSTOMER_WRITER_SUB': self.writer}
        self.api = MagicMock()
        self.perms = ModuleType('frappe.permissions')
        self.perms.add_permission = MagicMock()
        self.perms.update_permission_property = MagicMock()
        self.api.db.exists.return_value = False
        self.api.get_doc.return_value.name = EMAIL
        self.api.get_roles.return_value = [ROLE, 'All', 'Guest', 'Desk User']
        self.grants = {('Customer', 'create'), ('Customer', 'read'), ('Company', 'read'),
                       ('Customer Group', 'read'), ('Territory', 'read')}
        self.api.has_permission.side_effect = lambda dt, op, *, user, throw: (dt, op) in self.grants and user == EMAIL and not throw

    def install(self, people=None, **settings):
        with patch.dict(os.environ, {**self.env, **settings}, clear=True), patch.dict(sys.modules, {
                'frappe': ModuleType('frappe'), 'frappe.permissions': self.perms}):
            return commission(self.api, require, self.people if people is None else people)

    def test_preconditions_refuse_before_any_database_access(self):
        for settings, people in [({'ERP_DESK_FIXTURE': 'other'}, None),
                                 ({'ERP_OWNER_SUB': ''}, None),
                                 ({'ERP_CUSTOMER_WRITER_SUB': self.owner}, None),
                                 ({'ERP_CUSTOMER_WRITER_SUB': self.writer.replace('-', '')}, None),
                                 ({'ERP_CUSTOMER_WRITER_SUB': '00000000-0000-1000-8000-000000000001'}, None),
                                 ({}, self.people[::-1]), ({}, self.people[:1]),
                                 ({}, [self.people[0], (self.visitor, EMAIL)]),
                                 ({}, [self.people[0], (self.visitor, self.people[0][1])])]:
            with self.subTest(settings=tuple(settings)), self.assertRaisesRegex(ValueError, 'Invalid original'):
                self.install(people, **settings)
            self.assertEqual(self.api.mock_calls, [])
            self.perms.add_permission.assert_not_called()

    def test_no_reuse_or_overwrite(self):
        for at in range(3):
            self.api.db.exists.side_effect = [False] * at + [True]
            with self.subTest(exists_at=at), self.assertRaisesRegex(ValueError, 'Existing Customer writer'):
                self.install()
            self.api.get_doc.assert_not_called()
            self.perms.add_permission.assert_not_called()

    def test_only_role_and_user_created_and_permissions_checked(self):
        self.assertEqual(self.install(), (self.writer, EMAIL))
        docs = [a.args[0] for a in self.api.get_doc.call_args_list]
        self.assertEqual([d['doctype'] for d in docs], ['Role', 'User'])
        self.assertEqual(docs[0]['role_name'], ROLE)
        self.assertEqual((docs[1]['username'], docs[1]['email'], docs[1]['send_welcome_email']), ('deskwriter', EMAIL, 0))
        self.api.get_doc.return_value.append.assert_called_once_with('roles', {'role': ROLE})
        self.assertCountEqual(self.perms.add_permission.call_args_list, [call(dt, ROLE, ptype='read') for dt in ('Customer','Company','Customer Group','Territory')])
        self.perms.update_permission_property.assert_called_once_with('Customer', ROLE, 0, 'create', 1)
        self.assertCountEqual(self.api.has_permission.call_args_list, [call(dt, op, user=EMAIL, throw=False) for dt in
            ('Customer','Company','Customer Group','Territory','Journal Entry','GL Entry','Account') for op in
            ('read','create','write','submit','delete','cancel','amend')])

    def test_extra_role_or_unexpected_effective_permissions_refused(self):
        self.api.get_roles.return_value = [ROLE, 'System Manager']
        with self.assertRaisesRegex(ValueError, 'Unexpected Customer writer role'):
            self.install()
        self.api.get_roles.return_value = [ROLE]
        self.grants.add(('Account', 'read'))
        with self.assertRaisesRegex(ValueError, 'Unexpected Customer writer permission'):
            self.install()
        self.grants.remove(('Account', 'read'))
        self.grants.remove(('Customer', 'create'))
        with self.assertRaisesRegex(ValueError, 'Unexpected Customer writer permission'):
            self.install()
