"""Validate the full HA fixture data without importing Core or booting a VM."""
import runpy
import unittest
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
INIT_SOURCE = ROOT/'graph/resources/fragments/v3/homeassistant/r1/oidc-init.py'
INIT = runpy.run_path(str(INIT_SOURCE))


class HomeBaseline(unittest.TestCase):
    def test_init_satisfies_packaged_literal_template_delimiters(self):
        text = INIT_SOURCE.read_text()
        for banned in ('{{', '}}', '\0'):
            self.assertNotIn(banned, text)

    def test_http_policy_translation_accepts_only_the_pinned_proxy(self):
        remove = INIT['separate_http']
        block = b'http:\n  use_x_forwarded_for: true\n  trusted_proxies:\n    - 172.30.250.6\n'
        before, after = b'frontend:\n', b'automation: !include automations.yaml\n'
        self.assertEqual(remove(before+block+after), before+after)
        for bad in (b'', block+block, block.replace(b'172.30.250.6', b'172.30.250.0/29'),
                    block.replace(b'true', b'false'), block+b'  server_port: 8100\n'):
            with self.subTest(bad=bad), self.assertRaises(ValueError): remove(before+bad+after)

    def test_only_one_owner_four_non_admins_and_no_excluded_bindings(self):
        people = dict(zip(sorted(INIT['FULL']), (str(uuid4()) for _ in range(5)), strict=True))
        rows = {role:(name,group,key) for role,name,group,key in INIT['identities'](people)}
        self.assertEqual(set(rows), {'owner','web-resident','web-observer','phone-resident','phone-observer'})
        self.assertEqual(rows['owner'][:2], ('House owner','system-admin'))
        for role, (name,group,key) in rows.items():
            if role != 'owner':
                self.assertEqual(name, 'House '+role.replace('-',' '))
                self.assertEqual(group, 'system-users')
            self.assertRegex(key, r'^[a-f0-9]{64}$')
        self.assertEqual(len({r[2] for r in rows.values()}), 5)
        for roster in ({**people, 'web-excluded':str(uuid4())},
                       {**people, 'phone-resident':people['web-resident']},
                       {r:s for r,s in people.items() if r!='phone-observer'}):
            with self.assertRaises(ValueError): list(INIT['identities'](roster))

    def test_each_native_dashboard_wires_only_its_own_unscored_baseline(self):
        docs = INIT['fixture_documents']()
        self.assertEqual(set(docs), {'automations.yaml','web-controls.json','phone-controls.json'})
        rules = docs['automations.yaml']; self.assertEqual(len(rules),2)
        for tag, rule in zip(('web','phone'), rules, strict=True):
            hall, porch = (f'input_boolean.{tag}_{suffix}' for suffix in ('hall_switch','porch_lamp'))
            self.assertEqual(rule['triggers'], [{'trigger':'state','entity_id':hall,'from':'off','to':'on'}])
            self.assertEqual(rule['actions'], [{'action':'input_boolean.turn_on','target':{'entity_id':porch}}])
            self.assertEqual(docs[f'{tag}-controls.json']['views'][0]['cards'][0]['entities'], [hall,porch])
        cfg = (ROOT/'graph/resources/fragments/v3/homeassistant/r1/full-cases.yaml').read_text()
        self.assertNotIn('initial:',cfg)
        self.assertNotIn('\nanalytics:',cfg)
