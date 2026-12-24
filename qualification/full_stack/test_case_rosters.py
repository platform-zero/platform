"""Check fixed case selection and ephemeral observer inputs. Not evidence of a login."""
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from actions import suites
from catalog import HERE as CORE, JOURNEYS, case_roster, required_cases
from shared_vm import diagnostics, observer, observer_credentials


class CaseRosters(unittest.TestCase):
    def test_erp_handoff_binds_the_selected_issuer(self):
        import hashlib
        import sys
        import uuid
        script=(CORE/'guest.sh').read_text().split('"$native_address" "$dir" "$suite" "$variant" <<\'PY\'\n')[1].split('\nPY\n')[0]
        with tempfile.TemporaryDirectory() as tmp:
            site=Path(tmp)
            root=site/'volumes/erp-sites'
            links=site/'volumes/erp-config/p0-desk-links.json'
            domain=site/'domain.json'
            for directory in (root,links.parent,site/'inputs'):
                directory.mkdir(parents=True)
            script=script.replace("Path('/usr/share/p0/domain.json')",f'Path({str(domain)!r})')
            actors=['labowner','deskwriter','deskvisitor']
            users=[dict(username=name,id=str(uuid.uuid4())) for name in actors]
            (site/'inputs/identity-realm.json').write_text(json.dumps(dict(users=users)))
            receipt=json.dumps(dict(ownerUser='labowner',ownerEmail='labowner@p0.home.arpa')).encode()
            (root/'.erp-native-site-install-receipt.json').write_bytes(receipt)
            (root/'.erp-maria-cutover-result.json').write_text(json.dumps(dict(nativeSourceReceiptSha256=hashlib.sha256(receipt).hexdigest())))
            private='https://auth.p0.home.arpa/realms/p0v3'
            public='https://auth.datamancy.net/realms/p0v3'
            for deployed in (private,public):
                if deployed==public:
                    domain.write_text(json.dumps(dict(profile='datamancy-sso-v1',issuer=public)))
                for issuer in (private,public):
                    evidence=site/'erp-owner-name'
                    evidence.unlink(missing_ok=True)
                    links.write_text(json.dumps(dict(issuer=issuer,users={u['id']:dict(name=u['username']+'@p0.home.arpa',creation='installed') for u in users})))
                    result=subprocess.run([sys.executable,'-IB','-',root,'labowner','labowner@p0.invalid','labowner@p0.home.arpa',site,'erpnext-sso','desk-customer-writer'],input=script,text=True,capture_output=True,timeout=5)
                    self.assertEqual(result.returncode==0,deployed==issuer,result.stderr)
                    self.assertEqual(evidence.exists(),deployed==issuer)
                    if evidence.exists(): self.assertEqual(evidence.read_text(),'deskwriter@p0.home.arpa\n')

    def test_matrix_casts_are_disjoint_and_non_owner(self):
        actors=json.loads((JOURNEYS/'element/case-actors.json').read_text())
        cases=[(p,c) for p in ('element','livekit') for c in ('web','stock-android')]
        self.assertEqual({case_roster(c,True) for c in cases},set(actors))
        names=[]
        for cast in actors.values():
            self.assertEqual(set(cast),{'member-a','member-b','nonmember'})
            self.assertTrue(all(re.fullmatch('[a-z]{3,24}',u) for u in cast.values()))
            names.extend(cast.values())
        self.assertNotIn('labowner',names); self.assertEqual(len(set(names)),12)
        self.assertTrue(all(case_roster(c,False)=='original' for c in required_cases()))

    def test_social_profile_only_changes_two_mastodon_cases(self):
        cases=required_cases()
        previous={c:case_roster(c,True,True) for c in cases}
        current={c:case_roster(c,True,True,True) for c in cases}
        self.assertEqual({c:v for c,v in current.items() if previous[c]!=v},
                         {('mastodon','web'):'social-web',('mastodon','stock-android'):'social-phone'})
        for disjoint,files in [(False,False),(True,False),(False,True)]:
            with self.assertRaises(ValueError): case_roster(('mastodon','web'),disjoint,files,True)
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/'observer'; observer(script,suites(),disjoint=True,files=True,social=True)
            subprocess.run(['bash','-n',script],check=True)
            lines=[l for l in script.read_text().splitlines() if l.startswith('P0_CASE_ROSTER=')]
            for i,(line,case) in enumerate(zip(lines,cases,strict=True)):
                self.assertTrue(line.startswith(f"P0_CASE_ROSTER='{current[case]}' "))
                self.assertTrue(line.endswith(f" next_case {i} {suites().get(case,'-')}"))

    def test_media_cases_use_distinct_viewers_and_no_owner_handoff(self):
        cases=required_cases(True); args=(True,)*10
        changes={c:case_roster(c,*args,media=True) for c in cases if case_roster(c,*args,media=True)!=case_roster(c,*args)}
        self.assertEqual(changes,{('jellyfin','web'):'media-web',('jellyfin','stock-android'):'media-phone'})
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'observer'; observer(path,suites(True),disjoint=True,files=True,social=True,importer=True,operators=True,board=True,desk=True,chore=True,home=True,terminal=True,media=True)
            subprocess.run(['bash','-n',path],check=True)
            rows=[s for s in path.read_text().splitlines() if s.startswith(("P0_CASE_ROSTER='media-web'","P0_CASE_ROSTER='media-phone'"))]
            self.assertEqual(len(rows),2)
            self.assertTrue(all(s.endswith(' jellyfin-case-sso') and "P0_FULL_ROLES='reader,outsider,nonmember'" in s and 'owner-' not in s for s in rows))

    def test_cumulative_observer_fits_with_elastic_memory_and_policy(self):
        import base64, gzip
        from elastic_memory import guest_args
        plan=suites(True)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'observer'
            observer(path,plan,disjoint=True,files=True,social=True,importer=True,operators=True,
                     board=True,desk=True,chore=True,home=True,terminal=True,media=True)
            credentials,imports=observer_credentials(plan,True,True)
            self.assertEqual(len(imports),5)
            self.assertIn('p0-sogo-drafts', imports)
            draft=Path(__file__).resolve().parents[1]/'journeys/sogo/draft_inventory.py'
            self.assertEqual(gzip.decompress(credentials['p0-sogo-drafts']),draft.read_bytes())
            self.assertTrue({'p0-qbt-bridge','p0-qbt-native-guest'}<=set(imports))
            self.assertNotIn('p0-sogo-drafts', observer_credentials({},False,False)[0])
            direct,keys=observer_credentials({('mailserver','web'):'localmail-direct'},False,False)
            self.assertIn('p0-mail-envelope-test',keys)
            self.assertEqual(direct['p0-mail-envelope-test'],credentials['p0-mail-envelope-test'])
            self.assertNotIn('p0-native-delivery',direct)
            encoded=diagnostics('full-sso',path,86400,independent=True,observer_uart=True,
                                public_credentials=credentials,import_credentials=imports)
            values={item.partition(':')[2].partition('=')[0]:base64.b64decode(item.split('=',3)[-1],validate=True)
                    for item in encoded[1::2]}
            self.assertEqual(gzip.decompress(values['p0-cold-body']),path.read_bytes())
            self.assertIn(b'LoadCredential=p0-cold-body\n',values['systemd.extra-unit.p0-cold-observe.service'])
            # Reserve 4 KiB beyond the script and all the helpers for the
            # separate non-secret commissioning policy. Also checked at boot.
            total=sum(len(v.encode())+1 for v in encoded+guest_args(10) if v.startswith('type=11,'))
            self.assertLessEqual(total+4096,65525)
            # External fixtures use only the fixed FULLSSO13 record (well
            # under 1 KiB), not arbitrary notice text. Reserve 2 KiB for it.
            observer(path,plan,disjoint=True,files=True,social=True,importer=True,operators=True,
                     board=True,desk=True,chore=True,home=True,terminal=True,media=True,external_fixtures=True)
            self.assertNotIn('/usr/share/p0/site-policy.list', path.read_text())
            self.assertIn('/run/p0-qualification/templates/site-policy.list', path.read_text())
            encoded=diagnostics('full-sso',path,86400,independent=True,observer_uart=True,
                                public_credentials=credentials,import_credentials=imports)
            for fd in (None, 10):
                args=encoded+guest_args(fd,external_fixtures=True)
                self.assertEqual(sum('systemd.unit-dropin.p0-site-prepare.service=' in v for v in args),1)
                self.assertLessEqual(sum(len(v.encode())+1 for v in args if v.startswith('type=11,'))+2048,65525)

    def test_transfer_case_is_last_and_has_exact_scoped_handoff(self):
        original=required_cases(); ordered=required_cases(True)
        self.assertEqual(set(original),set(ordered)); self.assertEqual(len(ordered),32)
        self.assertEqual(ordered[-1],('qbittorrent','web'))
        self.assertEqual(ordered[:-1],tuple(c for c in original if c!=ordered[-1]))
        self.assertNotIn(ordered[-1],suites())
        self.assertEqual(suites(True)[ordered[-1]],'qbt-terminal')
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/'observer'; observer(script,suites(True),disjoint=True,files=True,social=True,importer=True,operators=True,board=True,desk=True,chore=True,home=True,terminal=True)
            subprocess.run(['bash','-n',script],check=True)
            terminal,=[s for s in script.read_text().splitlines() if s.startswith("P0_CASE_ROSTER='qbt-terminal'")]
            self.assertTrue(terminal.endswith('next_case 31 qbt-terminal'))
            self.assertIn("P0_FULL_ROLES='owner,outsider'",terminal)
            self.assertNotIn('native',terminal)

    def test_home_case_casts_are_independent(self):
        cases=required_cases(); modes=(True,)*8
        old={c:case_roster(c,*modes) for c in cases}
        casts={c:case_roster(c,*modes,home=True) for c in cases}
        self.assertEqual({c:v for c,v in casts.items() if old[c]!=v},
                         {('homeassistant','web'):'home-web',('homeassistant','stock-android'):'home-phone',
                          ('jupyter-notebook','web'):'hub-notebook'})
        with self.assertRaises(ValueError): case_roster(('homeassistant','web'),*((True,)*7),home=True)
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/'observer'; observer(script,suites(),disjoint=True,files=True,social=True,importer=True,operators=True,board=True,desk=True,chore=True,home=True)
            subprocess.run(['bash','-n',script],check=True)
            lines=[l for l in script.read_text().splitlines() if l.startswith(("P0_CASE_ROSTER='home-web'", "P0_CASE_ROSTER='home-phone'"))]
            self.assertEqual(len(lines),2); self.assertTrue(all(l.endswith(' homeassistant-sso') for l in lines))
            nb,=[l for l in script.read_text().splitlines() if l.startswith("P0_CASE_ROSTER='hub-notebook'")]
            self.assertIn("P0_FULL_ROLES='member-a,outsider'",nb)
            self.assertTrue(nb.endswith(' jupyter-notebook-sso'))
            self.assertNotIn('member-b-',nb)

    def test_circle_lead_confined_to_donetick_web(self):
        cases=required_cases(); previous={c:case_roster(c,True,True,True,True,True,True,True) for c in cases}
        current={c:case_roster(c,True,True,True,True,True,True,True,True) for c in cases}
        self.assertEqual({c:v for c,v in current.items() if v!=previous[c]}, {('donetick','web'):'chore-circle-lead'})
        with self.assertRaises(ValueError): case_roster(('donetick','web'),True,True,True,True,True,True,False,True)
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/'observer'; observer(script,suites(),disjoint=True,files=True,social=True,importer=True,operators=True,board=True,desk=True,chore=True)
            subprocess.run(['bash','-n',script],check=True)
            lines=[l for l in script.read_text().splitlines() if l.startswith("P0_CASE_ROSTER='chore-circle-lead'")]
            self.assertEqual(len(lines),1); self.assertTrue(lines[0].endswith(' donetick-sso'))

    def test_customer_writer_confined_to_erp_web(self):
        cases=required_cases()
        previous={c:case_roster(c,True,True,True,True,True,True) for c in cases}
        current={c:case_roster(c,True,True,True,True,True,True,True) for c in cases}
        self.assertEqual({c:v for c,v in current.items() if v!=previous[c]}, {('erpnext','web'):'desk-customer-writer'})
        with self.assertRaises(ValueError): case_roster(('erpnext','web'),True,True,True,True,True,False,True)
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/'observer'; observer(script,suites(),disjoint=True,files=True,social=True,importer=True,operators=True,board=True,desk=True)
            subprocess.run(['bash','-n',script],check=True)
            lines=[l for l in script.read_text().splitlines() if l.startswith("P0_CASE_ROSTER='desk-customer-writer'")]
            self.assertEqual(len(lines),1)
            self.assertTrue(lines[0].endswith(f" next_case {cases.index(('erpnext','web'))} erpnext-sso"))

    def test_board_lead_only_replaces_planka_web_setup(self):
        cases=required_cases(); previous={c:case_roster(c,True,True,True,True,True) for c in cases}
        current={c:case_roster(c,True,True,True,True,True,True) for c in cases}
        self.assertEqual({c:v for c,v in current.items() if v!=previous[c]}, {('planka','web'):'board-project-lead'})
        with self.assertRaises(ValueError): case_roster(('planka','web'),True,True,True,True,False,True)
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/'observer'; observer(script,suites(),disjoint=True,files=True,social=True,importer=True,operators=True,board=True)
            subprocess.run(['bash','-n',script],check=True)
            lines=[l for l in script.read_text().splitlines() if l.startswith("P0_CASE_ROSTER='board-project-lead'")]
            self.assertEqual(len(lines),1)
            self.assertTrue(lines[0].endswith(f" next_case {cases.index(('planka','web'))} planka-sso"))

    def test_operator_profile_has_five_fixed_web_pairs(self):
        cases=required_cases()
        casts={('prometheus','web'):'op-metrics',('node-exporter','web'):'op-exporter',
               ('crowdsec','web'):'op-guard',('keycloak','web'):'op-identity',('kopia','web'):'op-backup'}
        current={c:case_roster(c,True,True,True,True,True) for c in cases}
        self.assertEqual({c:v for c,v in current.items() if v!=case_roster(c,True,True,True,True)},casts)
        with self.assertRaises(ValueError): case_roster(('keycloak','web'),True,True,True,False,True)
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/'observer'; observer(script,suites(),disjoint=True,files=True,social=True,importer=True,operators=True)
            subprocess.run(['bash','-n',script],check=True)
            lines=[l for l in script.read_text().splitlines() if l.startswith('P0_CASE_ROSTER=')]
            for i,(line,c) in enumerate(zip(lines,cases,strict=True)):
                self.assertTrue(line.startswith(f"P0_CASE_ROSTER='{current[c]}' "))
                self.assertTrue(line.endswith(f" next_case {i} {suites().get(c,'-')}"))

    def test_importer_cast_is_confined_to_manual_import(self):
        cases=required_cases(); changed={c for c in cases if case_roster(c,True,True,True)!=case_roster(c,True,True,True,True)}
        self.assertEqual(changed,{('firefly-iii','web-importer')})
        for case in changed:
            self.assertEqual(case_roster(case,True,True,True,True),'finance-importer')
            with self.assertRaises(ValueError): case_roster(case,True,True,False,True)
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/'observer'; observer(script,suites(),disjoint=True,files=True,social=True,importer=True)
            subprocess.run(['bash','-n',script],check=True)
            lines=[l for l in script.read_text().splitlines() if l.startswith("P0_CASE_ROSTER='finance-importer'")]
            self.assertEqual(len(lines),1)
            self.assertTrue(lines[0].endswith(f" next_case {cases.index(('firefly-iii','web-importer'))} firefly-sso"))

    def test_disjoint_observer_uses_fixed_case_indices(self):
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/'observer'; observer(script,suites(),disjoint=True)
            subprocess.run(['bash','-n',script],check=True)
            lines=[l for l in script.read_text().splitlines() if l.startswith('P0_CASE_ROSTER=')]
            cases=required_cases(); self.assertEqual(len(lines),len(cases))
            for i,(line,case) in enumerate(zip(lines,cases,strict=True)):
                self.assertTrue(line.startswith(f"P0_CASE_ROSTER='{case_roster(case,True)}' "))
                self.assertTrue(line.endswith(f" next_case {i} {suites().get(case,'-')}"))
            self.assertEqual(case_roster(('grafana','web'),True),'dash-excluded')
