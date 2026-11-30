"""Apply review drafts only to temporary copies of public source. No site, root or service."""
from pathlib import Path
import json
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PROPOSALS = ROOT / 'qualification/coordination/browser-audit/homeassistant-proposals'


class ProposalControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.work = Path(cls.tmp.name)
        for patch in sorted(PROPOSALS.glob('*.patch')):
            for source in re.findall(r'^--- a/(.+)$', patch.read_text(), re.M):
                dst = cls.work / source
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((ROOT / source).read_bytes())
            subprocess.run(['git', 'apply', str(patch)], cwd=cls.work, check=True)
        cls.notice = cls.work / 'public-control-text'
        cls.notice.write_text('offline parser control only\n')

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def encode(self, script, file, *opts):
        return subprocess.run([sys.executable, '-B', str(script), '--owner-login', 'examplea',
            '--owner-email', 'examplea@p0.invalid', '--planka-notice', str(self.notice), *opts, str(file)],
            capture_output=True, timeout=5).returncode

    def test_opt_in_distinct_fresh_policy_only(self):
        name = 'image/commission-policy.py'
        for i, opts in enumerate([[], ['--private-owner-mail'],
                ['--private-owner-mail','--wiki-roster','writerone','writertwo','visitorone'],
                ['--private-owner-mail','--seafile-roster','readerone','outsiderone']]):
            a, b = [self.work / (s+str(i)) for s in ('old','new')]
            self.assertEqual(self.encode(ROOT/name, a, *opts), 0)
            self.assertEqual(self.encode(self.work/name, b, *opts), 0)
            self.assertEqual(a.read_bytes(), b.read_bytes())
        file = self.work/'chosen'
        self.assertEqual(self.encode(self.work/name, file, '--private-owner-mail', '--home-checklist', 'exampleb'), 0)
        self.assertTrue(file.read_text().startswith('P0-COMMISSION-HOMEASSISTANT1\n'))
        # Run just the proposed parser against public bytes, NOT enroll/verify or a site directory.
        code = (self.work/'image/guest/site-commission.sh').read_text()
        parser = code[code.index('declare -A people'):code.index('has_site_history()')]
        check = 'set -eu; fail(){ exit 1; };\n' + parser + '\nvalidate "$1"; [[ $home_checklist == enrolled && $wiki_roster:$seafile_roster == off:off && ${people[home-regular]} == exampleb ]]'
        def parse(): return subprocess.run(['bash', '-c', check, '_', str(file)], capture_output=True, timeout=5).returncode
        self.assertEqual(parse(), 0)
        valid=file.read_text()
        for altered in [valid.replace('home-regular=exampleb','home-regular=examplea'),
                        valid.replace('P0-COMMISSION-HOMEASSISTANT1','P0-COMMISSION-V5'),
                        valid.replace('offline parser control','seafile-reader=examplec\noffline parser control')]:
            file.write_text(altered);self.assertNotEqual(parse(), 0)
        for opts in [['--home-checklist','exampleb'], ['--private-owner-mail','--home-checklist','examplea'],
                     ['--private-owner-mail','--home-checklist','exampleb','--wiki-roster','uaa','ubb','ucc']]:
            dst = self.work/'refused'
            self.assertNotEqual(self.encode(self.work/name, dst, *opts), 0)
            self.assertFalse(dst.exists())

    def test_fixed_automation_only_and_no_restart_trigger(self):
        source = (self.work/'compiler/compat/kotlin/net/datamancy/platform/GuestHomeChecklist.kt').read_text()
        literal = source.split('val checklist = """',1)[1].split('""".trimIndent()',1)[0]
        cfg = yaml.safe_load(textwrap.dedent(literal))
        self.assertEqual(set(cfg), {'lovelace','input_boolean','automation'})
        self.assertEqual(cfg['input_boolean'], {'reading_check':{'name':'Reading checklist'},
            'reading_complete':{'name':'Reading checklist complete'}})  # no forced initial value
        self.assertEqual(cfg['automation'], [{'id':'p0_reading_check_v1', 'alias':'Complete reading check',
            'triggers':[{'trigger':'state','entity_id':'input_boolean.reading_check','from':'off','to':'on'}],
            'actions':[{'action':'input_boolean.turn_on','target':{'entity_id':'input_boolean.reading_complete'}}]}])

    def test_original_selected_home_route_has_exactly_one_group_and_subject_match(self):
        caddy = json.loads((ROOT/'graph/resources/fragments/v3/canonical/r10/generated-caddy.json').read_bytes())
        routes = caddy['apps']['http']['servers']['srv0']['routes']
        home, = [r for r in routes if r['match']==[{'host':['home.datamancy.net']}]]
        def walk(x):
            if isinstance(x,dict):
                if 'Remote-Groups' in x.get('header_regexp', {}): yield x['header_regexp']
                for v in x.values(): yield from walk(v)
            elif isinstance(x,list):
                for v in x: yield from walk(v)
        old, = walk(home)
        self.assertEqual(set(old), {'Remote-Groups','X-Webservices-SSO-Subject'})
        self.assertIn('(admins|operators|users)', old['Remote-Groups']['pattern'])
        self.assertNotIn('home-web', old['Remote-Groups']['pattern'])

    def test_scoped_socket_and_other_callers_still_closed(self):
        subprocess.run(['node', str(ROOT/'qualification/runners/homeassistant_socket_proposal_control.cjs'),
            str(self.work/'qualification/runners/guest_multi_origin.cjs')], check=True, timeout=5)

    def test_patch_parse(self):
        for name in ['image/guest/site-commission.sh','image/guest/site-render.sh','image/build-debian13.sh','image/guest/owner-access.sh']:
            subprocess.run(['bash','-n',str(self.work/name)],check=True)
        subprocess.run(['node','--check',str(self.work/'qualification/runners/guest_multi_origin.cjs')],check=True)


if __name__ == '__main__': unittest.main()
