"""Source-only review of the proposed gate/roster. Applies diffs to copies of public source only."""
import ast
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import unittest

from mastodon_source_tree import REPO, QUAL, stage

WORKER = runpy.run_path(str(REPO/QUAL/'runners/guest_mastodon_worker.py'))


class DisposableSocial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(); cls.addClassCleanup(temp.cleanup); cls.copy = Path(temp.name)
        cls.manifest, cls.row, cls.closure = stage(cls.copy)
        # Syntax-check the edited shell/transport sources; do not start any of them.
        for p in cls.copy.rglob('*.sh'):
            subprocess.run(['bash','-n',str(p)],check=True)
        for p in cls.copy.rglob('*.py'):
            ast.parse(p.read_text(),filename=str(p))

    def test_opt_in_has_no_mail_or_implied_notice_acceptance(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); notice = root/'notice'; notice.write_text('Plain fixture notice only.\n')
            encoder = [sys.executable,'-IB',str(self.copy/'image/commission-policy.py'),'--owner-login','labowner',
                       '--owner-email','labowner@p0.invalid','--planka-notice',str(notice)]
            # Exercise just the proposed nonsecret guest record parser; never execute enroll, prepare or render.
            shell = (self.copy/'image/guest/site-commission.sh').read_text()
            validate = shell[shell.index('declare -A people'):shell.index('has_site_history()')]
            command = ['bash','-eu','-c','export LC_ALL=C; fail() { exit 1; }; '+validate+
                       '\nvalidate "$1"; printf "%s %s %s" "$mastodon_roster" "$owner_mail" "$legal"','control']
            for flags, expected in [([],b'off off false'), (['--mastodon-roster'],b'enrolled off false')]:
                policy = root/expected.decode().split()[0]; subprocess.run(encoder+flags+[str(policy)],check=True)
                self.assertEqual(subprocess.check_output(command+[str(policy)]),expected)
                if flags:
                    valid = policy.read_text()
                    for bad in (valid.replace('mastodon=disposable-people','mastodon=on'),
                                valid.replace('MASTODON-V1','UNKNOWN1'), valid.replace('Plain fixture','wiki-member-a=notamember\nPlain fixture')):
                        policy.write_text(bad); self.assertNotEqual(subprocess.run(command+[str(policy)]).returncode,0)
            self.assertNotEqual(subprocess.run(encoder+['--mastodon-roster','--private-owner-mail',str(root/'mixed')],
                                                capture_output=True).returncode,0)
            self.assertFalse((root/'mixed').exists())

    def test_integrated_closure_and_coordinator_host_pins(self):
        selector = runpy.run_path(str(self.copy/QUAL/'runners/appliance_keycloak_case.py'))
        self.assertIsNone(selector['MASTODON_ROSTER_IMAGE'])
        for name, pin in selector['HOST_CODE'].items():
            self.assertEqual(hashlib.sha256((self.copy/'image'/name).read_bytes()).hexdigest(),pin)
        # Coverage.helperGaps scans literal sibling paths recursively, not just
        # imports reached on this browser path. Mail is source only, not a role or relay.
        for name in self.row['runnerFiles']:
            if name.endswith('.py'):
                for sibling in re.findall(r'''with_name\(['"]([\w.-]+\.py)['"]\)''',(self.copy/QUAL/name).read_text()):
                    self.assertIn('runners/'+sibling,self.row['runnerFiles'])

    def test_proposed_real_selector_reaches_immutable_image_hold_without_site(self):
        suite = self.copy/QUAL; manifest, row = self.manifest, self.row; digest = lambda b: hashlib.sha256(b).hexdigest()
        with tempfile.TemporaryDirectory() as d:
            absent = str(Path(d)/'unused')
            result = subprocess.run([sys.executable,'-IB',str(suite/row['runner']),'--check-appliance-browser',
                'mastodon--workflow--web--browser',digest(manifest.read_bytes()),self.closure,
                absent,'0'*64,absent,absent,'0'*64,absent,absent,'--no-effects'],capture_output=True)
            self.assertNotEqual(result.returncode,0); self.assertIn(b'read-only disposable social roster image',result.stderr)
            self.assertFalse(Path(absent).exists())

    def test_handoff_no_reissued_slots_on_recovery(self):
        header = b'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\n'+b'a'*64+b'\n'+b'b'*64+b'\n'
        pem = b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n'  # parser only; not a trusted certificate
        slots = b''.join(c*64+b'\n' for c in (b'c',b'd',b'e'))
        unpack = WORKER['unpack']; self.assertEqual(len(unpack(header+slots+pem,'install','a'*64)[2]),3)
        for phase in ('reboot','restore'):
            self.assertEqual(unpack(header+pem,phase,'a'*64)[2],[])
            with self.assertRaises(ValueError): unpack(header+slots+pem,phase,'a'*64)
        with self.assertRaises(ValueError): unpack(header+slots+pem,'install','f'*64)

    def test_swapped_signed_in_actor_and_new_media_not_recovery_evidence(self):
        check = WORKER['view_check']; oracle=dict(statusId='40',posterId='10',recipientId='20',outsiderId='30',
            visibility='direct',mediaId='50',mediaSha256='a'*64)
        view = dict(statusId='40',visibility='direct',mediaId='50',mediaSha256='a'*64)
        views=dict(poster=dict(view,viewerId='10'),recipient=dict(view,viewerId='20'),outsider=dict(viewerId='30',statusId='40',denied=404))
        check(oracle,views)
        for role, drift in [('recipient',dict(viewerId='10')),('poster',dict(mediaId='51')),('outsider',dict(denied=401))]:
            with self.assertRaises(ValueError): check(oracle,dict(views,**{role:dict(views[role],**drift)}))


if __name__ == '__main__': unittest.main()
