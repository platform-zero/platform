"""Proposal checks on disposable copies of public source only. Never commission a site."""
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
R = Path('qualification/runners')
PATCH = ROOT / 'qualification/coordination/browser-audit/onlyoffice-proposals'


class ReviewCopies(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)

    def copy(self, name):
        out = self.root / name
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, out)

    def stage(self, name):
        patch = PATCH / name
        for src in re.findall(r'^--- a/(.+)$', patch.read_text(), re.M):
            self.copy(src)
        subprocess.run(['git', 'apply', str(patch)], cwd=self.root, check=True)

    def test_separate_nonstaff_schema_no_file_grants(self):
        self.stage('roster.patch')
        accounts = runpy.run_path(str(self.root/'runtime/compat/resources/seafile-commission-owner.py'))['accounts']
        people = {k: {'email': name + domain, 'password': str(i)*64}
                  for i, (k, name, domain) in enumerate([('owner','labowner','@p0.invalid'),
                      ('editor','officeeditor','@p0.home.arpa'), ('outsider','officeoutsider','@p0.home.arpa')])}
        schema = dict(people, schema='p0-office-roster-v1')
        self.assertEqual(len(accounts(schema)), 3)
        self.assertEqual(len(accounts(people['owner'])), 1)
        for bad in [dict(schema, editor=people['outsider']), dict(schema, reader=people['editor']),
                    dict(schema, editor=dict(people['editor'], email='filereader@p0.home.arpa'))]:
            with self.assertRaises(SystemExit): accounts(bad)

    def test_explicit_mutually_exclusive_policy_no_implied_notice_acceptance(self):
        self.stage('fresh-selection.patch')
        subprocess.run(['bash','-n',str(self.root/'image/guest/site-commission.sh')], check=True)
        for name in ('site-render','owner-access'):
            subprocess.run(['bash','-n',str(self.root/f'image/guest/{name}.sh')], check=True)
        notice = self.root/'notice.txt'; notice.write_text('Offline encoder control only\n')
        dest = self.root/'record'
        def encode(*opt, login='labowner'):
            return subprocess.run([sys.executable,'-IB',str(self.root/'image/commission-policy.py'),
                '--owner-login',login,'--owner-email',login+'@p0.invalid','--planka-notice',str(notice),
                *opt,str(dest)], capture_output=True).returncode
        self.assertNotEqual(encode('--office-document-roster'), 0)
        self.assertNotEqual(encode('--office-document-roster','--private-owner-mail',login='officeeditor'), 0)
        self.assertNotEqual(encode('--office-document-roster','--private-owner-mail','--seafile-roster','abc','def'), 0)
        self.assertFalse(dest.exists())
        self.assertEqual(encode('--office-document-roster','--private-owner-mail'), 0)
        lines = dest.read_text().splitlines()
        self.assertEqual(lines[0], 'P0-COMMISSION-OFFICE-V1')
        self.assertEqual(lines[3:6], ['qbittorrent=not-accepted','owner-mail=private-delivery','office=dedicated-document'])
        self.assertNotEqual(encode('--private-owner-mail'), 0)  # cannot replace

    def test_transport_seam_only_with_bound_frame_and_preconnect_origin(self):
        self.stage('guarded-child.patch')
        for f in ('onlyoffice_child_control','guest_onlyoffice_contract','guest_seafile_contract','guest_searxng'):
            self.copy(R / (f+'.cjs'))
        subprocess.run(['node',str(self.root/R/'onlyoffice_child_control.cjs')], check=True)


if __name__ == '__main__': unittest.main()
