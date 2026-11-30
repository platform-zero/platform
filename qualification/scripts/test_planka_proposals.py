#!/usr/bin/python3
"""Check only the Planka proposal on temporary copies, never a guest or the active gate."""
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PROPOSALS = ROOT / 'qualification/coordination/browser-audit/planka-proposals'


class PlankaProposals(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix='planka-source-')
        self.addCleanup(scratch.cleanup)
        self.tmp = Path(scratch.name)
        paths = {line[6:] for p in PROPOSALS.glob('*.patch') for line in p.read_text().splitlines() if line.startswith('--- a/')}
        for path in sorted(paths):
            dest = self.tmp / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, dest)
        for p in ['commissioning.patch', 'v2-binding.patch']:
            subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', str(PROPOSALS / p)],
                           cwd=self.tmp, capture_output=True, check=True)

    def test_explicit_planka_roster_only_no_mail_or_implicit_acceptance(self):
        note = self.tmp / 'notice'
        note.write_bytes(b'Offline encoder control only.\n')
        cmd = [sys.executable, '-B', str(self.tmp / 'image/commission-policy.py'), '--owner-login', 'specowner',
               '--owner-email', 'specowner@example.invalid', '--planka-notice', str(note)]
        roster = ['--planka-manual-roster', 'speceditor', 'specvisitor', 'a'*64, 'b'*64, 'c'*64]
        for opt, version in [([], 'V1'), (roster, 'PLANKA1')]:
            output = self.tmp / version
            subprocess.run(cmd + opt + [str(output)], check=True)
            data = output.read_bytes()
            self.assertTrue(data.startswith(('P0-COMMISSION-' + version + '\n').encode()))
            self.assertTrue(data.endswith(note.read_bytes()))
            self.assertEqual(b'planka-editor=' in data, bool(opt))
            self.assertIn(b'qbittorrent=not-accepted\n', data)
            self.assertNotIn(b'owner-mail=', data)
        for invalid in [roster[:-1] + ['b'*64], [roster[0], 'specowner', *roster[2:]], ['--private-owner-mail', *roster]]:
            output = self.tmp / 'bad'
            self.assertNotEqual(subprocess.run(cmd + invalid + [str(output)], capture_output=True).returncode, 0)
            self.assertFalse(output.exists())
        subprocess.run(['bash', '-n', str(self.tmp / 'image/guest/site-commission.sh')], check=True)
        policy = runpy.run_path(str(ROOT/'qualification/runners/guest_planka_host.py'))['policy']
        raw=(self.tmp/'PLANKA1').read_bytes().replace(b'specowner',b'labowner').replace(b'example.invalid',b'p0.invalid').replace(b'not-accepted',b'accept-notice')
        p=self.tmp/'host-policy';p.write_bytes(raw);p.chmod(0o600);self.assertEqual(policy(p),raw)
        for wrong in (raw.replace(b'PLANKA1',b'V5'),raw.replace(b'PLANKA1',b'UNKNOWN1'),raw+b'wiki-nonmember=specvisitor\n'):
            p.write_bytes(wrong)
            with self.assertRaises(ValueError): policy(p)

    def test_existing_gate_stays_closed_and_binds_its_own_phase_inputs(self):
        source = runpy.run_path(str(self.tmp / 'qualification/runners/appliance_keycloak_case.py'))
        key = 'planka--workflow--web--browser'
        self.assertEqual(source['ORIGINS'][key], 'https://planka.p0.home.arpa/')
        self.assertFalse(source['PLANKA_MEDIA'])
        c = object.__new__(source['Case'])  # Exercise input derivation only. No claim/begin/result or receipt.
        c.unchanged = lambda: None
        c.root, c.id, c.index, c.pending = self.tmp, 'test-id', 0, 'test'
        c.binding = {'case': key, 'policySha256': 'a'*64}
        (self.tmp / 'vm').mkdir(mode=0o700)
        site = self.tmp / 'vm/site-custody.json'
        site.write_bytes(b'offline vector'); site.chmod(0o600)
        c.original = hashlib.sha256(site.read_bytes()).hexdigest()
        self.assertIsNone(c.planka_inputs()['originalPin'])
        c.index, c.planka_original = 2, 'b'*64
        self.assertEqual(c.planka_inputs()['phase'], 'restore')
        self.assertEqual(c.planka_inputs()['originalPin'], c.planka_original)
        site.write_bytes(b'replaced vector')
        with self.assertRaises(ValueError):
            c.planka_inputs()
        row = next(r for r in json.loads((self.tmp / 'qualification/cases/manifest.json').read_text())['cases']
                   if r['serviceId']=='planka' and r['surface']=='WEB')
        for component in ['phase','transport','custody']:
            self.assertIn(f'runners/guest_planka_{component}.cjs', row['runnerFiles'])


if __name__ == '__main__':
    unittest.main()
