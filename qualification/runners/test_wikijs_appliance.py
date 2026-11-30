"""Offline host custody/receipt controls. No appliance or usable credentials."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

s = importlib.util.spec_from_file_location('wiki',Path(__file__).with_name('wikijs-browser.py'))
w = importlib.util.module_from_spec(s); s.loader.exec_module(w)
POL = 'a'*64
CA = b'-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'
IDS = [f'11111111-1111-4111-8111-11111111111{i}'.encode() for i in range(4)]
PUBLIC = b'\n'.join([IDS[0],POL.encode(),b'b'*64,b'c'*64,*IDS[1:]])+b'\n'+CA*2
FIRST = b''.join(bytes([c])*64+b'\n' for c in b'0123456')+CA

class WikiAppliance(unittest.TestCase):
    def test_phase_specific_handoff(self):
        original,_,private=w.unpack(PUBLIC+FIRST,'install',POL)
        self.assertEqual(set(original['subjects']),set(w.ROLES));self.assertEqual(len(set(private[0])),6)
        for phase in ('reboot','restore'):
            current,_,private=w.unpack(PUBLIC,phase,POL);self.assertEqual(original,current);self.assertIsNone(private)
            with self.assertRaises(ValueError):w.unpack(PUBLIC+FIRST,phase,POL)
        for raw,policy in [(PUBLIC,POL),(PUBLIC+FIRST,'f'*64),((PUBLIC+FIRST).replace(IDS[3],IDS[2]),POL),
                           (PUBLIC+FIRST.replace(b'5'*64,b'4'*64),POL),(PUBLIC+FIRST+b'\n',POL)]:
            with self.assertRaises(ValueError):w.unpack(raw,'install',policy)

    def test_diagnostics_are_finite_and_phase_and_role_scoped(self):
        for first in (True,False):
            a=w.observation_labels('member-a',first)
            self.assertEqual('original-otp-routed' in a,not first)
            self.assertEqual('otp-before-submit' in a,first)
            self.assertNotIn('await-home-body',w.observation_labels('member-b',first))
            self.assertNotIn('member-session',w.observation_labels('nonmember',first))
            self.assertNotIn('return-committed',w.observation_labels('anonymous',first))
            for role in (*w.ROLES,'anonymous'):
                for label in w.observation_labels(role,first):self.assertRegex(label,r'^[a-z0-9-]{1,40}$')
                self.assertNotIn('callback-301',w.observation_labels(role,first))
            self.assertFalse(w.observation_labels('other',first))

    def test_cannot_adopt_partial_phase_or_recreate_original_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'wikijs';root.mkdir(mode=0o700);site=w.record({'synthetic':True}); bound=w.sha(site);oracle='c'*64
            w.save(root.parent/'site-custody.json',site);w.save(root/'source-oracle',oracle.encode())
            for action in w.ACTIONS:w.save(root/(action+'.intent'),f'wiki-install-v1\n{action}\n'.encode())
            for r in w.ROLES:
                w.save(root/(r+'.replacement'),POL.encode());w.save(root/(r+'.totp'),b'A'*32)
            for p in w.PHASES:
                intent=w.record({'phase':p,'siteSha256':bound,'originalOracle':None if p=='install' else oracle});w.save(root/(p+'.intent.json'),intent)
                with self.assertRaises(FileNotFoundError):w.checks(root,p,bound)
                result=w.record({'phase':p,'intentSha256':w.sha(intent),'originalOracle':oracle,'checked':['neutral-home','two-original-authors','unlinked-search','verified-nonmember-admission-denied','anonymous-denied']})
                w.save(root/(p+'.result.json'),result);self.assertEqual(w.checks(root,p,bound),oracle)
                with self.assertRaises(FileExistsError):w.save(root/(p+'.result.json'),result)
            (root/'home.intent').unlink()
            with self.assertRaises(FileNotFoundError):w.checks(root,'restore',bound)

if __name__=='__main__':unittest.main()
