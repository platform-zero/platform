"""Apply the Element proposal to two temporary public source copies; never launch the probe."""
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PATCH = ROOT / 'qualification/coordination/browser-audit/proposals/element-recovery.patch'
JAVA = Path('qualification/scripts/MatrixIdentityBrowserProbe.java')
PY = Path('qualification/runners/matrix_qualified.py')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ElementRecoveryProposal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix='element-offline-')
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        for path in (JAVA, PY):
            (cls.root / path).parent.mkdir(parents=True)
            shutil.copyfile(ROOT / path, cls.root / path)
        command = ['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i', str(PATCH)]
        for extra in (['--dry-run'], []):
            subprocess.run(command + extra, cwd=cls.root, check=True, capture_output=True)
        cls.java = (cls.root / JAVA).read_text()
        module = runpy.run_path(str(cls.root / PY))
        cls.decode = staticmethod(module['canonical_identity_state'])
        cls.commitments = staticmethod(module['role_commitments'])

    def setUp(self):
        self.users = {r: {'subject': r + '-sub', 'recoveryKey': r + ' dummy', 'enrolled': True}
                      for r in ('owner', 'reader')}
        self.source = {r + 'RecoveryKeySha256': sha((r + 'dummy').encode()) for r in self.users}

    def bind(self):
        raw = json.dumps({'users': self.users}).encode()
        self.source['credentialCustodySha256'] = sha(raw)
        return raw

    def test_original_role_commitments(self):
        self.assertEqual(self.commitments(self.users), self.source)
        self.assertEqual(self.decode(self.bind(), 'element', self.source)['users'], self.users)

    def test_role_swap_even_with_matching_state_hash(self):
        a, b = (self.users[r] for r in ('owner', 'reader'))
        a['recoveryKey'], b['recoveryKey'] = b['recoveryKey'], a['recoveryKey']
        with self.assertRaisesRegex(ValueError, 'role custody changed'):
            self.decode(self.bind(), 'element', self.source)

    def test_same_subject_or_same_key_not_two_roles(self):
        for field in ('subject', 'recoveryKey'):
            with self.subTest(field=field), patch.dict(self.users['reader'], {field: self.users['owner'][field]}):
                if field == 'recoveryKey':
                    self.source['readerRecoveryKeySha256'] = self.source['ownerRecoveryKeySha256']
                with self.assertRaisesRegex(ValueError, 'roles must be independent'):
                    self.decode(self.bind(), 'element', self.source)
                with self.assertRaisesRegex(ValueError, 'roles must be independent'):
                    self.commitments(self.users)  # Cannot publish this INSTALL custody either.

    def test_changed_source_bytes(self):
        raw = self.bind()
        with self.assertRaisesRegex(ValueError, 'protected Matrix recovery custody changed'):
            self.decode(raw + b' ', 'element', self.source)

    def test_recovery_only_call_sites(self):
        for role in ('owner', 'reader'):
            self.assertIn(f'qualifiedLogin(browser,"{role}",source!=null)', self.java)
        self.assertIn('Page fresh=qualifiedLogin(browser,"reader",true)', self.java)
        self.assertIn("oracle.update(role_commitments(persisted['users']))", (self.root / PY).read_text())
        self.assertIn("canonical_identity_state(private_file(context['originalIdentityStateFile']).read_bytes(), key[0], source)",
                      (self.root / PY).read_text())

    def test_patched_login_against_doubles(self):
        # Compile the actual patched login/issuer methods, not the rest of the probe (TLS,
        # token exchange, Playwright, sessions). Every UI/custody dependency is a local double.
        start = self.java.index('    static void submit(')
        end = self.java.index('    static JsonObject authorize(', start)
        login = self.java.index('    static void refuseKeySetup(')
        methods = self.java[start:end] + self.java[login:self.java.index('    static void resolved(', login)]
        fixture = (HERE / 'element_recovery_double.java.in').read_text()
        source = self.root / 'ElementRecoveryDouble.java'
        source.write_text(fixture.replace('    // PATCHED_LOGIN_METHODS', methods))
        subprocess.run(['java', str(source)], cwd=self.root, check=True, timeout=30)


if __name__ == '__main__':
    unittest.main()
