"""Exercise the *proposed* encoder in an isolated copy of public sources only.
No guest helpers run. In particular no account creation, legal consent, site or mount.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PROPOSALS = ROOT / 'qualification/coordination/browser-audit/proposals'


class ForgejoProposal(unittest.TestCase):
    def test_explicit_new_site_choice_and_parseable_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            for patch in ('forgejo-fresh-roster.patch','forgejo-v2-binding.patch'):
                diff = PROPOSALS / patch
                for line in diff.read_text().splitlines():
                    if line.startswith('--- a/'):
                        name = line[6:]; target = stage / name
                        target.parent.mkdir(parents=True,exist_ok=True); shutil.copyfile(ROOT/name,target)
                subprocess.run(['git','apply',str(diff)],cwd=stage,check=True)
            for sh in ('build-debian13.sh','guest/site-commission.sh','guest/site-render.sh','guest/owner-access.sh'):
                subprocess.run(['bash','-n',stage/'image'/sh],check=True)
            compiler = (stage/'compiler/compat/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt').read_text()
            block = compiler.split('if [ "${\'$\'}{P0_FORGEJO_ROSTER:-off}"',1)[1].split('""".trimIndent()',1)[0]
            shell = 'if [ "${P0_FORGEJO_ROSTER:-off}"' + block.replace("${'$'}",'$')
            subprocess.run(['sh','-n'],input=shell.encode(),check=True)
            self.assertIn('--admin=false --must-change-password=true',shell)
            self.assertLess(shell.index('.intent"'),shell.index('admin user create'))
            self.assertNotIn('owner.result',shell)
            note = stage/'note'; note.write_text('Synthetic plain text, not accepted.'); output=stage/'record'
            cmd=[sys.executable,'-B',stage/'image/commission-policy.py','--owner-login','labowner','--owner-email','labowner@p0.invalid','--planka-notice',note]
            for args,version in [([], 'V1'), (['--forgejo-roster'], 'V1-FORGEJO')]:
                subprocess.run(cmd + args + [output],check=True)
                self.assertTrue(output.read_text().startswith('P0-COMMISSION-'+version+'\n'))
                self.assertIn('qbittorrent=not-accepted\n',output.read_text()); output.unlink()
            bad=subprocess.run(cmd + ['--forgejo-roster','--private-owner-mail',output],capture_output=True)
            self.assertNotEqual(bad.returncode,0); self.assertFalse(output.exists())


if __name__ == '__main__': unittest.main()
