"""Apply the two DoneTick proposals to temporary source copies. No site or product."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


class ProposalControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.copy = Path(temp.name)
        for name in ('donetick-commission', 'donetick-browser-closure'):
            patch = HERE / 'proposals' / (name + '.patch')
            for rel in re.findall(r'^--- a/(\S+)$', patch.read_text(), re.M):
                src = ROOT / rel
                assert src.resolve().is_relative_to(ROOT) and src.is_file()
                dst = cls.copy / rel
                dst.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(src, dst)
            for opts in (['--check'], []):
                subprocess.run(['git', 'apply', *opts, str(patch)], cwd=cls.copy, check=True)

    def test_proposed_closure_changes_only_one_existing_web_row(self):
        name = 'qualification/cases/manifest.json'
        before = json.loads((ROOT / name).read_bytes())
        after = json.loads((self.copy / name).read_bytes())
        row, = (c for c in before['cases'] if c['adapter'] == 'runners/donetick-browser.py')
        row['runnerFiles'] += ['runners/guest_multi_origin.cjs', 'runners/guest_donetick_tasks.cjs']
        self.assertEqual(after, before)

    def test_exact_alternate_selector_and_no_mixed_grants(self):
        source = (self.copy / 'image/guest/site-render.sh').read_text()
        case = 'case $wiki_choice:$files_choice:$dt_choice in' + source.split(
            'case $wiki_choice:$files_choice:$dt_choice in', 1)[1].split('esac', 1)[0] + 'esac'
        def select(wiki, files, dt):
            return subprocess.run(['bash', '-ceu', 'bundle=/public; alternate_names=(); die(){ exit 1; }; '
                                   'wiki_choice=$1; files_choice=$2; dt_choice=$3;\n' + case +
                                   '\nprintf "%s\\n" "$alternate" "${alternate_names[@]}"',
                                   'selector', wiki, files, dt], capture_output=True, text=True)
        self.assertEqual(select('off', 'off', 'off').stdout.splitlines(), ['/public/site-mail-templates'])
        self.assertEqual(select('off', 'off', 'enrolled').stdout.splitlines(), [
            '/public/site-donetick-templates', 'caddy.json', 'donetick-actor-enroll.env',
            'donetick-app-nonmember-signup.json'])
        self.assertNotEqual(select('enrolled', 'off', 'enrolled').returncode, 0)
        self.assertNotEqual(select('off', 'enrolled', 'enrolled').returncode, 0)

    def test_shell_syntax_only_including_initializer(self):
        for script in ('build-debian13.sh', 'guest/site-commission.sh', 'guest/site-render.sh', 'guest/owner-access.sh'):
            subprocess.run(['bash', '-n', self.copy / 'image' / script], check=True)
        source = (self.copy / 'src/main/kotlin/net/datamancy/platform/DonetickRuntime.kt').read_text()
        body = source.split('fun guestActorEnrollmentSource(): String = """\n')[1].split('""".trimIndent()')[0]
        subprocess.run(['sh', '-n'], text=True, input=textwrap.dedent(body).replace("${'$'}", '$'), check=True)

    def policy(self, *args, ok=True):
        output = self.copy / 'public-record'
        output.unlink(missing_ok=True)
        notice = self.copy / 'notice'
        notice.write_text('Synthetic notice.\n')
        p = subprocess.run([sys.executable, '-B', self.copy / 'image/commission-policy.py', '--owner-login', 'testowner',
                            '--owner-email', 'testowner@p0.invalid', '--planka-notice', notice,
                            *args, output], capture_output=True)
        self.assertEqual(p.returncode == 0, ok)
        self.assertEqual(output.exists(), ok)
        return output

    def validate(self, public_record):
        # Only the canonical parser function. Never invoke enroll or use a site root.
        helper = (self.copy / 'image/guest/site-commission.sh').read_text()
        fn = helper.split('declare -A people\n', 1)[1].split('\nhas_site_history()', 1)[0]
        return subprocess.run(['bash', '-ceu', 'declare -A people; fail(){ exit 1; };\n' + fn +
                               '\nvalidate "$1"; printf "%s:%s" "$donetick_roster" "$legal"',
                               'parser', public_record], capture_output=True, text=True)

    def test_opt_in_is_fresh_distinct_and_not_consent(self):
        args = ['--donetick-roster', 'taskmember', 'taskneighbor', 'edgevisitor']
        self.assertEqual(self.validate(self.policy()).stdout, 'off:false')
        self.policy(*args, ok=False)  # lacks private verification delivery
        self.policy('--private-owner-mail', '--donetick-roster', 'taskmember', 'taskmember', 'edgevisitor', ok=False)
        out = self.policy('--private-owner-mail', *args)
        parsed = self.validate(out)
        self.assertEqual((parsed.returncode, parsed.stdout), (0, 'enrolled:false'))
        self.assertIn('donetick-visitor=edgevisitor\n', out.read_text())
        out.write_text(out.read_text().replace('=edgevisitor\n', '=testowner\n'))
        self.assertNotEqual(self.validate(out).returncode, 0)


if __name__ == '__main__':
    unittest.main()
