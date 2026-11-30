"""Apply all DoneTick proposals and exercise real dispatch / phase code. No site or product."""
from contextlib import contextmanager, nullcontext
import hashlib
import json
import runpy
import select
from types import SimpleNamespace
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
        for name in ('donetick-commission', 'donetick-browser-closure', 'donetick-v2-transport'):
            patch = HERE / 'proposals' / (name + '.patch')
            for rel in re.findall(r'^--- a/(\S+)$', patch.read_text(), re.M):
                src = ROOT / rel
                assert src.resolve().is_relative_to(ROOT) and src.is_file()
                dst = cls.copy / rel
                dst.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(src, dst)
            for opts in (['--check'], []):
                subprocess.run(['git', 'apply', *opts, str(patch)], cwd=cls.copy, check=True)
        suite = cls.copy / 'qualification'
        doc = json.loads((suite/'cases/manifest.json').read_bytes())
        cls.row, = (r for r in doc['cases'] if r['adapter']=='runners/donetick-browser.py')
        for rel in [cls.row['runner'], cls.row['adapter'], *cls.row['runnerFiles'], '../image/ovmf_test.py', '../image/cold-site.py']:
            if not (suite/rel).exists():
                (suite/rel).parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(ROOT/'qualification'/rel,suite/rel)

    def test_proposed_closure_changes_only_one_existing_web_row(self):
        name = 'qualification/cases/manifest.json'
        before = json.loads((ROOT / name).read_bytes())
        after = json.loads((self.copy / name).read_bytes())
        row, = (c for c in before['cases'] if c['adapter'] == 'runners/donetick-browser.py')
        added = self.row['runnerFiles'][len(row['runnerFiles']):]
        self.assertTrue({'runners/guest_donetick_case.py','runners/guest_donetick_driver.cjs','runners/guest_donetick_login.cjs','runners/guest_donetick_tasks.cjs'} <= set(added))
        row['runnerFiles'] += added
        self.assertEqual(after, before)

    def test_merged_v2_entry_is_held_before_paths_or_effects(self):
        suite=self.copy/'qualification'; gate=runpy.run_path(str(suite/self.row['runner']))
        sha=lambda b: hashlib.sha256(b).hexdigest()
        names=sorted({self.row['runner'],self.row['adapter'],*self.row['runnerFiles']})
        pins=''.join(f'{n}\t{sha((suite/n).read_bytes())}\n' for n in names)
        args=['--check-appliance-browser','donetick--workflow--web--browser',sha((suite/'cases/manifest.json').read_bytes()),sha(pins.encode()),
              'no-image','0'*64,'no-site','no-chromium','1'*64,'no-module','no-notice','--no-effects']
        with self.assertRaisesRegex(ValueError,'held: reviewed typed-denial'):
            gate['appliance_browser'](args)
        case=runpy.run_path(str(suite/'runners/appliance_keycloak_case.py'))
        for name,pin in case['HOST_CODE'].items(): self.assertEqual(pin,sha((self.copy/'image'/name).read_bytes()))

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
        for script in ('build-debian13.sh', 'guest/site-commission.sh', 'guest/site-render.sh', 'guest/owner-access.sh', 'tests/private-browser-transport.sh'):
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
        data=out.read_text();self.assertTrue(data.startswith('P0-COMMISSION-DONETICK1\n'))
        self.assertIn('donetick-visitor=edgevisitor\n', data)
        for wrong in (data.replace('DONETICK1','OTHER1'),data.replace('Synthetic notice.', 'wiki-nonmember=other\nSynthetic notice.')):
            out.write_text(wrong);self.assertNotEqual(self.validate(out).returncode,0)
        out.write_text(data)
        out.write_text(out.read_text().replace('=edgevisitor\n', '=testowner\n'))
        self.assertNotEqual(self.validate(out).returncode, 0)


    def test_merged_host_commands_drive_original_ui_and_read_only_phases(self):
        sys.path.insert(0,str(self.copy/'image'))
        try: tr=runpy.run_path(str(self.copy/'image/test-private-browser-transport.py'))
        finally: sys.path.pop(0)
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);module=root/'no-browser';module.mkdir();model=root/'synthetic-ui';notice=root/'notice';notice.write_text('Disposable synthetic notice.')
            args=SimpleNamespace(donetick=True,wikijs=False,account_ui_readback=False,searxng=False,private_owner_mail=False,
                                 run=root,planka_notice=notice,playwright_module=module,chromium_sha256='0'*64,accept_disposable_qbt_notice=False)
            fault=''
            @contextmanager
            def page_pipe(bind,cas):
                self.assertEqual(len(bind['origins']),3);self.assertEqual(len(cas),2)
                with subprocess.Popen(['node', HERE/'donetick_page_control.cjs',self.copy/'qualification/runners',model,fault],
                                      stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
                    def send(data):proc.stdin.write(json.dumps(data)+'\n');proc.stdin.flush()
                    def receive(_):
                        if not select.select([proc.stdout],[],[],5)[0]:raise ValueError('synthetic page stalled')
                        s=proc.stdout.readline()
                        if not s:raise ValueError('external page refused')
                        return json.loads(s)
                    try: yield SimpleNamespace(send=send,receive=receive);proc.stdin.close();self.assertEqual(proc.wait(timeout=5),0)
                    finally:
                        if proc.poll() is None:proc.kill()
            io=SimpleNamespace(browser=page_pipe,inbox=lambda *_:nullcontext('synthetic reader'),otp=lambda _: '012345',
                               link=lambda *_:'https://auth.p0.home.arpa/realms/p0v3/login-actions/action-token?client_id=p0v3-edge&key=a.b.c')
            def frame(phase,policy):
                def cert(s):return f'-----BEGIN CERTIFICATE-----\n{s}\n-----END CERTIFICATE-----\n'
                rows=['aa000000-0000-4000-8000-000000000001',policy,'f'*64,*[c*64 for c in '123'],
                      *[f'bb000000-0000-4000-8000-00000000000{i}' for i in range(4)]]
                raw='\n'.join(rows)+'\n'+cert('AAAA')+cert('BBBB')
                if phase=='install': raw+=''.join(f'{i:064x}\n' for i in range(12))+cert('CCCC')
                if fault=='subject': raw=raw.replace('bb000000-','cc000000-',1)
                return raw.encode()
            def phase(key):
                cmd=tr['runner_command'](args,root/'unused',key);self.assertEqual(cmd[3],tr['SEARCH_PHASE'][key]);w=runpy.run_path(cmd[2])
                return w['phase_body'](cmd[3],Path(cmd[4]),cmd[5],frame(cmd[3],cmd[5]),'f'*64,io)
            pin=phase('first-use');snapshot=model.read_bytes();self.assertEqual(phase('reboot'),pin)
            for fault in ('actor','write','subject'):
                # Each negative runs against a separate disposable copy. Never resume an uncertain attempt.
                args.run=root/fault;shutil.copytree(root/'donetick',args.run/'donetick');shutil.copyfile(root/'site-custody.json',args.run/'site-custody.json');(args.run/'site-custody.json').chmod(0o600)
                with self.assertRaises(ValueError):phase('restore')
                self.assertEqual(snapshot,model.read_bytes());self.assertFalse((args.run/'donetick/restore.result.json').exists())
                self.assertEqual((args.run/'donetick/restore.intent.json').exists(), fault!='subject')
            args.run=root;fault='';self.assertEqual(phase('restore'),pin);self.assertEqual(snapshot,model.read_bytes())
            with self.assertRaises(FileExistsError):phase('restore')


if __name__ == '__main__':
    unittest.main()
