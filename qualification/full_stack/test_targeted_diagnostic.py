"""The optional diagnostic dispatches the original action signature, without a pair receipt."""
from contextlib import contextmanager
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from unittest import TestCase
from unittest.mock import patch

from catalog import required_cases
from pair import CaseFailure

spec = importlib.util.spec_from_file_location('targeted_entrypoint', Path(__file__).with_name('run.py'))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)


class TargetedTests(TestCase):
    def test_selected_web_only_has_no_unselected_handoffs_or_phone_preflight(self):
        cases=required_cases(True)
        seen=[]
        class Site:
            site_id='786a3b2e-3760-4a2d-b43f-2b407a852432'
            def advance(self,index,start):
                seen.append((cases[index],start))
        @contextmanager
        def fresh(image, number, **opts):
            self.assertEqual(opts['suites'],{('onlyoffice','web'):'onlyoffice-sso',('seafile','web'):'seafile-sso'})
            yield Site()
        def action(site,case,scratch,apk_dir):
            self.assertIsNone(apk_dir)
            seen.append((case,True))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); image=root/'image'; image.write_bytes(b'test image')
            pin=hashlib.sha256(image.read_bytes()).hexdigest()
            argv=['run.py','--rtc','--media-actors','--targeted-diagnostic','--case','seafile.share-revoke',
                  '--case','onlyoffice.coedit','--sha256',pin,str(image),tmp]
            with patch.object(sys,'argv',argv),patch.multiple(run, fresh=fresh,action=action,verify_private_lan=lambda:None,
                     check_stock_inputs=lambda *_:self.fail('no APK expected'),run_pair=lambda *_:self.fail('no pair expected')):
                self.assertTrue(run.main())
            result=json.loads((root/'diagnostic.json').read_bytes())
            self.assertFalse((root/'evidence').exists())
        self.assertEqual(result['behaviors'],['onlyoffice.coedit','seafile.share-revoke'])
        self.assertEqual([c for c,_ in seen],list(cases))
        self.assertEqual([c for c,start in seen if start],[('onlyoffice','web'),('seafile','web')])
        self.assertEqual(result['tier'],'targeted-diagnostic-only')

    def test_idle_probe_is_explicit_and_a_changed_runner_cannot_report_success(self):
        calls=[]
        class Site:
            site_id='1643cb7e-4eca-4aed-800c-1acd819dbc30'
            def advance(self,*args):pass
        @contextmanager
        def fresh(image,number,**opts):
            self.assertEqual(opts['suites'],{('keycloak','web'):'prometheus'})
            yield Site()
        def action(site,case,**kwargs):
            calls.append((case,kwargs['idle_login']))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);image=root/'image';image.write_bytes(b'fixture')
            argv=['run.py','--targeted-diagnostic','--rtc','--media-actors','--case','keycloak.return-after-idle',
                  '--sha256',hashlib.sha256(image.read_bytes()).hexdigest(),str(image),tmp]
            import sys as _sys
            _sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'journey_core'))
            try:
                with patch.object(sys,'argv',argv),patch.multiple(run,fresh=fresh,action=action,verify_private_lan=lambda:None), \
                     patch('plan.runner_digest',side_effect=['a'*64,'b'*64]),self.assertRaisesRegex(RuntimeError,'runner changed'):
                    run.main()
            finally:
                _sys.path.pop(0)
            self.assertEqual(calls,[(('keycloak','web'),True)])
            self.assertFalse((root/'diagnostic.json').exists())
            self.assertFalse((root/'evidence').exists())

    def test_full_inventory_on_one_install_is_never_a_pair(self):
        cases=required_cases(True)
        seen=[]
        class Site:
            site_id='1643cb7e-4eca-4aed-800c-1acd819dbc30'
        @contextmanager
        def fresh(image,number,**opts):
            self.assertEqual(number,1)
            self.assertEqual(tuple(opts['suites']),cases)
            yield Site()
        def action(site,case,**kwargs):
            seen.append(case)
            if case==cases[1]:raise CaseFailure('client-exit')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);image=root/'image';image.write_bytes(b'fixture')
            argv=['run.py','--targeted-diagnostic','--rtc','--media-actors','--all-cases',
                  '--sha256',hashlib.sha256(image.read_bytes()).hexdigest(),str(image),tmp,tmp]
            with patch.object(sys,'argv',argv),patch.multiple(run,fresh=fresh,action=action,verify_private_lan=lambda:None,
                    rtc_python_ready=lambda:True,check_stock_inputs=lambda root,apps:self.assertEqual(len(apps),6),
                    run_pair=lambda *_:self.fail('must not qualify')):
                self.assertFalse(run.main())
            result=json.loads((root/'diagnostic.json').read_bytes())
            self.assertEqual(tuple(seen),cases)
            self.assertEqual(result['cases'][1]['status'],'failed')
            self.assertEqual(result['selection'],'all-cases')
            self.assertFalse((root/'evidence').exists())

    def test_reject_bad_selection_before_issuing_a_fixture(self):
        for options in (['--ordinary-hairpin'],['--ordinary-hairpin','--targeted-diagnostic','--all-cases'],
                        ['--ordinary-hairpin','--targeted-diagnostic','--all-cases','--public-domain','10.0.0.2','192.0.2.1','10.0.0.1','--public-crl','file'],
                        ['--screenshots'],['--targeted-diagnostic','--screenshots'],
                        ['--targeted-diagnostic','--case','keycloak.return-after-idle','--screenshots'],
                        ['--all-cases'],['--all-cases','--targeted-diagnostic','--case','seafile.share-revoke'],
                        ['--case','seafile.share-revoke'],
                        ['--targeted-diagnostic','--case','donetick.phone-complete'],
                        ['--targeted-diagnostic','--case','keycloak.return-after-idle','--case','keycloak.return-to-consumer'],
                        ['--targeted-diagnostic','--case','onlyoffice.coedit','--case','onlyoffice.coedit'],
                        ['--targeted-diagnostic','--boot-only','--case','prometheus.query-window']):
            with patch.object(sys,'argv',['run.py','--rtc','--media-actors',*options,'--sha256','0'*64,'image','scratch']), \
                 patch('sys.stderr'),patch.object(run,'fresh') as boot, self.assertRaises(SystemExit):
                try:run.main()
                finally:boot.assert_not_called()

    def test_dispatch_is_bound_and_diagnostic_is_not_a_full_pair(self):
        seen = []
        cases = required_cases(True)
        class Site:
            site_id = '786a3b2e-3760-4a2d-b43f-2b407a852432'
            def advance(self, index, start):
                seen.append((cases[index], start))
        @contextmanager
        def fresh(image, number, **opts):
            self.assertTrue(opts['media'] and opts['rtc'] and opts['terminal'])
            yield Site()
        def action(site, case, scratch, apk_dir):
            self.assertEqual(scratch, root)
            self.assertEqual(apk_dir, root)
            seen.append((case, True))
            if case == ('homeassistant','web'):
                raise CaseFailure('fixture-handoff','ha-image-format')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            image = root/'image'; image.write_bytes(b'test image')
            pin = hashlib.sha256(image.read_bytes()).hexdigest()
            with patch.object(sys,'argv',['run.py','--rtc','--media-actors','--targeted-diagnostic','--sha256',pin,str(image),temp,temp]), \
                 patch.multiple(run, fresh=fresh, action=action, verify_private_lan=lambda: None,
                                rtc_python_ready=lambda: True, check_stock_inputs=lambda _:None):
                self.assertFalse(run.main())
            result = json.loads((root/'diagnostic.json').read_bytes())
            self.assertFalse((root/'evidence').exists())
        self.assertEqual([case for case,_ in seen], list(cases))
        selected = [case for case,start in seen if start]
        self.assertEqual(selected,list(cases[:cases.index(('homeassistant','stock-android'))+1]))
        self.assertEqual([tuple(row[k] for k in ('journey','client')) for row in result['cases']],selected)
        self.assertEqual(result['tier'],'targeted-diagnostic-only')
        failed, = [row for row in result['cases'] if row['status']=='failed']
        self.assertEqual(failed['step'],'ha-image-format')
