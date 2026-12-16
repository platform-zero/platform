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

    def test_private_leaf_refuses_unreviewed_or_changed_bytes_before_boot(self):
        reviewed='6d64414e26d280aef3f1dcdefea9c3c4fbfd8227c571def263a3888f15d0ec80'
        import disposable_vm as vm
        self.assertIn(reviewed, run.PRIVATE_SSO_IMAGES)
        self.assertNotIn(reviewed, vm.DIRECT_IMAGES)
        self.assertNotIn('640c9d0ab1c850ef0a113fe196c0b3992ef0bfa9c7130d3dac072ec6dcc06e1d',run.PRIVATE_SSO_IMAGES)
        self.assertNotIn('0ceaa7e1895e55b8b560b8e22c92eeaf0ed0a26b37976aa8c235ee2a741bdc1a',run.PRIVATE_SSO_IMAGES)
        with tempfile.TemporaryDirectory() as tmp:
            image=Path(tmp)/'image'; image.write_bytes(b'not a reviewed image')
            for mode,pin,message in [(0o600,reviewed,'reviewed read-only image'),
                                     (0o400,hashlib.sha256(image.read_bytes()).hexdigest(),'reviewed read-only image'),
                                     (0o400,reviewed,'does not match')]:
                image.chmod(mode)
                argv=['run.py','--rtc','--media-actors','--targeted-diagnostic','--case','seafile.share-revoke',
                      '--private-crl','unused','--sha256',pin,str(image),tmp]
                with patch.object(sys,'argv',argv), patch('sys.stderr') as err, patch.object(run,'fresh') as boot, \
                     patch.object(run,'verify_private_lan'), self.assertRaises(SystemExit):
                    run.main()
                boot.assert_not_called()
                self.assertIn(message,str(err.write.call_args_list))

    def test_private_receiver_uses_exact_leased_descriptor_and_separate_profiles(self):
        import os, signal
        import disposable_vm as vm
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp)/'image'
            image.write_bytes(b'synthetic SSO recipient')
            pin = hashlib.sha256(image.read_bytes()).hexdigest()
            original = signal.getsignal(signal.SIGIO)
            with patch.object(vm, 'PRIVATE_SSO_IMAGES', {pin}):
                with self.assertRaisesRegex(ValueError, 'unreviewed'), vm.direct_image(image,pin):pass
                with image.open('r+b'):
                    image.chmod(0o400)
                    with self.assertRaises(BlockingIOError), vm.reviewed_leaf_image(image,pin,profile='sso'):pass
                with self.assertRaisesRegex(ValueError,'changed'):
                    with vm.reviewed_leaf_image(image,pin,profile='sso') as fd:
                        replacement = Path(tmp)/'replacement'
                        replacement.write_bytes(b'unreviewed')
                        replacement.replace(image)
                        self.assertEqual(os.pread(fd,64,0),b'synthetic SSO recipient')
                self.assertEqual(signal.getsignal(signal.SIGIO),original)

    def test_private_receiver_cannot_be_activated_with_a_caller_pin(self):
        import shared_vm
        with patch.object(shared_vm,'vm_slot') as slot:
            for pin in [None,'0'*64]:
                with self.assertRaisesRegex(ValueError,'unreviewed private SSO'):
                    with shared_vm.fresh(Path('unused'),1,Path('.'),{},domain=True,crl='unused',private_pin=pin):
                        self.fail('unexpected boot')
            with self.assertRaisesRegex(ValueError,'outside private diagnostic'):
                with shared_vm.fresh(Path('unused'),1,Path('.'),{},private_pin=next(iter(run.PRIVATE_SSO_IMAGES))):
                    self.fail('unexpected boot')
            slot.assert_not_called()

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
