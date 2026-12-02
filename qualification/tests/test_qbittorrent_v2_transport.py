"""Offline dispatch controls; no consent, actor, listener, QEMU or site."""
import asyncio
from contextlib import contextmanager
import importlib.util
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

IMAGE = Path(__file__).resolve().parents[2]/'image'
sys.path.insert(0,str(IMAGE))
try:
    spec=importlib.util.spec_from_file_location('qbt_test_transport',IMAGE/'test-private-browser-transport.py')
    tr=importlib.util.module_from_spec(spec); spec.loader.exec_module(tr)
finally:
    sys.path.pop(0)


class Dispatch(unittest.TestCase):
    def test_qbt_namespace_refuses_mixed_modes_and_wrong_phase_before_effects(self):
        browser=Path('/fixture/chromium'); root=Path('/fixture/vm')
        cmd=['/usr/bin/python3','-IB',str(tr.RUNNER),'--fixture',str(tr.FIXTURE_ALIAS),'--phase','first-use',
             '--chromium',str(browser),'--chromium-sha256','c'*64,'--playwright-module','/fixture/pw',tr.ACCOUNT_UI]
        app=tr.qbt_ui_command(root,'first-use',browser,cmd)
        self.assertEqual(app[2],str(tr.RUNNER.with_name('qbittorrent_guest_ui.py')))
        self.assertEqual(app[-1],tr.RUNNER_SHA256)
        with patch.object(tr,'namespace_setup',side_effect=AssertionError('namespace forbidden')):
            for phase,delivery,args,extra in (('first-use',False,cmd,{}),('first-use',True,cmd,{'searxng':True}),
               ('reboot',False,cmd,{}),('first-use',True,[*cmd[:-1],'--foreign'],{})):
                with self.assertRaises(tr.TransportError):
                    asyncio.run(tr.isolated(root,'net',browser,1,1,args,custody_root=root,phase=phase,
                                            qbittorrent=True,owner_delivery=delivery,**extra))
        with patch.object(tr.os,'getuid',return_value=1000), patch.object(tr,'new_site',side_effect=AssertionError('allocation forbidden')):
            with self.assertRaisesRegex(tr.TransportError,'live admission held'):
                tr.launch(SimpleNamespace(qbittorrent=True),cmd)

    def test_observer_requires_native_protocol_before_private_browser_relay(self):
        source=tr.GUEST.read_text()
        self.assertIn('[[ $6 != qbittorrent ]] || app_host=qbittorrent.p0.home.arpa',source)
        self.assertIn('grep -Fxq qbt-private-peer /usr/share/p0/site-policy.list',source)
        guard=source.index("'20835271402963e5fc919f06af938f5a817121df4e0a5db6dbe24d3e405cfb6d  -'")
        actor=source.index('timeout -k 2 "$5" /usr/bin/python3 -IB "$qbt_actor"')
        self.assertLess(guard,actor)
        self.assertLess(actor,source.index('mark relay\n/usr/bin/perl'))

    def test_cycle_orders_actor_shutdown_cut_and_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); vm=root/'vm'; vm.mkdir()
            media=root/'immutable-model'; media.write_bytes(b'model medium')
            source=vm/'site.raw'; source.write_bytes(b'model original')
            restored=vm/'restored-model'; restored.write_bytes(source.read_bytes())
            tr.private_file(vm/'site-custody.json',b'model custody')
            policy=b'opaque source-order control, not a commissioning record'; pin=tr.sha(policy)
            case=SimpleNamespace(root=root,image_sha=tr.digest(media),binding={'case':tr.QBT_CASE,
                                 'privateOwnerDelivery':True,'policySha256':pin})
            bound={'siteUuid':'synthetic-id','recipient':'synthetic-recipient'}
            provisioned=(root/'separate-model-store',bound)
            tr.private_file(vm/'recovery-binding.json',tr.record(bound))
            args=SimpleNamespace(qbittorrent=True,account_ui_readback=True,private_owner_mail=True,cold_seconds=1,
                                 site_recovery=provisioned)
            events=[]; held=False
            case.begin=lambda phase:events.append(('intent',phase))
            case.completed=lambda phase,*_,**kw:events.append(('receipt',phase))
            @contextmanager
            def restore(c,s,w,seconds,copy):
                nonlocal held
                self.assertEqual((c,s,w,seconds),(case,source,vm,1))
                events.append(('cut','restore'))
                copied=copy(w,s,seconds,expected_cut=(tr.file_identity(s),tr.digest(s)))
                held=True
                try:yield copied
                finally:held=False; events.append(('fence-exit','restore'))
            def boot(_args,_media,_browser,_directory,disk,_uuid,commission,_command,*,phase,custody_root,policy_sha,qbt_case):
                self.assertEqual((qbt_case,custody_root,policy_sha),(case,vm,pin))
                self.assertEqual((disk,held),(restored,True) if phase=='restore' else (source,False))
                self.assertEqual(commission,policy if phase=='first-use' else None)
                events.extend((('actor',phase),('shutdown/fsck',phase)))
            def close(c,phase,s,cold):
                self.assertEqual((c,s,held),(case,source,False))
                self.assertEqual(cold,tr.digest(source) if phase=='restore' else None)
                events.append(('close',phase)); return 'a'*64
            def copy(work,disk,seconds,*,expected_cut,recovery):
                self.assertEqual((work,disk,seconds,recovery),(vm,source,1,provisioned))
                self.assertEqual(expected_cut,(tr.file_identity(source),tr.digest(source)))
                events.append(('copy','restore'))
                return restored,*expected_cut
            broker=dict(policy_record=lambda raw:raw,restore_source=restore,close_phase=close)
            with patch.multiple(tr,qbt_broker=lambda:broker,run_phase=boot,cold_copy=copy,runner_command=lambda *_:['model'],
                                checked_witness=lambda *_,**kw:None,fixture_fingerprints=lambda w,phases:tuple(phases),
                                checked_delivery=lambda _: 'b'*64):
                tr.cycle(args,media,Path('/unused'),vm,source,'model-uuid',policy,case=case)
            self.assertEqual(events,[('intent','first-use'),('actor','first-use'),('shutdown/fsck','first-use'),
                ('close','first-use'),('receipt','first-use'),('intent','reboot'),('actor','reboot'),('shutdown/fsck','reboot'),
                ('close','reboot'),('receipt','reboot'),('intent','restore'),('cut','restore'),('copy','restore'),('actor','restore'),
                ('shutdown/fsck','restore'),('fence-exit','restore'),('close','restore'),('receipt','restore')])

    def test_unaccepted_qbt_profile_is_not_a_live_record(self):
        broker=tr.qbt_broker()
        with self.assertRaises(ValueError):
            broker['policy_record'](b'P0-COMMISSION-QBITTORRENT1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
              b'qbittorrent=not-accepted\nowner-mail=private-delivery\nqbt-fixture=temporary-private-original-v1\nOffline only.\n')
