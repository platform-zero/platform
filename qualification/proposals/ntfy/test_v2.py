"""Exercise appliance_browser -> execute -> cycle -> selected command -> worker.
Only in the disposable copy. No VM, disk image, legal acceptance or case data.
Substitute external release inventory, capacity, boot, storage and wire/DOM I/O.
All emulator-side files live in the TemporaryDirectory and are destroyed.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib

from test_host import ExternalModel,packet,route,SID
import guest_ntfy_host as h

HERE=Path(__file__).resolve().parent; Q=HERE.parent; KEY='ntfy--workflow--web--browser'


# new_site formats the disk; the guest issues a separate application site-id.
FS_UUID='00000000-0000-4000-8000-000000000042'


class V2(unittest.TestCase):
    def test_v2(self):
        self.exercise_v2()

    def test_stopped_source_change_refuses_before_restore_boot(self):
        self.exercise_v2(changed_source=True)

    def exercise_v2(self, *, changed_source=False):
        os.umask(0o077)
        with tempfile.TemporaryDirectory(dir='/var/tmp',prefix='ntfy-source-') as tmp:
            d=Path(tmp);root=d/'case';pw=d/'node_modules/playwright';browser=d/'model';image=d/'inventory';notice=d/'policy'
            store=d/'external-recovery';store.mkdir(mode=0o700)
            image.write_bytes(b'not an image');image.chmod(0o400);browser.write_bytes(b'\x7fELF model');browser.chmod(0o700)
            for m in (pw,pw.parent/'playwright-core'):m.mkdir(parents=True);(m/'package.json').write_text('{}')
            # Explicit non-consent. This record cannot commission the full graph;
            # no system under test may rewrite it or interpret it as acceptance.
            notice.write_bytes(b'P0-COMMISSION-NTFY1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nntfy-subscriber=ntfyreader\nntfy-visitor=ntfyvisitor\nSource control only.\n')
            manifest=(Q/'cases/manifest.json').read_bytes();doc=json.loads(manifest);row=next(r for r in doc['cases'] if r['serviceId']=='ntfy' and r['variant']=='BROWSER')
            files=sorted({row['runner'],row['adapter'],*row['runnerFiles']});pins=h.sha(''.join(f'{n}\t{h.sha((Q/n).read_bytes())}\n' for n in files).encode())
            real=runpy.run_path;entry=real(str(Q/'scripts/qualified-runner.py'))['appliance_browser'];ap=real(str(HERE/'appliance_keycloak_case.py'))
            imagepin=h.sha(image.read_bytes());brpin=h.sha(browser.read_bytes());args=[KEY,h.sha(manifest),pins,str(image),imagepin,str(root),str(browser),brpin,str(pw),str(notice)]
            # Without the real independent pin neither mode may examine even
            # the metadata of these placeholder inputs. Verify the exact gate,
            # not an unrelated ValueError from media parsing or the CLI shape.
            self.assertEqual(ap['execute'].__globals__['NTFY_REVIEWED_ROUTES'],{})
            protected={image,root,browser,pw,notice,store}
            def guarded_io(method):
                def check(path,*a,**kw):
                    if path in protected or any(path.is_relative_to(p) for p in (root,store)):
                        self.fail('held candidate or custody touched')
                    return method(path,*a,**kw)
                return check
            for mode,choice in (('--check-appliance-browser','--no-effects'),
                                ('--execute-appliance-browser','--use-original-ntfy1-policy')):
                err=io.StringIO()
                with patch.object(Path,'open',guarded_io(Path.open)), patch.object(Path,'stat',guarded_io(Path.stat)), \
                     contextlib.redirect_stderr(err), self.assertRaisesRegex(ValueError,'^Appliance browser case refused$'):
                    entry([mode,*args,choice])
                self.assertEqual(err.getvalue(),'Appliance browser admission refused: independent NTFY1 image and route admission required.\n')
                self.assertFalse(root.exists());self.assertFalse(list(store.iterdir()))
            calls=[];ext=ExternalModel()
            def load(path,*a,**kw):
                module=real(path,*a,**kw);name=Path(path).name
                if name=='appliance_keycloak_case.py':
                    module['execute'].__globals__.update(NTFY_REVIEWED_ROUTES={imagepin:route}, PW_TREE=ap['playwright_tree'](pw)) # control-only inventory
                if name=='cold-site.py':module['check_site']=lambda fd:self.assertEqual(os.pread(fd,16,0),b'synthetic volume') # not a real ext4 envelope
                if name=='test-private-browser-transport.py':
                    glob=module['cycle'].__globals__
                    def boot(args,image,browser,phase_dir,disk,uuid,commission,command,*,phase,custody_root,policy_sha):
                        self.assertEqual(uuid,FS_UUID);self.assertNotEqual(uuid,SID)
                        self.assertEqual(commission,(d/'held-original').read_bytes() if phase=='first-use' else None)
                        self.assertEqual(disk.name,'restored.raw' if phase=='restore' else 'site.raw');self.assertEqual(command[:3],['/usr/bin/python3','-IB',str(HERE/'guest_ntfy_host.py')]);self.assertEqual(command[5:7],[policy_sha,route]);self.assertEqual(command[9:],[str(pw),str(browser),brpin]);calls.append(phase)
                        p=packet(command[3],Path(command[4]));self.assertEqual(p['policy'],policy_sha)
                        wire=SimpleNamespace(buffer=io.BytesIO(zlib.compress(h.raw(p))))
                        with patch.object(h,'External',return_value=ext),patch.object(h.sys,'argv',command[2:]),patch.object(h.sys,'stdin',wire):h.main()
                    def copy_disk(w,s,seconds,*,recovery):
                        location,bind=recovery
                        self.assertEqual(location,store)
                        self.assertEqual(bind,json.loads((root/'vm/recovery-binding.json').read_bytes()))
                        self.assertEqual(bind['siteUuid'],FS_UUID)
                        self.assertTrue((store/FS_UUID/'identity.agekey').is_file())
                        restored=w/'restored.raw';shutil.copyfile(s,restored)
                        cut=glob['file_identity'](s),glob['digest'](s)
                        if changed_source:
                            # Model an out-of-band change after the copy's final
                            # check, but before the lifecycle takes its fence.
                            st=s.stat();os.utime(s,ns=(st.st_atime_ns,st.st_mtime_ns+1_000_000_000))
                            self.assertNotEqual(glob['file_identity'](s),cut[0])
                        return (restored,*cut)
                    glob['run_phase']=boot;glob['cold_copy']=copy_disk
                    def immutable_policy(selected, scratch):
                        self.assertEqual(selected,image)
                        self.assertIn(scratch,(d,root))
                        return h.sha(b'owner-email\nowner-login\n')
                    glob['owner_only_site_policy']=immutable_policy  # synthetic release envelope only
                    glob['standalone_image']=lambda _:None  # synthetic release inventory
                    def new_disk(work, size):
                        disk=work/'site.raw';disk.write_bytes(b'synthetic volume');return disk,FS_UUID
                    glob['new_site']=new_disk
                    def cycle(args, image, browser, work, disk, site, original, *, case):
                        # No phase handoff, including recovery, can re-open the external policy file.
                        notice.rename(d/'held-original')
                        module['cycle'](args,image,browser,work,disk,site,original,case=case)
                    glob['cycle']=cycle
                return module
            with patch.object(runpy,'run_path',load),patch.object(shutil,'disk_usage',return_value=SimpleNamespace(free=1<<40)),contextlib.redirect_stdout(io.StringIO()):
                with patch.dict(os.environ,{'P0_SITE_RECOVERY_STORE':''}),self.assertRaisesRegex(Exception,'configure an independent'):
                    entry(['--execute-appliance-browser',*args,'--use-original-ntfy1-policy'])
                self.assertFalse(root.exists());self.assertFalse(list(store.iterdir()))
                with patch.dict(os.environ,{'P0_SITE_RECOVERY_STORE':str(store)}):
                    command=['--execute-appliance-browser',*args,'--use-original-ntfy1-policy']
                    if changed_source:
                        with self.assertRaisesRegex(Exception,'ntfy stopped source changed before restore boot'):
                            entry(command)
                    else:entry(command)
            if changed_source:
                self.assertEqual(calls,['first-use','reboot'])
                self.assertEqual(json.loads(h.read(root/'stopped.json'))['phase'],'restore')
                for f in ('restore-result.json','vm/restore/verified.json','vm/ntfy/restore.intent'):
                    self.assertFalse((root/f).exists())
                return
            binding_pin=h.sha(h.read(root/'recovery-binding.json'))
            for name in ('first-use','reboot','restore'):
                self.assertEqual(json.loads(h.read(root/(name+'-intent.json')))['recoveryBindingSha256'],binding_pin)
            self.assertEqual(len(list(store.iterdir())),1)
            self.assertEqual(calls,['first-use','reboot','restore']);i=json.loads(h.read(root/'install-result.json'));r=json.loads(h.read(root/'restore-result.json'))
            self.assertEqual(i['originalNtfyOracleSha256'],r['originalNtfyOracleSha256']);self.assertEqual(r['sourceInstallSha256'],h.sha(h.read(root/'install-result.json')))
            self.assertEqual((d/'held-original').read_bytes().splitlines()[3],b'qbittorrent=not-accepted')
            # Check the separate index against the actual composed case/worker
            # schemas. The index does not receive any disk, key or policy path.
            index=real(str(Q/'scripts/index-owner-appliance-receipts.py'))['index']
            opened=os.open
            def receipts_only(path,*a,**kw):
                self.assertTrue(Path(path).is_relative_to(root))
                self.assertFalse(Path(path).name.endswith(('.custody','.qcow2','.raw','.age','.agekey')))
                self.assertIn(Path(path).suffix,('.json','.intent','.issuer','.result'))
                return opened(path,*a,**kw)
            with patch.object(os,'open',receipts_only):
                review=index(root,imagepin)
            self.assertEqual(review['kind'],'receipt-index-only')
            self.assertEqual(review['originalNtfyOracleSha256'],i['originalNtfyOracleSha256'])
            self.assertTrue(review['independentDiskAndImageReviewRequired'])
            self.assertNotIn('Private handover notice',json.dumps(review))
            # Even if BOTH copies of the recovery binding name the guest's app ID,
            # they no longer match the original pre-boot binding pinned by the phase.
            bindings=[root/'recovery-binding.json',root/'vm/recovery-binding.json']
            saved_bindings=[h.read(p) for p in bindings]
            try:
                for p,b in zip(bindings,saved_bindings):p.write_bytes(h.raw(dict(json.loads(b),siteUuid=SID)))
                with self.assertRaisesRegex(ValueError,'unlinked phase'):index(root,imagepin)
            finally:
                for p,b in zip(bindings,saved_bindings):p.write_bytes(b)
            for name,k,v,reason in (
                ('vm/site-custody.json','site',FS_UUID,'foreign ntfy source event'),
                ('vm/ntfy/reader/source-oracle.json','siteId',FS_UUID,'foreign ntfy source event'),
                ('vm/ntfy/reader/ntfy-publish.intent','bodySha256','f'*64,'ntfy publication differs'),
                ('vm/ntfy/reboot.result','outer','f'*64,'ntfy witness differs'),
                ('vm/ntfy/reader/restore.witness.json','observedOracleSha256','f'*64,'ntfy witness differs'),
                ('vm/restore/verified.json','originalNtfyOracle','f'*64,'ntfy oracle link differs'),
                ('vm/restore/verified.json','policyInjected',True,'missing phase checks'),
                ('restore-result.json','sourceInstallSha256','f'*64,'missing linked restore checks'),
            ):
                record=root/name; saved=h.read(record)
                try:
                    record.write_bytes(h.raw(json.loads(saved)|{k:v}))
                    with self.assertRaisesRegex(ValueError,reason):index(root,imagepin)
                finally:record.write_bytes(saved)
            for phase,reason in (('install','ntfy install issuer roster differs'),
                                 ('restore','ntfy original issuer custody differs')):
                records=root/'vm/ntfy'; actor=records/(phase+'-subscriber.issuer'); lane=records/(phase+'.result')
                saved={p:h.read(p) for p in (actor,lane)}
                try:
                    proof=json.loads(saved[actor]);proof[4]='f'*64
                    actor.write_bytes(h.raw(proof))
                    with self.assertRaisesRegex(ValueError,'ntfy issuer receipt differs'):index(root,imagepin)
                    row=json.loads(saved[lane]);row['issuer']['subscriber']=h.sha(h.read(actor));lane.write_bytes(h.raw(row))
                    with self.assertRaisesRegex(ValueError,reason):index(root,imagepin)
                finally:
                    for p,b in saved.items():p.write_bytes(b)
            self.assertEqual(index(root,imagepin),review)


if __name__=='__main__':unittest.main()
