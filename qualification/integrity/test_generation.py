"""Real ext4, qcow2 and SIGKILL at cold publication boundaries; no VM required."""
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

import generation as g
from rehearse import CheckCopies, VerifiedCopy, original


class GenerationTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.base = Path(d.name)
        self.store = self.base/'cuts'
        g.initialize(self.store)
        self.releases = {}
        self.disks = {}
        for role, label in g.LABELS.items():
            p = g.paths(self.base, role)
            sp.run(['qemu-img','create','-q','-f','qcow2',p.image,'16M'], check=True)
            with p.disk.open('xb') as disk:
                os.fchmod(disk.fileno(), 0o600)
                disk.truncate(16 << 20)
            sp.run(['/usr/sbin/mke2fs','-q','-F','-t','ext4','-L',label,p.disk],check=True)
            self.releases[role] = p.image, g.digest(p.image)
            self.disks[role] = p.disk, g.digest(p.disk)

    def publish(self, expected=None, trial=lambda _: True, **kw):
        return g.publish(self.store, expected, self.releases, trial,
                         install=None if expected else self.disks, **kw)

    def crash(self, old, stage):
        def checkpoint(point):
            if stage == point:
                os.kill(os.getpid(), signal.SIGKILL)
        pid = os.fork()
        if not pid:
            try:
                self.publish(old, checkpoint=checkpoint)
            finally:
                os._exit(2)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid,0)[1]), -signal.SIGKILL)
        return g.selected(self.store)

    def paired_folder(self, *, unknown=False):
        run = self.base/'run'
        run.mkdir(mode=0o700)
        seed = self.base/'seed'
        for name in ['jellyfin-config/data/jellyfin.db'] + (['notelab/.ipython/profile_default/history.sqlite'] if unknown else []):
            file = seed/'volumes'/name
            file.parent.mkdir(parents=True)
            file.write_bytes(b'SQLite format 3\0' + bytes(4096))
        with (run/'services.raw').open('xb') as f:
            os.fchmod(f.fileno(), 0o600)
            f.truncate(16 << 20)
        sp.run(['/usr/sbin/mke2fs','-q','-t','ext4','-F','-L','P0SITE','-d',seed,run/'services.raw'], check=True)
        self.disks['workplace'][0].rename(run/'work.raw')
        plan = g.paired_plan('a'*64)
        plan['planSha256'] = hashlib.sha256(g.canonical(plan).rstrip()).hexdigest()
        attempt = dict(control='integrated-native', images={r:p for r,(_,p) in self.releases.items()}, plan=plan)
        g.durable(run/'attempt.json', json.dumps(attempt, indent=2).encode())
        g.durable(run/'donetick.sha256', b'7'*64)
        return run

    def test_valid_hash_of_partial_or_substituted_workplace_plan_is_not_a_pair(self):
        folder = self.paired_folder()
        path = folder/'attempt.json'
        original = path.read_bytes()
        for change in ('missing', 'duplicated', 'substituted', 'authorization', 'old-schema', 'scoped', 'extra'):
            attempt = json.loads(original)
            plan = attempt['plan']
            del plan['planSha256']
            if change == 'missing':plan['selected'].pop()
            if change == 'duplicated':plan['selected'][-1] = plan['selected'][0]
            if change == 'substituted':plan['selected'][0]['id'] = 'other.unrelated'
            if change == 'authorization':plan['selected'][0]['requires'].remove('authorization')
            if change == 'old-schema':plan['schema'] = 1
            if change == 'scoped':plan['scopedControls']['planka'] = 'other'
            if change == 'extra':plan['other'] = True
            plan['planSha256'] = hashlib.sha256(g.canonical(plan).rstrip()).hexdigest()
            path.write_bytes(json.dumps(attempt,indent=2).encode())
            with self.subTest(change=change), self.assertRaisesRegex(g.Invalid, 'wrong paired plan'):
                g.paired_attempt(folder)
        self.assertFalse((folder/'stopped.json').exists())

    def test_owner_readback_is_mandatory_private_and_cannot_change_during_seal(self):
        run=self.paired_folder()
        witness=run/'donetick.sha256'
        for bad in (b'7'*64+b'\n', b'7'*63, b'z'*64):
            witness.write_bytes(bad)
            with self.assertRaises(g.Invalid):g.seal_inputs(run)
        witness.unlink()
        with self.assertRaises(FileNotFoundError):g.seal_inputs(run)
        g.durable(witness,b'7'*64)
        actual=g.stopped_disk
        def replace(*args,**kwargs):
            if args[1]=='workplace':
                other=run/'changed'
                g.durable(other,b'7'*64);other.replace(witness)
            return actual(*args,**kwargs)
        with patch.dict(os.environ,{},clear=True),patch.object(g,'stopped_disk',side_effect=replace), \
             self.assertRaisesRegex(g.Invalid,'paired inputs changed'):g.seal_inputs(run)
        self.assertFalse((run/'stopped.json').exists())

    def test_stopped_receipt_binds_original_plan_images_and_inventory(self):
        run = self.paired_folder()
        with patch.dict(os.environ, P0_DISPOSABLE_RECIPIENT='synthetic'):
            with self.assertRaisesRegex(g.Invalid, 'device fixture'):g.seal_inputs(run)
            g.durable(run/'device.age', b'opaque')
            g.seal_inputs(run)
            with self.assertRaisesRegex(g.Invalid, 'already sealed'):g.seal_inputs(run)
        receipt = run/'stopped.json'
        data = original(run, g.digest(receipt))
        self.assertEqual(data['inventory'], {'regularFilesAtLeast100Bytes':1, 'signatures':{'jellyfin-library':1}})
        self.assertEqual(data['device'], g.digest(run/'device.age'))
        self.assertEqual(data['completion'],'7'*64)
        for role,name in [('services','services.raw'),('workplace','work.raw')]:
            self.assertEqual(data['roles'][role]['disk'], g.digest(run/name))
        data['roles']['services']['image'] = 'f'*64
        receipt.write_bytes(g.canonical(data))
        with self.assertRaisesRegex(g.Invalid, 'wrong run or image pair'):original(run, g.digest(receipt))
        (run/'attempt.json').write_bytes(b'invalid')
        with self.assertRaisesRegex(g.Invalid, 'wrong paired attempt'):original(run, g.digest(receipt))

    def test_install_rechecks_inventory_before_any_guest_and_rejects_partial_proof(self):
        import rehearse
        from types import SimpleNamespace
        run = self.paired_folder()
        with patch.dict(os.environ, {}, clear=True):g.seal_inputs(run)
        path = run/'stopped.json'
        original = json.loads(path.read_bytes())
        args = SimpleNamespace(mode='install', previous=None, source=run, task='Water basil abcdef1234',
                               identity=None, temporary_check=False)
        for role,(image,pin) in self.releases.items():
            setattr(args,role,image);setattr(args,role+'_sha256',pin)
        mask=os.umask(0o077)
        self.addCleanup(os.umask,mask)
        with patch.object(rehearse,'preflight'), patch.object(rehearse,'check_capacity'), \
             patch.object(rehearse,'returning',return_value={'task':'9'*64}) as vm, \
             patch.object(rehearse,'schema',return_value='1'*64), patch.object(rehearse,'ledger',return_value='2'*64):
            for i,reason in enumerate(('inventory','inventory','completion','application proof')):
                args.store=self.base/f'new-{i}'
                data=dict(original)
                if i==0:del data['inventory']
                if i==1:data['inventory']=dict(original['inventory'],regularFilesAtLeast100Bytes=24)
                if i==2:del data['completion']
                path.write_bytes(g.canonical(data))
                args.receipt=g.digest(path)
                with self.subTest(i=i),self.assertRaisesRegex(g.Invalid,reason):
                    rehearse.rehearse(args)
                if i<3:vm.assert_not_called()
                if args.store.exists():self.assertIsNone(g.selected(args.store))
            vm.assert_called_once()

    def test_synthetic_phase_routing_and_cut_selection_without_launching_guests(self):
        import rehearse
        from types import SimpleNamespace
        from uuid import uuid4
        run = self.paired_folder()
        with patch.dict(os.environ, {}, clear=True):g.seal_inputs(run)
        args = SimpleNamespace(store=self.base/'stages', source=run, task='Water basil abcdef1234',
                               receipt=g.digest(run/'stopped.json'), identity=None)
        mask=os.umask(0o077)
        self.addCleanup(os.umask,mask)
        replacement=self.base/'replacement.qcow2'
        sp.run(['qemu-img','create','-q','-f','qcow2',replacement,'20M'],check=True)
        newer=dict(self.releases,services=(replacement,g.digest(replacement)))
        apps=dict(site=str(uuid4()),research=str(uuid4()),parked=str(uuid4()),
                  task=hashlib.sha256(args.task.encode()).hexdigest(),notebook='1'*64,issuer='2'*64,
                  accounts='3'*64,shared='4'*64,matrix='5'*64,actors='6'*64)
        phases=[]
        def returning(stage,evidence,folder,task,prior,chat,*,completion):
            self.assertEqual((folder,task,chat,completion),(run,args.task,None,'7'*64))
            self.assertEqual(prior,None if args.mode=='install' else apps)
            phases.append('return')
            return apps
        def maintenance(stage,evidence,phase,*,completion=None):
            phases.append(phase)
            self.assertEqual(completion, '7'*64 if phase.startswith('db-') else None)
            if phase.startswith('db-'):
                label='PARTIAL' if phase=='db-interrupt' else 'SCHEMA'
                return f"CUT-{label} {apps['task']} {'7'*64}\n"
            return 'CUT-'+('INTERRUPT' if phase=='interrupt' else 'LEDGER')+' '+'8'*64+'\n'
        def check(mode,previous,images,expected):
            phases.clear()
            args.mode=mode;args.previous=previous;args.temporary_check=mode in ('verify','interrupt')
            for role,(image,pin) in images.items():
                setattr(args,role,image);setattr(args,role+'_sha256',pin)
            rehearse.rehearse(args)
            self.assertEqual(phases,expected.split())
            self.assertFalse(list(args.store.glob('.trial-*')))
            return g.selected(args.store)[0]
        with patch.object(rehearse,'preflight'), patch.object(rehearse,'check_capacity'), \
             patch.object(rehearse,'returning',returning), patch.object(rehearse,'run',maintenance):
            old=check('install',None,self.releases,'return db-check seed recover')
            self.assertEqual(check('interrupt',old,newer,'interrupt recover db-interrupt db-reverse db-check'),old)
            self.assertEqual(check('verify',old,self.releases,'recover return db-check'),old)
            new=check('upgrade',old,newer,'recover migrate verify db-up return db-verify')
            self.assertNotEqual(new,old)
            self.assertEqual(check('verify',new,newer,'verify return db-verify'),new)
            for cut,version in ((old,1),(new,2)):
                proof=g.pinned_json(args.store/cut/'cut.json',cut)['proof']
                self.assertEqual(proof,dict(version=version,source=args.receipt,ledger='8'*64,completion='7'*64,apps=apps))

    def test_workplace_inventory_rejects_unallocated_worker_before_receipt(self):
        run = self.paired_folder(unknown=True)
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(ValueError, 'SQLite inventory'):
            g.seal_inputs(run)
        self.assertFalse((run/'stopped.json').exists())

    def test_one_disk_lease_spans_pin_fsck_and_paired_inventory(self):
        import sqlite_audit
        disk = self.paired_folder()/'services.raw'
        pin = g.digest(disk)
        real_run, scan = sp.run, sqlite_audit.paired_scan
        checked = []
        def fsck(args, **kwargs):
            if args[0] == '/usr/sbin/e2fsck':
                fd, = kwargs['pass_fds']
                self.assertEqual(args[-1], f'/proc/self/fd/{fd}')
                self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETLEASE), fcntl.F_RDLCK)
                checked.append(fd)
            return real_run(args, **kwargs)
        def switch(fd):
            self.assertEqual(checked, [fd])
            replacement = self.base/'replacement'
            g.durable(replacement, disk.read_bytes())
            replacement.replace(disk)
            return scan(fd)
        with patch.object(sp, 'run', fsck), patch.object(sqlite_audit, 'paired_scan', switch):
            with self.assertRaisesRegex(ValueError, 'inventory changed'):
                g.stopped_disk(disk, 'services', audit=True, expected=pin)
        with patch.object(sp, 'run') as call, self.assertRaisesRegex(g.Invalid, 'cold disk pin'):
            g.stopped_disk(disk, 'services', audit=True, expected='0'*64)
        call.assert_not_called()
        with disk.open('r+b'), self.assertRaises(BlockingIOError):
            g.stopped_disk(disk, 'services', audit=True)

    def test_checks_precede_seal_and_both_leases_span_both_hashes(self):
        run = self.paired_folder()
        import sqlite_audit
        scan = sqlite_audit.paired_scan
        def change(fd):
            result = scan(fd)
            os.utime(run/'work.raw', (1,1))
            return result
        with patch.dict(os.environ, {}, clear=True), patch.object(sqlite_audit, 'paired_scan', change), \
             self.assertRaisesRegex(g.Invalid, 'disk changed'):
            g.seal_inputs(run)
        self.assertFalse((run/'stopped.json').exists())
        file_digest = hashlib.file_digest
        def replace(*args):
            for name in ('services.raw','work.raw'):
                with self.assertRaises((BlockingIOError,g.cold['Refused'])):
                    os.close(os.open(run/name,os.O_RDONLY | os.O_NONBLOCK))
            return file_digest(*args)
        with patch.dict(os.environ, {}, clear=True), patch.object(hashlib, 'file_digest', replace), \
             self.assertRaises((g.Invalid,g.cold['Refused'])):
            g.seal_inputs(run)
        self.assertFalse((run/'stopped.json').exists())

    def test_kill_install_and_upgrade(self):
        for old in (None, 'installed'):
            if old:
                old = g.selected(self.store)[0]
            for stage in ('services-copied','workplace-copied','trial-returned','generation-synced','selector-synced'):
                cut = self.crash(old, stage)
                self.assertEqual(cut and cut[0], old)
            cut = self.crash(old, 'selector-replaced')
            self.assertNotEqual(cut[0],old)
            self.assertNotEqual(self.crash(cut[0], 'committed')[0],cut[0])

    def test_selector_loss_never_reinitializes(self):
        self.publish()
        (self.store/'CURRENT').unlink()
        with self.assertRaisesRegex(g.Invalid,'missing original selector'):
            self.publish()
        with self.assertRaises(FileExistsError):
            g.initialize(self.store)

    def test_selector_and_immutable_inputs_must_not_change_during_trial(self):
        old = self.publish()
        for name in ('CURRENT', 'services.qcow2', 'cut.json', 'pending'):
            def replace(point):
                if point != 'selector-synced':return
                if name == 'CURRENT':
                    target = self.store/name
                else:
                    selectors = list(self.store.glob('.select-*'))
                    pending, = [p for p in selectors if p.name not in previous]
                    target = pending if name == 'pending' else self.store/pending.read_text().strip()/name
                # An equal-content replacement is still not the pinned inode.
                other = self.base/'other'
                g.durable(other, target.read_bytes())
                other.chmod(target.stat().st_mode & 0o777)
                other.replace(target)
            previous = {p.name for p in self.store.glob('.select-*')}
            with self.subTest(name=name), self.assertRaisesRegex(g.Invalid, 'publication inputs changed'):
                self.publish(old, checkpoint=replace)
            self.assertEqual(g.selected(self.store)[0], old)

    def test_small_receipts_are_bounded_and_canonical(self):
        path = self.base/'receipt'
        g.durable(path,b'{"mode":1,"mode":2}\n')
        with self.assertRaisesRegex(g.Invalid,'noncanonical'):g.pinned_json(path,g.digest(path))
        with self.assertRaisesRegex(g.Invalid,'receipt size'):g.pinned_bytes(path,g.digest(path),4)
        with self.assertRaisesRegex(g.Invalid,'unreviewed'):g.pinned_bytes(path,'a'*64,4096)
        path.write_bytes(g.canonical({'a':1}))
        self.assertEqual(g.pinned_json(path,g.digest(path)),{'a':1})

    def test_selection_cannot_mix_earlier_and_later_inodes(self):
        old = self.publish()
        original = g.inspect
        def inspect(pair, role, pins):
            ident = original(pair, role, pins)
            if role == 'workplace':
                root = self.store/old/'services.qcow2'
                twin = self.base/'twin'
                g.clone(root,twin)
                twin.replace(root)
            return ident
        with patch.object(g,'inspect',inspect), self.assertRaisesRegex(g.Invalid,'changed cut'):
            g.selected(self.store)
        self.assertEqual(g.selected(self.store)[0],old)

    def test_extra_file_after_generation_sync_must_not_break_the_selected_cut(self):
        old=self.publish()
        def extra(point):
            if point=='selector-synced':
                pending,=self.store.glob('.select-*')
                g.durable(self.store/pending.read_text().strip()/'surprise',b'not in the cut')
        with self.assertRaisesRegex(g.Invalid,'unexpected cut files'):
            self.publish(old,checkpoint=extra)
        self.assertEqual(g.selected(self.store)[0],old)

    def test_same_uuid_replacement_or_late_disk_write_cannot_be_promoted(self):
        old = self.publish()
        def replace(pairs):
            path = pairs['workplace'].disk
            twin = self.base/'twin'
            g.durable(twin,path.read_bytes())
            twin.replace(path)
            return True
        with self.assertRaisesRegex(g.Invalid,'trial disk replaced'):
            self.publish(old, replace)
        staged = []
        def observe(pairs):
            staged.append(pairs['services'].disk)
            return True
        def touch(point):
            if point == 'trial-returned':os.utime(staged[0],(1,1))
        with self.assertRaisesRegex(g.Invalid,'changed after readback'):
            self.publish(old,observe,checkpoint=touch)
        self.assertEqual(g.selected(self.store)[0],old)

    def test_no_rewind_or_partial_trial(self):
        old = self.publish()
        def rejected(pairs):
            # A migration touched one appliance before the second refused.
            pairs['services'].disk.write_bytes(b'incomplete')
            return False
        with self.assertRaises(g.Invalid):
            self.publish(old, rejected)
        self.assertEqual(g.selected(self.store)[0], old)
        latest = self.publish(old)
        with self.assertRaises(g.Invalid):
            self.publish(old)
        with self.assertRaises(g.Invalid):
            self.publish()
        self.assertEqual(g.selected(self.store)[0], latest)

    def test_refuse_corruption_never_auto_fallback(self):
        old = self.publish()
        latest = self.publish(old)
        with (self.store/latest/'workplace.raw').open('r+b') as f:
            f.seek(4096)
            f.write(b'changed')
        with self.assertRaisesRegex(g.Invalid,'pin mismatch'):
            g.selected(self.store)
        self.assertEqual((self.store/'CURRENT').read_text().strip(),latest)

    def test_refuse_busy_source_candidate_and_competing_publisher(self):
        with self.disks['workplace'][0].open('rb'), self.assertRaises(g.cold['Refused']):
            self.publish()
        def busy(pairs):
            self.addCleanup(pairs['services'].disk.open('rb').close)
            return True
        with self.assertRaises(g.cold['Refused']):
            self.publish(trial=busy)
        with g.locked(self.store), self.assertRaises(BlockingIOError):
            self.publish()
        self.assertIsNone(g.selected(self.store))

    def test_late_writer_cannot_race_promotion(self):
        old = self.publish()
        def contend(pairs):
            late = self.store/old/'services.raw'
            with self.assertRaises(BlockingIOError):
                os.close(os.open(late,os.O_WRONLY | os.O_NONBLOCK))
            return True
        with self.assertRaises((g.cold['Refused'],g.Invalid)):
            self.publish(old, contend)
        self.assertEqual(g.selected(self.store)[0],old)

    def test_candidate_is_leased_until_commit(self):
        def contend(point):
            if point=='selector-synced':
                disk, = self.store.glob('[0-9a-f]*/workplace.raw')
                with self.assertRaises(BlockingIOError):
                    os.close(os.open(disk,os.O_RDWR | os.O_NONBLOCK))
        with self.assertRaises((g.cold['Refused'],g.Invalid)):
            self.publish(checkpoint=contend)
        self.assertIsNone(g.selected(self.store))

    def test_only_temporary_check_pair_released_after_verified_return(self):
        old=self.publish()
        earlier=self.store/('.trial-'+'b'*32)
        earlier.mkdir(mode=0o700)
        (earlier/'log').touch()
        scratch=CheckCopies(self.store)
        def observe(pairs):
            scratch.register(pairs)
            raise VerifiedCopy
        with self.assertRaises(VerifiedCopy):self.publish(old,observe)
        with self.assertRaisesRegex(g.Invalid,'selection changed'):scratch.finish('0'*64)
        with (scratch.stage/'workplace.raw').open('rb'),self.assertRaises(g.cold['Refused']):
            scratch.finish(old)
        self.assertEqual(set(scratch.stage.iterdir()),set(scratch.files))
        scratch.finish(old)
        self.assertFalse(scratch.stage.exists())
        self.assertTrue((earlier/'log').exists())
        self.assertEqual(g.selected(self.store)[0],old)

    def test_temporary_check_refuses_extra_files_and_changed_disk(self):
        old=self.publish()
        scratch=CheckCopies(self.store)
        def observe(pairs):
            scratch.register(pairs)
            raise VerifiedCopy
        with self.assertRaises(VerifiedCopy):self.publish(old,observe)
        disk=scratch.stage/'workplace.raw'
        saved=disk.with_suffix('.original')
        disk.rename(saved)
        with self.assertRaisesRegex(g.Invalid,'changed check directory'):scratch.finish(old)
        saved.rename(self.base/'other')
        disk.touch(mode=0o600)
        with self.assertRaisesRegex(g.Invalid,'replaced check file'):scratch.finish(old)
        self.assertEqual(set(scratch.stage.iterdir()),set(scratch.files))
        self.assertEqual(g.selected(self.store)[0],old)

    def test_storage_failure_before_publication(self):
        old = self.publish()
        with patch.object(os,'replace',side_effect=OSError(errno.ENOSPC,'full')), self.assertRaises(OSError):
            self.publish(old)
        self.assertEqual(g.selected(self.store)[0],old)

    def test_changed_identity_or_label(self):
        def replace(pairs):
            sp.run(['/usr/sbin/tune2fs','-U','random',pairs['services'].disk],stdout=sp.DEVNULL,check=True)
            return True
        with self.assertRaisesRegex(g.Invalid,'identity'):
            self.publish(trial=replace)
        self.disks['services'] = self.disks['workplace']
        with self.assertRaises(g.cold['Refused']):
            self.publish()
        self.assertIsNone(g.selected(self.store))

    def test_symlink_extra_file_wrong_root(self):
        def extra(pairs):
            (pairs['services'].disk.parent/'external').symlink_to(self.base)
            return True
        with self.assertRaisesRegex(g.Invalid,'unexpected trial'):
            self.publish(trial=extra)
        root, _ = self.releases['services']
        self.releases['services'] = root, '0'*64
        with self.assertRaisesRegex(g.Invalid,'root pin'):
            self.publish()
        self.assertIsNone(g.selected(self.store))
