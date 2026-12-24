#!/usr/bin/env python3
"""Offline tests with real age and tiny ext4 files; no guest or existing site."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

IMAGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(IMAGE))
spec = importlib.util.spec_from_file_location('site_recovery_transport', IMAGE/'site_recovery_test_support.py')
tr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tr)


class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.store = self.directory('store')

    def directory(self, name):
        p = self.root/name
        p.mkdir(mode=0o700)
        return p

    def site(self, name):
        run = self.directory(name)
        disk = run/'site.raw'
        with disk.open('xb') as stream:
            stream.truncate(16 * 1024**2)
        tr.quiet(['/usr/sbin/mke2fs','-q','-F','-t','ext4','-L','P0SITE',disk], 'test format failed')
        return run, disk, tr.site_disk_uuid(disk)

    def test_two_sites_and_retry_have_distinct_stable_recipients(self):
        for name in ('one','two'):
            run, _, site = self.site(name)
            bound = tr.provision_recovery(self.store, run, site)
            self.assertEqual(bound, tr.provision_recovery(self.store, run, site))
            self.assertFalse((run/'recovery.key').exists())
            if name == 'one':
                first = bound
        self.assertNotEqual(first['recipient'], bound['recipient'])
        self.assertEqual(len(list(self.store.glob('*/identity.agekey'))), 2)

    def test_acknowledgment_loss_does_not_regenerate(self):
        run, _, site = self.site('first')
        write = tr.private_file
        def lost(path, data):
            if path.name == 'recovery-binding.json':
                raise OSError('injected acknowledgment failure')
            write(path, data)
        with patch.object(tr,'private_file',side_effect=lost), self.assertRaises(OSError):
            tr.provision_recovery(self.store,run,site)
        key = self.store/site/'identity.agekey'
        original = tr.recovery_recipient(key)
        self.assertEqual(tr.provision_recovery(self.store,run,site)['recipient'],original)
        key.unlink()
        with self.assertRaises(OSError):
            tr.provision_recovery(self.store,run,site)
        self.assertFalse(key.exists())

    def test_lost_ack_cannot_adopt_a_substituted_key(self):
        run, _, site = self.site('lost')
        write = tr.private_file
        def lost(path, data):
            if path.name == 'recovery-binding.json':
                raise OSError('injected acknowledgment failure')
            write(path, data)
        with patch.object(tr, 'private_file', side_effect=lost), self.assertRaises(OSError):
            tr.provision_recovery(self.store,run,site)
        other, _, foreign = self.site('other')
        tr.provision_recovery(self.store,other,foreign)
        (self.store/foreign/'identity.agekey').replace(self.store/site/'identity.agekey')
        with self.assertRaisesRegex(tr.TransportError,'original recovery binding changed'):
            tr.provision_recovery(self.store,run,site)
        (self.store/site/'recipient.json').unlink()
        with self.assertRaises(FileNotFoundError):
            tr.provision_recovery(self.store,run,site)
        self.assertFalse((run/'recovery-binding.json').exists())

    def test_missing_intent_does_not_create_a_new_claim(self):
        run, _, site = self.site('site')
        tr.provision_recovery(self.store,run,site)
        (run/'recovery-intent.json').unlink()
        empty = self.directory('empty-store')
        with self.assertRaisesRegex(tr.TransportError,'without original intent'):
            tr.provision_recovery(empty,run,site)
        self.assertFalse(list(empty.iterdir()))
        self.assertFalse((run/'recovery-intent.json').exists())

    def test_interrupted_unpublished_identity_never_regenerates(self):
        run, _, site = self.site('interrupted')
        def lose(argv, *args, **kwargs):
            self.assertEqual(tuple(argv[:2]),('/usr/bin/age-keygen','-o'))
            argv[2].write_bytes(b'incomplete synthetic generation')
            raise OSError('injected interruption before publication')
        with patch.object(tr,'quiet',side_effect=lose), self.assertRaises(OSError):
            tr.provision_recovery(self.store,run,site)
        entry=self.store/site
        self.assertTrue((run/'recovery-intent.json').is_file())
        self.assertFalse((run/'recovery-binding.json').exists())
        with patch.object(tr,'quiet') as executed, self.assertRaises(OSError):
            tr.provision_recovery(self.store,run,site)
        executed.assert_not_called()
        self.assertEqual((entry/'identity.pending').read_bytes(),b'incomplete synthetic generation')
        self.assertFalse((entry/'identity.agekey').exists())

    def test_fresh_claim_cannot_adopt_a_previously_claimed_site_uuid(self):
        run, _, site = self.site('first')
        binding = tr.provision_recovery(self.store,run,site)
        foreign = self.directory('foreign')
        with patch.object(tr,'quiet') as executed, self.assertRaises(FileExistsError):
            tr.provision_recovery(self.store,foreign,site)
        executed.assert_not_called()
        # The losing attempt already has its own durable local intent. On retry
        # that intent still must not be enough to adopt the winner's key.
        self.assertTrue((foreign/'recovery-intent.json').is_file())
        with self.assertRaisesRegex(tr.TransportError,'recovery claim does not match'):
            tr.provision_recovery(self.store,foreign,site)
        self.assertFalse((foreign/'recovery-binding.json').exists())
        self.assertEqual(tr.provision_recovery(self.store,run,site),binding)

    def test_existing_binding_refuses_a_substituted_identity(self):
        run, _, site = self.site('original')
        bound = tr.provision_recovery(self.store, run, site)
        other, _, other_site = self.site('other')
        tr.provision_recovery(self.store, other, other_site)
        (self.store/other_site/'identity.agekey').replace(self.store/site/'identity.agekey')
        with self.assertRaisesRegex(tr.TransportError,'original recovery binding changed'):
            tr.provision_recovery(self.store,run,site)
        self.assertEqual(tr.private_read(run/'recovery-binding.json'),tr.record(bound))

    def test_archive_can_be_encrypted_without_store_and_restored_without_run(self):
        run,disk,site = self.site('original')
        bound = tr.provision_recovery(self.store,run,site)
        expected = tr.digest(disk)
        restore = self.directory('restore')
        archive, target = restore/'site.age', restore/'site.raw'
        offline = self.root/'offline-store'
        self.store.rename(offline)
        tr.cold_command(['backup',disk,bound['recipient'],archive], 'backup failed',30)
        run.rename(self.root/'offline-original')
        self.assertFalse(run.exists())
        with self.assertRaises(OSError):
            tr.restore_site_archive(self.store,bound,archive,target,30,expected_source=expected)
        self.assertFalse(target.exists())
        offline.rename(self.store)
        other,_,foreign = self.site('wrong')
        wrong = tr.provision_recovery(self.store,other,foreign)
        with self.assertRaisesRegex(tr.TransportError,'authenticated no-clobber'):
            tr.restore_site_archive(self.store,wrong,archive,target,30,expected_source=expected)
        self.assertFalse(target.exists())
        with self.assertRaisesRegex(tr.TransportError,'authenticated no-clobber'):
            tr.restore_site_archive(self.store,bound,archive,target,30,expected_source='0'*64)
        self.assertFalse(target.exists())
        tr.restore_site_archive(self.store,bound,archive,target,30,expected_source=expected)
        self.assertEqual(tr.digest(target),expected)
        self.assertEqual(tr.site_disk_uuid(target),site)
        tr.fsck(target)

    def test_compressed_cold_copy_uses_the_exact_original_cut(self):
        run,disk,site=self.site('original')
        scratch=self.directory('cold')
        binding=tr.provision_recovery(self.store,run,site)
        expected=tr.file_identity(disk),tr.digest(disk)
        restored,identity,digest=tr.cold_copy(scratch,disk,30,compress=True,recovery=(self.store,binding))
        self.assertEqual((identity,digest),expected)
        self.assertEqual(restored.parent,scratch)
        self.assertEqual(tr.digest(restored),digest)
        self.assertFalse(restored.samefile(disk))
        self.assertEqual(tr.file_identity(disk),identity)
        for wrong_size in (0,identity[2]-1,identity[2]+1):
            invalid=scratch/'wrong-size'
            with self.assertRaises(tr.TransportError):
                tr.restore_site_archive(self.store,binding,scratch/'site.age',invalid,30,
                                        expected_source=digest,zstd_size=wrong_size)
            self.assertFalse(invalid.exists())

    def test_missing_binding_and_wrong_site_cannot_create_an_archive(self):
        run,disk,_ = self.site('one')
        other,_,site = self.site('two')
        bound = tr.provision_recovery(self.store,other,site)
        for recovery, message in ((None,'no provisioned'),((self.store,bound),'does not match')):
            with self.assertRaisesRegex(tr.TransportError,message):
                tr.cold_copy(run,disk,30,recovery=recovery)
        self.assertFalse((run/'site.age').exists())
        with self.assertRaisesRegex(tr.TransportError,'separate'):
            tr.recovery_store(run,run)


if __name__ == '__main__':
    os.umask(0o077)
    unittest.main()
