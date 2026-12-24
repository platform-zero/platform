"""Offline storage controls: no real release evidence is created by these tests."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import prepare_storage as storage
from test_release_receipt import synthetic_receipt
from site_recovery_test_support import cold_command, restore_site_archive


@unittest.skipIf(os.geteuid() == 0, 'non-root storage owner required')
class ProductionStorage(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(tmp)
        self.image = self.root/'release.qcow2'
        self.image.write_bytes(b'synthetic pin test; not a VM')
        self.image.chmod(0o400)
        self.pin = hashlib.sha256(self.image.read_bytes()).hexdigest()
        self.package = hashlib.sha256(b'synthetic package; not a release').hexdigest()
        self.enterContext(patch.object(storage.install, 'OPERATOR_RELEASE_LOCK', frozenset({(self.package,self.pin)})))
        self.receipt = self.root/'test-receipt.json'
        self.receipt.write_text(json.dumps(synthetic_receipt(self.pin)))
        self.target = self.root/'new-site'
        self.custody = self.root/'offline-keys'; self.custody.mkdir(mode=0o700)
        vars = self.root/'vars'
        vars.write_bytes(b'separate firmware test data')
        self.enterContext(patch.object(storage, 'VARS', vars))
        self.enterContext(patch.object(storage, 'MIN_FREE', 100 * 1024**2))
        self.enterContext(patch.object(storage, 'DISK_BYTES', 64 * 1024**2))

    def prepare(self):
        storage.prepare(self.image, self.receipt, self.pin, self.target, self.custody)

    @unittest.skipUnless(Path('/usr/sbin/mke2fs').is_file() and Path('/usr/bin/age-keygen').is_file() and shutil.which('age'),
                         'mke2fs and age required')
    def test_uncommissioned_storage_is_clean_bound_and_restorable(self):
        self.image.unlink()
        subprocess.run(['qemu-img','create','-q','-f','qcow2',self.image,'16M'],check=True)
        self.image.chmod(0o400)
        self.pin=storage.sha256(self.image)
        self.receipt.write_text(json.dumps(synthetic_receipt(self.pin)))
        self.enterContext(patch.object(storage.install,'OPERATOR_RELEASE_LOCK',frozenset({(self.package,self.pin)})))
        self.prepare()
        disk=self.target/'site.raw'
        assert_mode=lambda file, mode: self.assertEqual(file.stat().st_mode & 0o777,mode)
        assert_mode(self.target,0o700)
        for f in self.target.iterdir(): assert_mode(f,0o600)
        self.assertEqual((self.target/'ovmf-vars.fd').read_bytes(),storage.VARS.read_bytes())
        self.assertEqual(disk.stat().st_size,storage.DISK_BYTES)
        parser=runpy.run_path(str(Path(storage.__file__).parents[1]/'cold-site.py'))['check_site']
        with disk.open('rb') as f: parser(f.fileno())
        status=json.loads((self.target/'storage.json').read_text())
        self.assertEqual(status['state'],'uncommissioned')
        self.assertEqual(status['sha256'],self.pin)
        self.assertEqual(status['schema'],2)
        system=self.target/status['systemDisk']
        self.assertEqual(status['systemVirtualBytes'],16<<20)
        self.assertFalse(system.samefile(self.image))
        self.assertEqual(storage.sha256(system),self.pin)
        with system.open('ab') as out: out.write(b'changed')
        self.assertEqual(storage.sha256(self.image),self.pin)
        self.assertEqual(status['operatorPackageSha256'],self.package)
        self.assertFalse((self.target/'commission.policy').exists())
        binding=json.loads((self.target/status['recoveryBinding']).read_text())
        self.assertEqual(binding['siteUuid'],status['diskUuid'])
        assert_mode(self.custody/status['diskUuid']/'identity.agekey',0o400)
        self.assertFalse(list(self.target.rglob('*.agekey')))
        archive_dir=self.root/'backup'; archive_dir.mkdir(mode=0o700)
        restore_dir=self.root/'restore'; restore_dir.mkdir(mode=0o700)
        archive=archive_dir/'site.age'; restored=restore_dir/'restored.raw'; digest=storage.sha256(disk)
        cold_command(['backup',disk,binding['recipient'],archive,'--expected-source-sha256',digest], 'test backup failed',30)
        restore_site_archive(self.custody,binding,archive,restored,30,expected_source=digest)
        self.assertEqual(storage.sha256(restored),digest)
        with self.assertRaisesRegex(ValueError,'already exists'): self.prepare()
        self.assertEqual(json.loads((self.target/'storage.json').read_text()),status)

    def test_pair_cannot_supply_its_own_package_pin(self):
        data = json.loads(self.receipt.read_bytes())
        data['operatorPackageSha256'] = self.package
        self.receipt.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'not a passed real-domain SSO series'):
            self.prepare()
        self.assertFalse(self.target.exists())
        self.assertFalse(list(self.custody.iterdir()))

    def test_passed_pair_cannot_admit_an_unlocked_or_ambiguous_image(self):
        for lock in (set(), {(self.package, '0'*64)}, {(self.package,self.pin),('0'*64,self.pin)}):
            with patch.object(storage.install, 'OPERATOR_RELEASE_LOCK', frozenset(lock)), \
                    self.assertRaisesRegex(ValueError, 'no unique admitted operator package'):
                self.prepare()
            self.assertFalse(self.target.exists())
            self.assertFalse(list(self.custody.iterdir()))

    def test_linked_image_or_replacement_during_hash_claims_nothing(self):
        alias = self.root/'alias'
        alias.symlink_to(self.image)
        with self.assertRaisesRegex(ValueError,'direct image'):
            storage.prepare(alias,self.receipt,self.pin,self.target,self.custody)
        alias.unlink()
        alias.hardlink_to(self.image)
        with self.assertRaisesRegex(ValueError,'single-link'): self.prepare()
        alias.unlink()
        def replace(image):
            alias.write_bytes(image.read_bytes())
            alias.chmod(0o400)
            alias.replace(image)
            return self.pin
        with patch.object(storage,'sha256',side_effect=replace), self.assertRaisesRegex(ValueError,'image changed'):
            self.prepare()
        self.assertFalse(self.target.exists())
        self.assertFalse(list(self.custody.iterdir()))

    def test_partial_receipt_never_appears_and_existing_name_is_preserved(self):
        self.target.mkdir(mode=0o700)
        receipt=self.target/'storage.json'
        write=os.write
        def short(fd,data):
            self.assertFalse(receipt.exists())
            return write(fd,data[:2])
        with patch.object(storage.os,'write',side_effect=short), self.assertRaisesRegex(OSError,'short storage'):
            storage.publish_receipt(self.target,{'schema':1})
        self.assertFalse(list(self.target.iterdir()))
        receipt.write_bytes(b'original')
        with self.assertRaisesRegex(ValueError,'already exists'):
            storage.publish_receipt(self.target,{'schema':1})
        self.assertEqual(receipt.read_bytes(),b'original')

    def test_no_storage_for_failed_receipt_wrong_pin_or_disk_shortfall(self):
        self.receipt.write_text(json.dumps(synthetic_receipt(self.pin) | {'status':'incomplete'}))
        with self.assertRaisesRegex(ValueError,'not a passed'): self.prepare()
        self.receipt.write_text(json.dumps(synthetic_receipt(self.pin)))
        self.image.chmod(0o600); self.image.write_bytes(b'tampered bytes'); self.image.chmod(0o400)
        with self.assertRaisesRegex(ValueError,'reviewed pin'): self.prepare()
        self.image.chmod(0o600); self.image.write_bytes(b'synthetic pin test; not a VM'); self.image.chmod(0o400)
        with patch.object(storage,'MIN_FREE',2**64), self.assertRaisesRegex(ValueError,'headroom'):
            self.prepare()
        self.assertFalse(self.target.exists())


if __name__=='__main__':unittest.main()
