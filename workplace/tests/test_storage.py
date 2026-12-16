import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'guest'))
import accounts


class Roster(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'accounts.json'
        self.row = dict(name='member', uid=10001, issuer='https://issuer.invalid', sub='one', enabled=True)
        accounts.save_roster([self.row], self.path)

    def test_disabled_binding_survives_atomic_return(self):
        disabled = [self.row | {'enabled': False}]
        with self.path.open() as prior:
            accounts.save_roster(disabled, self.path)
            self.assertNotEqual(os.fstat(prior.fileno()).st_ino, self.path.stat().st_ino)
        self.assertEqual(accounts.read_roster(self.path), disabled)
        self.assertEqual(self.path.stat().st_mode & 0o7777, 0o600)

    def test_unsafe_receipt_refused_without_adoption(self):
        other = self.path.with_name('other')
        other.hardlink_to(self.path)
        with self.assertRaises(PermissionError): accounts.read_roster(self.path)
        other.unlink()
        other.symlink_to(self.path)
        with self.assertRaises(OSError): accounts.read_roster(other)
        other.unlink()
        os.mkfifo(other, 0o600)
        with self.assertRaises(PermissionError): accounts.read_roster(other)
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError): accounts.read_roster(self.path)
        self.path.unlink()
        with self.assertRaises(FileNotFoundError): accounts.read_roster(self.path)
        self.assertFalse(self.path.exists())

    def test_ambiguous_or_unreadable_rows_refused(self):
        for extra in [dict(roles=[]), dict(uid=True), dict(sub='\ud800'), dict(enabled=1)]:
            with self.assertRaises(ValueError): accounts.save_roster([self.row | extra], self.path)
        with patch.object(accounts, 'MAX_ROSTER', 8):
            with self.assertRaises(ValueError): accounts.save_roster([self.row], self.path)
            with self.assertRaises(PermissionError): accounts.read_roster(self.path)
        self.assertEqual(accounts.read_roster(self.path), [self.row])
        data = self.path.read_text().replace('"enabled": true', '"enabled": false, "enabled": true')
        self.path.write_text(data)
        with self.assertRaisesRegex(ValueError, 'duplicate account field'): accounts.read_roster(self.path)

    def test_failure_before_publish_preserves_original_and_cleans_temporary(self):
        for op in ('fsync', 'replace'):
            with patch.object(os, op, side_effect=OSError), self.assertRaises(OSError):
                accounts.save_roster([], self.path)
            self.assertEqual(list(self.path.parent.iterdir()), [self.path])
            self.assertEqual(accounts.read_roster(self.path), [self.row])

    def test_directory_sync_error_is_not_a_success_or_implicit_rewind(self):
        with patch.object(os, 'fsync', side_effect=[None, OSError]), self.assertRaises(OSError):
            accounts.save_roster([], self.path)
        self.assertEqual(accounts.read_roster(self.path), [])


class Storage(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.home=Path(tmp.name)
        self.layers=self.home/'.local/share/containers'
        self.tags={}

    def ioctl(self,fd,action,attrs):
        inode=os.fstat(fd).st_ino
        if action==0x401c5820: self.tags[inode]=bytes(attrs)
        else:
            self.assertEqual(action,0x801c581f)
            attrs[:]=self.tags.get(inode,bytes(28))

    def storage(self,fresh):
        with patch.object(accounts.fcntl,'ioctl',side_effect=self.ioctl),patch.object(accounts,'run') as run, \
                patch.object(os,'fchown'):
            accounts.storage(self.home,os.getuid(),fresh)
            return run.call_args_list

    def test_project_limits_survive_return(self):
        uid=os.getuid()
        expected=[call('setquota','-P',str(uid+offset),'0',str(size*1024**2),'0','300000','/work')
                  for offset,size in [(0,6),(20000,8)]]
        self.assertEqual(self.storage(True),expected)
        self.assertEqual(set(self.tags),{self.home.stat().st_ino,self.layers.stat().st_ino})
        self.assertEqual(self.storage(False),expected)
        self.tags.pop(self.layers.stat().st_ino)
        with self.assertRaises(RuntimeError): self.storage(False)
        self.assertEqual(len(self.tags),1)

    def test_only_first_admission_can_create_a_home(self):
        path=self.home/'account'
        accounts.require_home(path, True)
        with self.assertRaises(RuntimeError): accounts.require_home(path, False)
        path.mkdir()
        accounts.require_home(path, False)
        with self.assertRaises(RuntimeError): accounts.require_home(path, True)
        path.rmdir()
        path.symlink_to(self.home)
        for create in (True,False):
            with self.assertRaises(RuntimeError): accounts.require_home(path, create)

    def test_missing_or_replaced_storage_refused(self):
        self.storage(True)
        self.layers.rmdir()
        with self.assertRaises(FileNotFoundError): self.storage(False)
        self.layers.symlink_to(self.home)
        with self.assertRaises(OSError): self.storage(False)
        self.layers.unlink();self.layers.parent.rmdir();self.layers.parent.symlink_to(self.home)
        with self.assertRaises(OSError): self.storage(False)
