import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'guest'))
import accounts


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

    def test_missing_or_replaced_storage_refused(self):
        self.storage(True)
        self.layers.rmdir()
        with self.assertRaises(FileNotFoundError): self.storage(False)
        self.layers.symlink_to(self.home)
        with self.assertRaises(OSError): self.storage(False)
        self.layers.unlink();self.layers.parent.rmdir();self.layers.parent.symlink_to(self.home)
        with self.assertRaises(OSError): self.storage(False)
