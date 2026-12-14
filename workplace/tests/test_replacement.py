import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'guest'))
import replacement


class Replacement(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.lane=str(uuid4())
        self.name='p0-lane-research'
        self.pending='p0-pending-'+self.lane
        self.previous='p0-previous-'+self.lane
        self.file=self.root/self.lane/'home'/'project'
        self.file.parent.mkdir(parents=True); self.file.write_text('kept')
        self.old=('a'*64,None); self.new=('b'*64,self.old[0]); self.rows={self.name:self.old}
        self.calls=[]
        self.enterContext(patch.object(replacement,'inspect',side_effect=lambda name,lane:self.rows.get(name)))
        self.enterContext(patch.object(replacement,'podman',side_effect=self.apply))
        self.assertEqual(replacement.reconcile(self.root,self.name,self.lane),self.old[0])

    def apply(self,operation,identity,*args):
        self.calls.append(operation)
        source,=[name for name,row in self.rows.items() if row[0]==identity]
        row=self.rows.pop(source)
        if operation=='rename':
            self.assertNotIn(args[0],self.rows); self.rows[args[0]]=row
        else: self.assertEqual(operation,'rm')

    def check(self,expected,calls):
        replacement.reconcile(self.root)
        self.assertEqual(self.calls,calls); self.assertEqual(self.rows,{self.name:expected})
        self.assertFalse((self.root/'replace.json').exists()); self.assertEqual(self.file.read_text(),'kept')

    def test_before_create(self): self.check(self.old,[])

    def test_before_first_rename(self):
        self.rows[self.pending]=self.new; self.check(self.old,['rm'])

    def test_between_renames(self):
        self.rows={self.previous:self.old,self.pending:self.new}; self.check(self.old,['rename','rm'])

    def test_after_commit(self):
        self.rows={self.previous:self.old,self.name:self.new}; self.check(self.new,['rm'])

    def test_after_cleanup(self):
        self.rows={self.name:self.new}; self.check(self.new,[])

    def test_ambiguous_no_mutation(self):
        for rows in ({},{self.name:self.old,self.previous:self.new},{self.name:self.old,self.pending:('b'*64,None)},
                     {self.name:('c'*64,None),self.previous:self.old}):
            self.rows=rows
            with self.assertRaises(RuntimeError): replacement.reconcile(self.root)
            self.assertEqual(self.calls,[])
            self.assertEqual(json.loads((self.root/'replace.json').read_text())[2],self.old[0])
