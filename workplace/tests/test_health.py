import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'guest'))
import health


class Health(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.root=Path(d.name);self.uid=os.getuid();self.lane=str(uuid.uuid4())
        (self.root/self.lane/'home').mkdir(parents=True)
        self.prefix=f'p0-lane-private\t{self.uid}\t{self.lane}\t'

    def test_active_markers_and_redaction(self):
        for active,expected in [(False,['idle','unexpected-running']),(True,['unexpected-stop','running'])]:
            if active:(self.root/self.lane/'active').touch()
            for state,outcome in zip(['exited','running'],expected):
                result=health.classify(self.root,self.uid,self.prefix+state)
                self.assertEqual(result['counts'],{outcome:1})
                self.assertNotIn(self.lane,json.dumps(result))
                self.assertNotIn('private',json.dumps(result))

    def test_incomplete_or_foreign_inventory(self):
        row=self.prefix+'running\n'
        for raw in ('',row+row,row.replace(f'\t{self.uid}\t','\t99999999\t')):
            with self.assertRaises(ValueError):health.classify(self.root,self.uid,raw)
        (self.root/self.lane/'active').symlink_to(self.root)
        with self.assertRaises(ValueError):health.classify(self.root,self.uid,row)

    def test_scope_separation_and_budget(self):
        with patch('os.getuid',return_value=0),self.assertRaises(PermissionError):health.user()
        with patch('os.getuid',return_value=123),self.assertRaises(PermissionError):health.system()
        with self.assertRaises(ValueError):health.command(['/usr/bin/yes'],{})
        self.assertEqual(health.command(['/usr/bin/echo','example'],{}),'example\n')
