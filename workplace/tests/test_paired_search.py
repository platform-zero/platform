"""Pair control order and reconciliation only. Not a search or guest witness."""
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'workplace'),str(ROOT/'qualification/journey_core')]
from paired_search import exercise


class PairedSearch(unittest.TestCase):
    def setUp(self):
        work=tempfile.TemporaryDirectory();self.addCleanup(work.cleanup)
        self.addCleanup(os.chdir,Path.cwd());os.chdir(work.name)
        Path('bindings').mkdir(mode=0o700)
        self.counts=Path('search-counts.json');self.counts.write_text('{}')
        self.bindings={name:{'lane':str(uuid4()),'actor':{'issuer':'https://test.invalid','sub':str(uuid4())}}
                       for name in ('research','parked')}
        self.initial={name:{'sub':str(uuid4()),'token':name+'-initial'} for name in self.bindings}
        self.next={name:{**row,'token':name+'-next'} for name,row in self.initial.items()}
        self.broker=Mock();self.access=Mock()
        self.access.request.side_effect=[{'status':403},{'result':{}},{'status':401},{'status':403},{'result':{}}]

    def run_control(self):
        self.broker.makefile.return_value=io.BytesIO(b''.join(json.dumps(r).encode()+b'\n' for r in (self.initial,self.next)))
        def collect(site,*args): site.review_image='browser-witness'
        with patch('paired_board.lane_bindings',return_value=self.bindings),patch('review.collect',collect), \
                patch('subprocess.run') as witness,patch('time.sleep'),patch('builtins.print'):
            exercise(self.access,{'PW_SITE':str(Path.cwd())},self.broker)
            self.assertEqual(witness.call_count,3)

    def test_renewal_preserves_subject_and_expired_token_checked_first(self):
        self.run_control()
        self.assertEqual([c.args[0] for c in self.broker.sendall.call_args_list],[b'I',b'R'])
        self.assertEqual([c.kwargs['token'] for c in self.access.request.call_args_list],
                         ['parked-initial','research-initial','research-initial','parked-next','research-next'])

    def test_swapped_subject_never_delivered(self):
        self.next['parked']['sub']=str(uuid4())
        with self.assertRaises(PermissionError): self.run_control()
        self.assertEqual(self.access.request.call_count,3)

    def test_denied_with_upstream_change_stops_before_reader(self):
        def changed(*args,**kwargs):
            self.counts.write_text('{"source":1}')
            return {'status':403}
        self.access.request.side_effect=changed
        with self.assertRaises(PermissionError): self.run_control()
        self.access.request.assert_called_once()
        self.broker.sendall.assert_called_once_with(b'I')
