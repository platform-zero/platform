from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
from heartbeat import Watch


class Heartbeat(unittest.TestCase):
    def test_distinct_failures_and_deduplication(self):
        watch=Watch(0)
        self.assertEqual(watch.observe(46),'peer-silent')
        self.assertIsNone(watch.observe(47))
        self.assertEqual(watch.observe(49,1),'peer-observed')
        for n in range(50,170,15):
            self.assertIsNone(watch.observe(n,1))
        self.assertEqual(watch.observe(171,1),'observer-stalled')
        self.assertIsNone(watch.observe(185,1))
        self.assertEqual(watch.observe(200,2),'peer-observed')
        self.assertEqual(watch.observe(246),'peer-silent')
        with self.assertRaises(ValueError):watch.observe(249,1)
