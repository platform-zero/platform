"""Host-only regression: failed or unreviewed runs must leave neither a pass nor secrets."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from run import run


class DisposalTest(unittest.TestCase):
    def test_failed_evidence_or_interruption_discards_only_this_run(self):
        for stage in ('lifecycle', 'review'):
            with self.subTest(stage=stage), TemporaryDirectory() as base:
                scratch = Path(base)
                sentinel = scratch/'keep'; sentinel.write_bytes(b'unrelated')
                def execute(image, pin, site, custody):
                    self.assertNotEqual(site, custody)
                    site.mkdir(); (site/'site.raw').touch(); (site/'operator-key.raw').touch()
                    (custody/'test-key').touch()
                    if stage == 'lifecycle': raise KeyboardInterrupt()
                def reject(*args):
                    self.assertEqual(stage, 'review')
                    raise ValueError('offline readback rejected')
                with patch('run.runpy.run_path', side_effect=[{'execute': execute}, {'review': reject}]):
                    with self.assertRaises(KeyboardInterrupt if stage=='lifecycle' else ValueError):
                        run(scratch/'unused-image', '0'*64, scratch)
                self.assertEqual(list(scratch.iterdir()), [sentinel])
                self.assertEqual(sentinel.read_bytes(), b'unrelated')


if __name__=='__main__': unittest.main()
