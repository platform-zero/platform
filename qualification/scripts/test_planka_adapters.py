"""Offline Planka adapter controls. No browser launch, product, or real case inputs."""
import hashlib
from pathlib import Path
import runpy
import tempfile
import os
import unittest


RUNNERS = Path(__file__).resolve().parent.parent / 'runners'
NATIVE = runpy.run_path(str(RUNNERS / 'planka-native.py'))
class PlankaAdapterSourceTest(unittest.TestCase):
    def test_private_adapter_input_refuses_symlink_even_if_target_is_mode600(self) -> None:
        with tempfile.TemporaryDirectory(prefix='planka-private-test-') as tmp:
            secret = Path(tmp) / 'original.json'
            secret.write_text('{"owner":"synthetic"}')
            secret.chmod(0o600)
            linked = Path(tmp) / 'substitute.json'
            linked.symlink_to(secret)
            with self.assertRaises((ValueError, OSError)):
                NATIVE['private'](linked)
            self.assertEqual(os.stat(secret).st_mode & 0o777, 0o600)

    def test_effectful_python_guards_optimized_mode_before_imports(self) -> None:
        for file in ('planka-native.py',):
            text = (RUNNERS / file).read_text()
            self.assertLess(text.index('if not __debug__:'), text.index('import argparse'))
            self.assertIn('Optimized Python refused', text)


if __name__ == '__main__':
    unittest.main()
