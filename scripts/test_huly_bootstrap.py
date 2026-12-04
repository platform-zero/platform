#!/usr/bin/env python3
if not __debug__:
    raise SystemExit('Unit checks require assertions enabled')

from pathlib import Path
import ast
import subprocess
import sys
import unittest


class HulyBootstrapSafety(unittest.TestCase):
    def test_native_bootstrap_boundaries_without_network_or_native_processes(self):
        result = subprocess.run(
            ['node', '--test', '--experimental-test-coverage', '--test-coverage-include=**/runtime/huly*', '--test-coverage-lines=90', str(Path(__file__).with_name('huly-bootstrap-unit.cjs')), str(Path(__file__).with_name('huly-kvs-unit.cjs')), str(Path(__file__).with_name('huly-supervisor-unit.cjs'))],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
