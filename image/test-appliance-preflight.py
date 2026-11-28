#!/usr/bin/env python3
"""Host preflight regression with synthetic /proc values; no disks or workers are started."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import ast
import runpy
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
preflight = runpy.run_path(str(HERE / 'test-appliance-seed.py'))['preflight']


class Preflight(unittest.TestCase):
    def run_case(self, available=9 * 1024**2, counters=('2', '2'), pressure='0.00'):
        values = iter(counters)
        def read(path):
            return {
                '/proc/vmstat': lambda: f'pswpin {next(values)}\npswpout 4\n',
                '/proc/meminfo': lambda: f'MemAvailable: {available} kB\nSwapTotal: 9000000 kB\nSwapFree: 1000000 kB\n',
                '/proc/pressure/memory': lambda: f'some avg10={pressure} avg60=0.00\nfull avg10=0.00 avg60=0.00\n',
            }[str(path)]()
        output = StringIO()
        with patch.object(Path, 'read_text', read), patch('time.sleep'), patch.dict(
                preflight.__globals__, require_space=lambda *args: 105 * 1024**3), redirect_stdout(output):
            preflight(Path('.'), proof_gib=16)
        return output.getvalue()

    def test_occupied_swap_is_reported_not_a_veto(self):
        self.assertIn('idle swap=8000000 KiB', self.run_case())

    def test_active_signals_fail_independently(self):
        for pattern, inputs in [('available memory', {'available': 7 * 1024**2}),
                                ('swap I/O', {'counters': ('2', '3')}),
                                ('memory pressure', {'pressure': '0.50'})]:
            with self.subTest(pattern=pattern), self.assertRaisesRegex(RuntimeError, pattern):
                self.run_case(**inputs)

    def test_seed_call_sites_use_keyword_budget(self):
        paths = [*HERE.glob('test-*.py'), HERE.parent / 'graph/components/p0-postgres-timescale/r1/orchestrate.py']
        for path in paths:
            tree = ast.parse(path.read_text())
            if 'test-appliance-seed.py' not in path.read_text() and path.name != 'test-appliance-seed.py':
                continue
            names = {'preflight'}
            def is_preflight(node):
                return isinstance(node, ast.Name) and node.id in names or isinstance(node, ast.Subscript) and (
                    isinstance(node.slice, ast.Constant) and node.slice.value == 'preflight')
            changed = True
            while changed:
                before = names.copy()
                for n in ast.walk(tree):
                    if isinstance(n, ast.Assign) and is_preflight(n.value):
                        names.update(t.id for t in n.targets if isinstance(t, ast.Name))
                changed = names != before
            for n in ast.walk(tree):
                if isinstance(n, ast.Call) and is_preflight(n.func):
                    self.assertEqual(len(n.args), 1, (path, n.lineno))
                    self.assertTrue(all(k.arg == 'proof_gib' for k in n.keywords), (path, n.lineno))


if __name__ == '__main__':
    unittest.main()
