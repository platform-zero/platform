import subprocess
import sys
from pathlib import Path
import unittest


class HubCoverageGate(unittest.TestCase):
    def test_only_mocked_helpers_satisfy_line_coverage_floor(self):
        result = subprocess.run([sys.executable, str(Path(__file__).with_name('check-hub-unit-coverage.py'))], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('hub-agent.py:', result.stdout)
        self.assertIn('hub-config.py:', result.stdout)


if __name__ == '__main__':
    unittest.main()
