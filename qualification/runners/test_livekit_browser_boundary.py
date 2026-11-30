"""Offline entry-point controls: no case, credentials, browser, or SFU."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ADAPTER = Path(__file__).with_name('livekit-browser.py').resolve()


class LiveKitBrowserBoundary(unittest.TestCase):
    def test_sdk_only_adapter_refuses_before_request_or_result(self):
        with tempfile.TemporaryDirectory() as d:
            # Deliberately no request. Refusing *because* the file is missing
            # or printing a generic child failure would not meet this contract.
            proc = subprocess.run([sys.executable, '-IB', ADAPTER, '--request', 'missing',
                                   '--result', 'result'], cwd=d, capture_output=True,
                                  text=True, timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stderr.strip(), 'LiveKit WEB blocked: the SDK media fixture '
                             'does not observe a signed-in Element call or a nonmember refusal')
            self.assertEqual(proc.stdout, '')
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_no_delegation_even_if_sdk_checks_would_succeed(self):
        # Tripwire on the original import seam; never import the native helper
        # or construct a pretend case result to test this boundary.
        main = runpy.run_path(str(ADAPTER))['main']
        with patch.object(sys, 'argv', [str(ADAPTER), '--request', 'unused', '--result', 'unused']), \
             patch('importlib.util.spec_from_file_location') as load:
            with self.assertRaisesRegex(SystemExit, 'LiveKit WEB blocked'):
                main()
            load.assert_not_called()

    def test_optimized_execution_stays_refused(self):
        proc = subprocess.run([sys.executable, '-IBO', ADAPTER, '--help'], capture_output=True,
                              text=True, timeout=5)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('Optimized Python refused before imports or effects', proc.stderr)


if __name__ == '__main__':
    unittest.main()
