#!/usr/bin/python3
"""Selected Matrix Java source/pin assertions; source only, no Java compilation or native effects."""
import hashlib
from pathlib import Path
import re
import unittest

RUNNERS = Path(__file__).resolve().parent
PROBE = RUNNERS.parent / 'scripts' / 'MatrixIdentityBrowserProbe.java'
ADAPTER = RUNNERS / 'matrix_qualified.py'


class SelectedMatrixProbeSourceTest(unittest.TestCase):
    def test_only_selected_graph_origins_and_registered_client(self):
        source = PROBE.read_text()
        self.assertIn('https://matrix-auth.datamancy.net', source)
        self.assertIn('https://chat.datamancy.net', source)
        self.assertIn('01J00000000000000000000001', source)
        self.assertIn('client_id=matrix-mas', source)
        self.assertIn('redirect_uri="+enc(ELEMENT+"/"', source)
        for forbidden in ('https://auth:8443', 'https://element:8443',
                          'https://login.datamancy.net', 'matrix.private.invalid',
                          'fixture-callback', '"rtc.datamancy.net"',
                          '/mnt/media/p0-v3/cache/ms-playwright'):
            self.assertNotIn(forbidden, source)
        self.assertNotIn('01J00000000000000000000000', source)

    def test_java_performs_real_caddy_tls_and_original_readback(self):
        source = PROBE.read_text()
        for required in ('verifySelectedTls(in);', 'setEndpointIdentificationAlgorithm("HTTPS")',
                         'new SNIHostName(host)', 'MessageDigest.isEqual(served.getEncoded()',
                         'getAsJsonObject("hostTls")', 'get("spkiSha256Base64")',
                         'qualifiedRestore', 'source.deepCopy()',
                         'deniedOwner.get("status")', 'recoveryKey', 'denyOutsider(browser)'):
            self.assertIn(required, source)
        self.assertIn('manualPkce&&u.getHost().equals(elementHost())', source)

    def test_owned_nested_pin_matches_exact_java_bytes(self):
        expected = hashlib.sha256(PROBE.read_bytes()).hexdigest()
        pin = re.search(r"R9_PROBE_SHA256 = '([0-9a-f]{64})'", ADAPTER.read_text())
        self.assertIsNotNone(pin)
        self.assertEqual(pin.group(1), expected)
        self.assertIn("'hostTls': context['hostTls']", ADAPTER.read_text())


if __name__ == '__main__':
    unittest.main()
