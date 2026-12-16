"""Diagnostic-only tests, not a Grafana or boot receipt."""
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from boot_progress import Timeline
import grafana_probe as probe


class GrafanaProbeTests(unittest.TestCase):
    def test_phase_is_fixed_vocabulary(self):
        lines = [b'logger=sqlstore msg="Connecting to DB" private-field',
                 b'logger=migrator msg="Executing migration" name=sensitive-test-string',
                 b'logger=migrator msg="migrations completed"',
                 b'logger=http.server msg="HTTP Server Listen"']
        for count, expected in enumerate(('unknown','database-connect','migrating','migrations-complete','http-start')):
            self.assertEqual(probe.phase(b'\n'.join(lines[:count])),expected)
        self.assertEqual(probe.phase(b'logger=other msg="Executing migration"'), 'unknown')

    def test_only_inspected_private_ipv4(self):
        good = b'10.88.0.4 192.168.1.3 10.89.0.2'; self.assertEqual(len(probe.classify_addresses(good)),3)
        for bad in (b'', b'8.8.8.8', b'127.0.0.1', b'169.254.1.1', b'::1',good+b' 10.0.0.6',good+b' private'):
            self.assertEqual(probe.classify_addresses(bad),[])

    def test_only_named_database_driver_from_native_logger(self):
        for value,expected in [('postgres','postgres'),('sqlite3','unexpected-sqlite'),('private','unknown')]:
            log=f'logger=sqlstore msg="Connecting to DB" dbtype={value} private'.encode()
            with patch.object(probe,'engine',side_effect=[b'',log]):
                self.assertEqual(probe.sample(),f'database-connect {expected} unknown no-address')

    def test_native_request_matches_unit_without_redirects_or_bodies(self):
        for reply,expected in ((b'HTTP/1.0 200 OK','http-200'),(b'HTTP/1.1 302 Redirect','http-3xx'),
                               (b'HTTP/1.0 503 Unavailable','http-5xx'),(b'private','no-status')):
            a,b=socket.socketpair(); self.addCleanup(b.close)
            b.sendall(reply+b'\r\nLocation: https://example.invalid\r\n\r\nprivate-body')
            with patch.object(probe.socket,'create_connection',return_value=a) as connect:
                self.assertEqual(probe.native('10.99.0.4'),expected)
            self.assertEqual(b.recv(512),b'GET /api/health HTTP/1.0\r\nHost: 10.99.0.4\r\nConnection: close\r\n\r\n')
            self.assertEqual(connect.call_count,1)

    def test_probe_events_do_not_change_readiness_or_leak_invalid_payloads(self):
        with tempfile.TemporaryDirectory() as tmp, Timeline(Path(tmp),1,set()) as t:
            t.grafana(b'migrating postgres not-listening refused')
            for bad in (b'http-start postgres listening http-200 secret',b'wrong unknown unknown no-address'):
                with self.assertRaisesRegex(RuntimeError,'invalid Grafana observation'): t.grafana(bad)
            rows=[json.loads(v) for v in t.path.read_text().splitlines()]
            self.assertEqual(len(rows),1); self.assertEqual(rows[0]['event'],'grafana-probe')
            self.assertEqual(rows[0]['native_http'],'refused'); self.assertIsNone(t.previous)
