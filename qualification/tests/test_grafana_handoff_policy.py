"""Grafana commissioning/frame binding controls; no site, VM, I/O relay, or credentials."""
import hashlib
from pathlib import Path
import runpy
import unittest

SUP = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'runners/guest_grafana_supervisor.py'))
POLICY = (b'P0-COMMISSION-GRAFANA1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
          b'qbittorrent=not-accepted\nowner-mail=private-delivery\n'
          b'grafana-maintainer=boardeditor\ngrafana-viewer=boardviewer\nOffline test only.\n')
CERT = b'-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n'
IDS = [b'01234567-0123-4567-8abc-01234567890' + bytes([i]) for i in b'123']


def digest(data):
    return hashlib.sha256(data).hexdigest()


def frame(phase, policy):
    # Fixed placeholders for the parser, not an actual certificate or secret.
    names = [b'boardeditor', b'boardviewer']
    keys = [b'a'*64, b'b'*64]
    lines = [IDS[0], policy.encode(), b'1'*64, b'2'*64, b'3'*64, *IDS[1:],
             b'1735732800', b'1735731900.123', b'1735732795.023']
    for i, (login, key) in enumerate(zip(names, keys)):
        lines.extend((login, str(i+2).encode(), b'1', digest(key).encode()))
        if phase == 'install':
            lines.append(key)
    return b'\n'.join(lines) + b'\n' + CERT*2 + b'4'*64 + b'\n' + CERT + (
        b''.join(bytes([v])*64 + b'\n' for v in b'cdef') if phase == 'install' else b'')


class HandoffPolicy(unittest.TestCase):
    def test_same_explicit_original_role_mapping_for_each_phase(self):
        policy = digest(POLICY)
        for phase in ('install', 'reboot', 'restore'):
            with self.subTest(phase=phase):
                projection, _, _, native, initial = SUP['unpack'](frame(phase, policy), phase, policy, 'f'*64, POLICY)
                self.assertEqual(projection['actors']['maintainer']['login'], 'boardeditor')
                self.assertEqual(projection['actors']['viewer']['login'], 'boardviewer')
                self.assertEqual(bool(native), phase == 'install')
                self.assertEqual(initial is not None, phase == 'install')

    def test_repinned_foreign_or_reordered_principals_are_not_originals(self):
        for phase in ('install', 'reboot', 'restore'):
            policy = digest(POLICY)
            original = frame(phase, policy)
            changed = POLICY.replace(b'boardviewer', b'newviewer')
            for packet, pin, raw in (
                (original, policy, changed),
                (frame(phase, digest(changed)), digest(changed), changed),
                (original.replace(b'boardviewer\n3\n', b'boardeditor\n3\n'), policy, POLICY),
                (original.replace(b'boardviewer', b'newviewer').replace(b'boardeditor', b'boardviewer').replace(b'newviewer', b'boardeditor'), policy, POLICY),
            ):
                with self.subTest(phase=phase), self.assertRaises(ValueError):
                    SUP['unpack'](packet, phase, pin, 'f'*64, raw)
