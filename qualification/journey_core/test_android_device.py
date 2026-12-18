"""The parent must not start ADB or enter an unrelated namespace during startup."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import android_device as device


class PrivateBoot(unittest.TestCase):
    def test_marker_is_private_before_launcher_redirection(self):
        with tempfile.TemporaryDirectory() as name:
            home=Path(name); marker=home/'ns.pid'
            old=os.umask(0)
            try:
                device.prepare_adb_marker(home)
                self.assertEqual(marker.read_bytes(), b'')
                with self.assertRaises(FileExistsError):
                    device.prepare_adb_marker(home)
                marker.write_bytes(b'31415\n')
            finally:
                os.umask(old)
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            proc=Mock(pid=31415);proc.poll.return_value=None
            self.assertEqual(device.wait_adb(home,proc,float('inf')),'31415')

    def test_only_ready_live_launcher_can_offer_its_own_namespace(self):
        with tempfile.TemporaryDirectory() as name:
            home=Path(name); marker=home/'ns.pid'
            proc=Mock(pid=31415);proc.poll.return_value=None
            def ready(_):
                marker.write_bytes(b'31415\n' if marker.exists() else b'')
                marker.chmod(0o600)
            with patch.object(device.time,'sleep',side_effect=ready) as wait:
                self.assertEqual(device.wait_adb(home,proc,float('inf')),'31415')
                self.assertEqual(wait.call_count,2)
            for raw in (b'31415',b'31416\n',b'31415\n31415\n',b'-1\n'):
                marker.write_bytes(raw)
                with self.assertRaisesRegex(RuntimeError,'unexpected private ADB'):
                    device.wait_adb(home,proc,float('inf'))
            marker.write_bytes(b'31415\n')
            with self.assertRaisesRegex(RuntimeError,'not ready'):device.wait_adb(home,proc,0)
            proc.poll.side_effect=[None,1]
            with self.assertRaisesRegex(RuntimeError,'unexpected private ADB'):
                device.wait_adb(home,proc,float('inf'))
            proc.poll.side_effect=[1]
            with self.assertRaisesRegex(RuntimeError,'not ready'):device.wait_adb(home,proc,float('inf'))

    def test_nonregular_public_linked_or_oversized_marker_never_authorizes_adb(self):
        with tempfile.TemporaryDirectory() as name:
            home=Path(name); marker=home/'ns.pid';target=home/'other'
            proc=Mock(pid=31415);proc.poll.return_value=None
            target.write_bytes(b'31415\n');target.chmod(0o600)
            for kind in ('link','hardlink','fifo','public','large'):
                if kind=='link':marker.symlink_to(target)
                elif kind=='hardlink':os.link(target,marker)
                elif kind=='fifo':os.mkfifo(marker,0o600)
                else:
                    marker.write_bytes(b'31415\n'*(6 if kind=='large' else 1))
                    marker.chmod(0o600 if kind=='large' else 0o644)
                with self.subTest(kind=kind),self.assertRaisesRegex(RuntimeError,'unsafe private ADB marker'):
                    device.wait_adb(home,proc,float('inf'))
                marker.unlink()

    def test_only_publish_after_the_private_server_has_started(self):
        for launcher in (device.HERE/'android-namespace.sh', device.HERE/'android-hairpin.sh',
                         device.HERE.parent/'livekit/android-lan.sh'):
            text=launcher.read_text()
            with self.subTest(launcher=launcher.name):
                self.assertEqual(text.count('"$HOME/ns.pid"'),1)
                self.assertLess(text.index('umask 077'),text.index('"$HOME/ns.pid"'))
                self.assertLess(text.index('"$adb" start-server'),text.index('"$HOME/ns.pid"'))
                self.assertLess(text.index('"$HOME/ns.pid"'),text.index('"$ANDROID_HOME/emulator/emulator"'))
