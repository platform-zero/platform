#!/usr/bin/env python3
"""Rootless offline tests using real age and ext4. Set TMPDIR to a private disk-backed path."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

TOOL = Path(__file__).with_name("cold-site.py")


class ColdSiteTest(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        workspace = tempfile.TemporaryDirectory(prefix="p0-cold-test-")
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.raw = self.root / "source.raw"
        self.archive = self.root / "site.age"
        self.target = self.root / "restored.raw"
        self.identity = self.root / "identity.txt"
        self.recipient = self.key(self.identity)
        with self.raw.open("wb") as disk:
            disk.truncate(8 * 1024**2)
        subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "P0SITE", str(self.raw)], check=True)

    def key(self, name):
        subprocess.run(["age-keygen", "-o", str(name)], check=True, capture_output=True)
        return subprocess.check_output(["age-keygen", "-y", str(name)], text=True).strip()

    def call(self, *args, error=None):
        result = subprocess.run([sys.executable, str(TOOL), *map(str, args)], text=True, capture_output=True, timeout=20)
        if error is None:
            self.assertEqual(0, result.returncode, result.stderr)
        else:
            self.assertNotEqual(0, result.returncode)
            self.assertIn(error, result.stderr)
        return result

    def backup(self, **kwargs):
        return self.call("backup", self.raw, self.recipient, self.archive, **kwargs)

    def restore(self, **kwargs):
        return self.call("restore", self.archive, self.identity, self.target, **kwargs)

    def rejects_without_publish(self, archive, key):
        before = set(self.root.iterdir())
        result = self.call("restore", archive, key, self.target, error="age failed")
        self.assertNotIn("AGE-SECRET", result.stdout + result.stderr)
        self.assertEqual(before, set(self.root.iterdir()))
        self.assertFalse(self.target.exists())

    def test_byte_exact_standalone_round_trip_and_no_overwrite(self):
        self.backup()
        self.restore()
        self.assertEqual(self.raw.read_bytes(), self.target.read_bytes())
        self.assertNotEqual(self.raw.stat().st_ino, self.target.stat().st_ino)
        for path in (self.archive, self.target):
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
        with self.target.open("r+b") as f:
            f.write(b"sentinel")
        self.restore(error="output already exists")
        self.assertEqual(b"sentinel", self.target.read_bytes()[:8])
        ciphertext = self.archive.read_bytes()
        self.backup(error="output already exists")
        self.assertEqual(ciphertext, self.archive.read_bytes())

    def test_leased_backup_requires_the_exact_stopped_source_cut(self):
        original = self.raw.read_bytes()
        pin = hashlib.sha256(original).hexdigest()
        def fenced_backup(expected, **kw):
            return self.call('backup', self.raw, self.recipient, self.archive, '--expected-source-sha256', expected, **kw)
        with self.raw.open('r+b') as f:
            f.write(b'changed after cut')  # Same inode/size and still a valid ext4 superblock.
        before = set(self.root.iterdir())
        fenced_backup(pin, error='differs from the pinned cut')
        fenced_backup(pin[:-1], error='invalid stopped-source digest')
        self.assertEqual(set(self.root.iterdir()), before)
        changed = self.raw.read_bytes()
        fenced_backup(hashlib.sha256(changed).hexdigest())
        self.restore()
        self.assertEqual(self.target.read_bytes(), changed)
        self.assertEqual(self.raw.read_bytes(), changed)

    def test_wrong_identity_and_late_tamper_publish_nothing(self):
        self.backup()
        wrong = self.root / "wrong.txt"
        self.key(wrong)
        self.rejects_without_publish(self.archive, wrong)
        broken = self.root / "tampered.age"
        shutil.copyfile(self.archive, broken)
        with broken.open("r+b") as f:
            f.seek(-1, os.SEEK_END)  # Real age may have emitted earlier authenticated chunks.
            byte = f.read(1)
            f.seek(-1, os.SEEK_END)
            f.write(bytes([byte[0] ^ 1]))
        self.rejects_without_publish(broken, self.identity)

    def test_open_source_and_dirty_journal_rejected(self):
        with self.raw.open("rb"):
            self.backup(error="source is active")
        self.assertFalse(self.archive.exists())
        with self.raw.open("r+b") as f:
            f.seek(1024 + 0x60)
            byte = f.read(1)
            f.seek(-1, os.SEEK_CUR)
            f.write(bytes([byte[0] | 4]))  # Needs journal replay.
        self.backup(error="not clean")
        self.assertFalse(self.archive.exists())

    def test_concurrent_open_breaks_lease_and_aborts_copy(self):
        # Deterministically block the copier mid-backup without relying on image size.
        # The encryption and authentication tests above use real age.
        ready = self.root / "copy-ready"
        stub = self.root / "age"
        stub.write_text(f"#!{sys.executable}\nimport pathlib, time\n"
                        f"pathlib.Path({str(ready)!r}).touch()\ntime.sleep(15)\n")
        stub.chmod(0o700)
        env = os.environ | {"PATH": f"{self.root}:{os.environ['PATH']}"}
        args = [sys.executable, str(TOOL), "backup", str(self.raw), self.recipient, str(self.archive)]
        with subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as backup:
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and backup.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(ready.exists(), "copier did not start")
                subprocess.run([sys.executable, "-c", "import sys; open(sys.argv[1], 'rb').close()", str(self.raw)],
                               timeout=5, check=True)
                _, error = backup.communicate(timeout=5)
                self.assertNotEqual(0, backup.returncode)
                self.assertIn("opened during backup", error)
                self.assertFalse(self.archive.exists())
            finally:
                if backup.poll() is None:
                    backup.kill()
                    backup.wait(timeout=5)

    def test_authenticated_but_not_site_and_existing_link_rejected(self):
        with self.archive.open("wb") as out:
            subprocess.run(["age", "-r", self.recipient], input=b"not a disk", stdout=out, check=True)
        self.restore(error="missing ext4 superblock")
        self.assertFalse(self.target.exists())
        self.target.symlink_to(self.root / "nonexistent")
        self.restore(error="output already exists")
        self.assertTrue(self.target.is_symlink())


if __name__ == "__main__":
    unittest.main()
