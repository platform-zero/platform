import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sqlite_audit import classify, inventory


class Signatures(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        contents = self.root / 'tree'
        for name in ['jellyfin-config/data/jellyfin.db', 'alice/.ipython/profile_default/history.sqlite',
                     'bob/.local/share/jupyter/nbsignatures.db', 'grafana/renamed', 'hub/hub.sqlite',
                     'notelab/.ipython/profile_default/history.sqlite', 'notelab/.local/share/jupyter/nbsignatures.db']:
            file = contents / 'volumes' / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes((b'not a database' if name.startswith('hub/') else b'SQLite format 3\0') + bytes(4096))
        self.disk = self.root / 'scratch.raw'
        with self.disk.open('xb') as stream:
            stream.truncate(24*1024**2)
        self.disk.chmod(0o600)
        subprocess.run(['/usr/sbin/mke2fs', '-q', '-F', '-t', 'ext4', '-d', contents, '-L', 'P0SITE', self.disk], check=True)

    def test_signatures_not_names_and_no_writes(self):
        before = hashlib.sha256(self.disk.read_bytes()).digest()
        self.assertEqual(inventory(self.disk), {'regularFilesAtLeast100Bytes': 7, 'signatures': {
            'jellyfin-library': 1, 'private-ipython-history': 2, 'private-notebook-signatures': 2, 'unreviewed': 1}})
        self.assertEqual(before, hashlib.sha256(self.disk.read_bytes()).digest())

    def test_only_exact_private_worker_paths_are_exceptions(self):
        for suffix in (b'.ipython/profile_default/history.sqlite', b'.local/share/jupyter/nbsignatures.db'):
            for home in (b'alice', b'bob', b'notelab'):
                self.assertNotEqual(classify(tuple((home+b'/'+suffix).split(b'/'))), 'unreviewed')
            for other in (b'hub', b'notevisitor', b'alice/work', b'notelab/uploads', b'other'):
                self.assertEqual(classify(tuple((other+b'/'+suffix).split(b'/'))), 'unreviewed')
        self.assertEqual(classify((b'notelab', b'hub.sqlite')), 'unreviewed')

    def test_refuse_writer_link_and_public_disk(self):
        with self.disk.open('r+b'), self.assertRaises(BlockingIOError):
            inventory(self.disk)
        alias = self.root/'alias'
        alias.symlink_to(self.disk)
        with self.assertRaises(OSError):
            inventory(alias)
        self.disk.chmod(0o644)
        with self.assertRaises(ValueError):
            inventory(self.disk)
