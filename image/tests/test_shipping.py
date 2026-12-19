"""Offline image boundary tests. No VM, credentials, mounts or release pins."""
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

IMAGE = Path(__file__).resolve().parents[1]
check = runpy.run_path(str(IMAGE/'check-payload.py'))['check']
records = runpy.run_path(str(IMAGE/'inspect-shipping.py'))['root_records']


class Shipping(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.bundle = b = Path(scratch.name)
        for folder in ('units', 'images', 'site-templates', 'release-inputs'):
            (b/folder).mkdir()
        for name in ('inputs.tsv', 'site-render.tsv', 'site-pki.tsv'):
            (b/name).touch()
        (b/'services.list').write_text('p0v3-vm-app.service\n')
        (b/'units/p0v3-vm-app.container').write_text('Network=p0v3-vm-net-app.network:alias=app\n')
        (b/'units/p0v3-vm-net-app.network').touch()
        (b/'images.tsv').write_text('app.oci\t'+'1'*64+'\n')
        (b/'images/app.oci').touch()

    def test_exact_set_and_regular_members(self):
        check(self.bundle)
        for path in ('images/extra.oci', 'units/extra.container', 'units/p0v3-vm-net-extra.network'):
            extra = self.bundle/path
            extra.touch()
            with self.assertRaises(ValueError):
                check(self.bundle)
            extra.unlink()
        for path in ('images/app.oci', 'units/p0v3-vm-app.container', 'units/p0v3-vm-net-app.network'):
            original = self.bundle/path
            saved = original.rename(self.bundle/'outside')
            with self.assertRaises(ValueError):
                check(self.bundle)
            original.symlink_to(saved)
            with self.assertRaises(ValueError):
                check(self.bundle)
            saved.replace(original)

    def test_inventory_duplicate_and_partial_row(self):
        for name in ('images.tsv', 'services.list'):
            path = self.bundle/name
            original = path.read_bytes()
            for invalid in (original*2, original[:-1]):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    check(self.bundle)
            path.write_bytes(original)

    def test_optimized_python_still_checks_input_bindings(self):
        command = [sys.executable, '-IBO', IMAGE/'check-input-bindings.py', self.bundle]
        subprocess.run(command, check=True, capture_output=True)
        (self.bundle/'release-inputs/extra').touch()
        failed = subprocess.run(command, capture_output=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(b'inconsistent guest input bindings: release-inputs', failed.stderr)

    def test_inventory_preserves_metadata_and_detects_truncation(self):
        header = (b'a\\ b R 1 644 0 42 3 0 0\nlink S 1 777 0 0 a b\n'
                  b'#\n# START OF DATA - DO NOT MODIFY\n#\n')
        file, link = records(io.BytesIO(header+b'abc'))
        self.assertEqual(file['sha256'], hashlib.sha256(b'abc').hexdigest())
        self.assertIn('644 0 42', file['root'])
        self.assertEqual(link, {'root':'link S 1 777 0 0 a b'})
        for data in (b'ab', b'abcd'):
            with self.assertRaises(ValueError):
                list(records(io.BytesIO(header+data)))
