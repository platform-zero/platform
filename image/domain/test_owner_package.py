"""Test release pin framing and cross-file changes without admitting a release."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import owner_package as package


class ReleasePins(unittest.TestCase):
    def setUp(self):
        parent = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bundle = parent/'bundle'
        (self.bundle/'images').mkdir(parents=True)
        self.first = self.bundle/'a'
        self.first.write_bytes(b'first')
        self.last = self.bundle/'images'/'z.oci'
        self.last.write_bytes(b'last')
        self.image = parent/'root'
        self.image.write_bytes(b'synthetic image')
        self.replacement = parent/'renamed'

    def test_same_bundle_digest_with_and_without_image(self):
        manifest = ''.join(f'{hashlib.sha256(data).hexdigest()}  ./{name}\n'
                           for data, name in [(b'first','a'), (b'last','images/z.oci')])
        pin = hashlib.sha256(manifest.encode()).hexdigest()
        self.assertEqual(package.bundle_digest(self.bundle), pin)
        self.assertEqual(package.release_pins(self.bundle, self.image),
                         (pin, hashlib.sha256(b'synthetic image').hexdigest()))

    def test_late_member_tamper_or_extra_file_rejects_the_entire_pair(self):
        read = package.digest
        for update in ('rewrite', 'replace', 'add'):
            def changed(path):
                result = read(path)
                if path == self.image:
                    if update == 'rewrite':
                        self.first.write_bytes(b'changed')
                    elif update == 'replace':
                        self.replacement.write_bytes(self.last.read_bytes())
                        self.replacement.replace(self.last)
                    else:
                        (self.bundle/'images'/'extra.oci').touch()
                return result
            with self.subTest(update=update), patch.object(package,'digest',changed), \
                    self.assertRaisesRegex(ValueError,'changed during review'):
                package.release_pins(self.bundle, self.image)

    def test_root_replaced_before_its_hash_is_not_the_reviewed_file(self):
        read = package.digest
        def exchanged(path):
            if path == self.first:
                self.replacement.write_bytes(self.image.read_bytes())
                self.replacement.replace(self.image)
            return read(path)
        with patch.object(package,'digest',exchanged), self.assertRaisesRegex(ValueError,'changed during review'):
            package.release_pins(self.bundle, self.image)
