import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import build_inputs


class InventoryTest(unittest.TestCase):
    def test_mode_link_content_and_extra_files_change_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            src=root/'source'
            src.write_text('abc')
            link=root/'internal'
            link.symlink_to(src.name)
            def check():return build_inputs.tree(root)
            before=check()
            src.chmod(src.stat().st_mode ^ 0o100)
            self.assertNotEqual(check(),before)
            before=check()
            src.write_text('abd')
            self.assertNotEqual(check(),before)
            before=check()
            (root/'extra').touch()
            self.assertNotEqual(check(),before)
            link.unlink()
            link.symlink_to('extra')
            self.assertIn(['link','extra'],[row[-2:] for row in check()])
            link.unlink()
            link.symlink_to('/usr/bin')
            with self.assertRaisesRegex(ValueError,'external'):check()

    def test_only_pinned_private_canonical_bytes_can_admit_a_build(self):
        with tempfile.TemporaryDirectory() as temp:
            parent=Path(temp)
            root=parent/'sealed'
            for directory in build_inputs.NAMES:
                (root/directory).mkdir(parents=True)
            for name in ('inputs/svc-base.tar','inputs/base.tar','inputs/base.oci','inputs/dev.oci',
                         'tools/gradle-8.14.3/bin/gradle','tools/skopeo','src/workplace/tests/stack-workplace.json',
                         'oci/donetick.oci'):
                path=root/name
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(b'example')
            lock=parent/'inputs.json'
            # The real command also records installed package versions. No
            # build, installation, external repository or VM is involved.
            tool=[sys.executable,'-IB',build_inputs.__file__]
            pin=subprocess.check_output([*tool,'inventory',root,lock,'1780000000'],text=True).strip()
            self.assertEqual(subprocess.check_output([*tool,'check',root,lock,pin],text=True),'1780000000\n')
            original=lock.read_bytes()
            self.assertEqual(pin,hashlib.sha256(original).hexdigest())
            self.assertEqual(lock.stat().st_mode&0o777,0o600)
            with self.assertRaisesRegex(ValueError,'unreviewed'):
                build_inputs.check(root,lock,'0'*64)
            link=parent/'linked'
            link.symlink_to(lock)
            with self.assertRaises(ValueError):build_inputs.check(root,link,pin)
            alias=b'{"epoch":"1000000000",'+original[1:]
            lock.write_bytes(alias)
            with self.assertRaisesRegex(ValueError,'noncanonical'):
                build_inputs.check(root,lock,hashlib.sha256(alias).hexdigest())
            lock.write_bytes(original)
            (root/'oci/donetick.oci').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'changed inputs'):
                build_inputs.check(root,lock,pin)

    def test_same_byte_file_replacement_during_hash_is_not_a_stable_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            path=root/'archive.oci'
            path.write_bytes(b'example')
            digest=hashlib.file_digest
            def replace(stream, algorithm):
                copy=root/'copy'
                copy.write_bytes(b'example')
                copy.replace(path)
                return digest(stream,algorithm)
            with patch.object(hashlib,'file_digest',side_effect=replace), self.assertRaisesRegex(ValueError,'during read'):
                build_inputs.tree(root)

    def test_no_implicit_cache_or_fifo(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/'.gradle').mkdir()
            with self.assertRaisesRegex(ValueError,'cache'):build_inputs.tree(root)
            (root/'.gradle').rmdir()
            os.mkfifo(root/'unexpected')
            with self.assertRaisesRegex(ValueError,'special'):build_inputs.tree(root)
